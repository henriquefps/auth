// Sliding-window counters in D1 (auth_rate_events) against sign-in abuse. Buckets hold a SHA-256 of the address or IP
// (an IPv6 address counts as its /64) mixed with this deploy's version id (rateSalt), never the value: without the
// salt, which is not in D1, a bucket cannot be matched back to an address by hashing candidates. A new deploy starts
// fresh buckets (the windows are at most a day). consume() (magic-link request) checks and counts in ONE statement, so
// concurrent requests cannot all pass the check before any of them is counted. /api/auth/google and
// /api/auth/email/verify use limitedFor() (read-only) and count a real sign-in with recordStatements(): junk never
// writes anything. Every read goes through an index: the counts through (bucket, created_at), the cleanup of rows
// older than a day (about 1 accepted attempt in 50) through (created_at).
import { sha256Hex } from './crypto.ts'
import { ipBucket } from './origin.ts'

const HOUR_MS = 3600_000
export const DAY_MS = 24 * HOUR_MS

export interface Limit { bucket: string; max: number; windowMs: number }

/**
 * The sign-in limits. Far above what one person does (a typo, a link that went to spam, a second device), low
 * enough that nobody can mail-bomb an address or spend Resend's free quota (100 e-mails a day).
 */
export const LIMITS = {
  /** Magic links requested for one address, per hour and per day. */
  emailPerAddress: { max: 5, windowMs: HOUR_MS },
  emailPerAddressDay: { max: 10, windowMs: DAY_MS },
  /** Magic-link requests from one IP (any address). */
  emailPerIp: { max: 20, windowMs: HOUR_MS },
  /** Google sign-ins and magic-link confirmations from one IP. */
  signInPerIp: { max: 60, windowMs: HOUR_MS },
  /** The interest form (POST /api/interest) from one IP, and for one address. */
  interestPerIp: { max: 10, windowMs: HOUR_MS },
  interestPerAddress: { max: 3, windowMs: DAY_MS },
} as const

import { readCap, SEND_CAP_KEY } from './settings.ts'
/** auth_rate_events.created_at is ISO-8601 text (UTC, ms), like every timestamp in D1: it sorts as it reads. */
const at = (ms: number) => new Date(ms).toISOString()
/** The bucket of every e-mail the app sends (sign-in links and invites): the daily cap counts it. */
export const SENT_BUCKET = 'emailSent:global'
/** One accepted attempt in this many also deletes the rows older than a day. */
export const CLEANUP_EVERY = 50

/** The salt of the buckets: this deploy's version id (versionMetadata binding), never stored in D1. Empty without it. */
export const rateSalt = (env: { CF_VERSION_METADATA?: { id?: string } }) => env.CF_VERSION_METADATA?.id ?? ''

/** `app` prefixes the hashed value (`<app>-rate:`). */
export async function limit(kind: keyof typeof LIMITS, value: string, salt: string, app = 'auth'): Promise<Limit> {
  const v = kind.endsWith('PerIp') ? ipBucket(value) : value
  return { bucket: `${kind}:${await sha256Hex(`${app}-rate:${salt}:${kind}:${v}`)}`, ...LIMITS[kind] }
}

export interface ConsumeOpts { now?: number; random?: () => number }

/**
 * Checks every limit and, only when none is reached, counts one attempt in each bucket. Returns 0 when counted,
 * else the milliseconds until there is room again (> 0).
 */
export async function consume(db: D1Database, limits: Limit[], { now = Date.now(), random = Math.random }: ConsumeOpts = {}): Promise<number> {
  if (!limits.length) return 0
  const values = limits.map((_, i) => `(?${i * 3 + 2}, ?${i * 3 + 3}, ?${i * 3 + 4})`).join(', ')
  const params = limits.flatMap((l) => [l.bucket, l.max, at(now - l.windowMs)])
  const insert = db.prepare(`INSERT INTO auth_rate_events (bucket, created_at)
      WITH lim (bucket, max, since) AS (VALUES ${values})
      SELECT bucket, ?1 FROM lim
      WHERE NOT EXISTS (SELECT 1 FROM lim l WHERE (SELECT COUNT(*) FROM auth_rate_events e WHERE e.bucket = l.bucket AND e.created_at > l.since) >= l.max)`)
    .bind(at(now), ...params)
  const ins = random() * CLEANUP_EVERY < 1
    ? (await db.batch([insert, cleanupStatement(db, now)]))[0]
    : await insert.run()
  if ((ins.meta?.changes ?? 0) > 0) return 0
  let wait = 1
  for (const l of limits) {
    const { results } = await db.prepare('SELECT created_at FROM auth_rate_events WHERE bucket = ? AND created_at > ? ORDER BY created_at DESC LIMIT ?')
      .bind(l.bucket, at(now - l.windowMs), l.max).all<{ created_at: string }>()
    const oldest = results[l.max - 1]
    if (oldest) wait = Math.max(wait, Date.parse(oldest.created_at) + l.windowMs - now)
  }
  return wait
}

/**
 * Read-only: how long until every limit has room (0 = none reached). For routes where only a real sign-in is
 * counted (recordStatement on success), so junk never writes anything.
 */
export async function limitedFor(db: D1Database, limits: Limit[], now = Date.now()): Promise<number> {
  let wait = 0
  for (const l of limits) {
    const { results } = await db.prepare('SELECT created_at FROM auth_rate_events WHERE bucket = ? AND created_at > ? ORDER BY created_at DESC LIMIT ?')
      .bind(l.bucket, at(now - l.windowMs), l.max).all<{ created_at: string }>()
    const oldest = results[l.max - 1]
    if (oldest) wait = Math.max(wait, Date.parse(oldest.created_at) + l.windowMs - now, 1)
  }
  return wait
}

/** Counts one attempt in each bucket (goes in the batch of the sign-in it counts). */
export const recordStatements = (db: D1Database, limits: Limit[], now = Date.now()) =>
  limits.map((l) => db.prepare('INSERT INTO auth_rate_events (bucket, created_at) VALUES (?, ?)').bind(l.bucket, at(now)))

/** Rows no window needs any more (older than a day): through idx_auth_rate_events_created. */
export const cleanupStatement = (db: D1Database, now = Date.now()) =>
  db.prepare('DELETE FROM auth_rate_events WHERE created_at < ?').bind(at(now - DAY_MS))

/** Magic links sent in the last 24 hours and the cap now: one D1 call (an indexed count and the setting). */
export async function sendStats(db: D1Database, now = Date.now()): Promise<{ sent: number; cap: number }> {
  const r = await db.prepare(`SELECT (SELECT COUNT(*) FROM auth_rate_events WHERE bucket = ? AND created_at > ?) n,
      (SELECT value FROM settings WHERE key = '${SEND_CAP_KEY}') cap`).bind(SENT_BUCKET, at(now - DAY_MS)).first<{ n: number; cap: string | null }>()
  return { sent: Number(r?.n ?? 0), cap: readCap(r?.cap) }
}

/** Has the app sent its daily cap of magic links in the last 24 hours? */
export async function dailySendCapReached(db: D1Database, now = Date.now()): Promise<boolean> {
  const { sent, cap } = await sendStats(db, now)
  return sent >= cap
}

/** Records one magic link sent (goes in the batch that stores its token). */
export const recordSendStatement = (db: D1Database, now = Date.now()) =>
  db.prepare('INSERT INTO auth_rate_events (bucket, created_at) VALUES (?, ?)').bind(SENT_BUCKET, at(now))
