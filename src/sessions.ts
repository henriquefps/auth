// Server-side sessions (table sessions). The cookie carries a random 32-byte id; D1 keeps only its SHA-256, so the
// database alone signs nobody in. 30 days, sliding (moved at most once an hour, with the cookie re-sent). A new id at
// every sign-in (the one the browser had is deleted: no session fixation), sign-out deletes the row, "sign out
// everywhere" deletes every row of the user, disabling a user or deleting the account deletes them too.
//
// The cookie is `__Host-<app>_session` on https and `<app>_session` on plain-http localhost (where a Secure / __Host-
// cookie may not be stored); the two names never cross over.
import type { User } from './types.ts'
import { requireUserId, toUser, type UserRow } from './users.ts'
import { randomToken, sha256Hex, TOKEN_RE } from './crypto.ts'
import { isPlainLoopback } from './origin.ts'

export const SESSION_TTL_MS = 30 * 86400_000
/** last_seen_at / expires_at move at most once an hour (one D1 write an hour per active browser). */
export const SESSION_TOUCH_MS = 3600_000
/** Most sessions one person keeps; the oldest beyond this are deleted at sign-in. */
export const MAX_SESSIONS = 20

export type SessionMethod = 'google' | 'email' | 'dev'

export interface Session {
  idHash: string
  userId: number
  method: SessionMethod
  createdAt: string
  lastSeenAt: string
  expiresAt: string
}

const iso = (ms: number) => new Date(ms).toISOString()
/** `__Host-` = Secure, Path=/, no Domain, set by this host only. */
export const cookieName = (app: string, url: URL) => (isPlainLoopback(url) ? `${app}_session` : `__Host-${app}_session`)

/** The session id of the request's cookie (the name that fits its scheme), or null when absent or malformed. */
export function readSessionCookie(app: string, request: Request): string | null {
  const name = cookieName(app, new URL(request.url))
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i < 0 || part.slice(0, i).trim() !== name) continue
    const v = part.slice(i + 1).trim()
    return TOKEN_RE.test(v) ? v : null
  }
  return null
}

/** Set-Cookie for a session: HttpOnly, Secure (except plain-http localhost), SameSite=Lax, Path=/. */
export function sessionCookie(app: string, url: URL, token: string, maxAgeMs = SESSION_TTL_MS): string {
  const secure = isPlainLoopback(url) ? '' : '; Secure'
  return `${cookieName(app, url)}=${token}; Path=/; HttpOnly${secure}; SameSite=Lax; Max-Age=${Math.floor(maxAgeMs / 1000)}`
}

/** Set-Cookie that removes the session cookie. */
export const clearSessionCookie = (app: string, url: URL) => sessionCookie(app, url, '', 0)

/** "Chrome · Android": what the session list may show of a User-Agent (the string itself is never kept). */
export function summarizeUserAgent(ua: string | null): string | null {
  if (!ua) return null
  const browser = /Edg\//.test(ua) ? 'Edge' : /OPR\/|Opera/.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox'
    : /SamsungBrowser\//.test(ua) ? 'Samsung Internet' : /Chrome\/|CriOS\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : null
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad|iPod/.test(ua) ? 'iOS' : /Mac OS X|Macintosh/.test(ua) ? 'macOS'
    : /Windows/.test(ua) ? 'Windows' : /CrOS/.test(ua) ? 'ChromeOS' : /Linux/.test(ua) ? 'Linux' : null
  const s = [browser, os].filter(Boolean).join(' · ')
  return s || null
}

/**
 * Opens a session for `userId`: a fresh random id, its hash stored. `replacing` (the id the browser presented,
 * if any) is deleted in the same batch: an id known before sign-in is never the one used after it. Expired
 * sessions of the user and the oldest beyond MAX_SESSIONS go too. Returns the id for the cookie.
 */
export async function createSession(db: D1Database, userId: number, method: SessionMethod,
  { userAgent = null as string | null, replacing = null as string | null, now = Date.now() } = {}): Promise<{ token: string; expiresAt: string }> {
  const uid = requireUserId(userId)
  const token = randomToken()
  const hash = await sha256Hex(token)
  const expiresAt = iso(now + SESSION_TTL_MS)
  const stmts: D1PreparedStatement[] = []
  if (replacing && TOKEN_RE.test(replacing)) stmts.push(db.prepare('DELETE FROM sessions WHERE id_hash = ?').bind(await sha256Hex(replacing)))
  stmts.push(
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND expires_at <= ?').bind(uid, iso(now)),
    db.prepare('INSERT INTO sessions (id_hash, user_id, method, user_agent, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .bind(hash, uid, method, summarizeUserAgent(userAgent), iso(now), iso(now), expiresAt),
    db.prepare(`DELETE FROM sessions WHERE user_id = ? AND id_hash NOT IN
      (SELECT id_hash FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC, created_at DESC LIMIT ${MAX_SESSIONS})`).bind(uid, uid),
  )
  await db.batch(stmts)
  return { token, expiresAt }
}

/**
 * The signed-in user of a session id: one D1 call (the session joined with its user). Null when the id is
 * unknown, expired, or its user is disabled.
 */
export async function loadSession(db: D1Database, token: string, now = Date.now()): Promise<{ user: User; session: Session } | null> {
  if (!TOKEN_RE.test(token)) return null
  const hash = await sha256Hex(token)
  const r = await db.prepare(`SELECT u.*, s.id_hash s_hash, s.method s_method, s.created_at s_created, s.last_seen_at s_seen, s.expires_at s_expires
      FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ? AND s.expires_at > ? AND u.disabled_at IS NULL`)
    .bind(hash, iso(now)).first<UserRow & { s_hash: string; s_method: SessionMethod; s_created: string; s_seen: string; s_expires: string }>()
  if (!r) return null
  return {
    user: toUser(r)!,
    session: { idHash: r.s_hash, userId: r.id, method: r.s_method, createdAt: r.s_created, lastSeenAt: r.s_seen, expiresAt: r.s_expires },
  }
}

/** Slides a session (and its expiry) when its last move is over an hour old; null when nothing to write. */
export function touchSession(db: D1Database, s: Session, now = Date.now()): D1PreparedStatement | null {
  if (now - Date.parse(s.lastSeenAt) < SESSION_TOUCH_MS) return null
  return db.prepare('UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id_hash = ?').bind(iso(now), iso(now + SESSION_TTL_MS), s.idHash)
}

/** Sign-out of this browser: deletes the session of this id (no-op for an unknown one). */
export async function deleteSession(db: D1Database, token: string | null): Promise<void> {
  if (!token || !TOKEN_RE.test(token)) return
  await db.prepare('DELETE FROM sessions WHERE id_hash = ?').bind(await sha256Hex(token)).run()
}

/** Every session of a person (sign out everywhere, a disabled user). */
export const deleteUserSessions = (db: D1Database, userId: number) =>
  db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(requireUserId(userId))
