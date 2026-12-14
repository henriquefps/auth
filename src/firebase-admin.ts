// The app keeps no Firebase Auth user. A Google sign-in through the Firebase JS SDK creates a user record in Firebase
// (e-mail, name, photo, uid), refused sign-ins included; the app's own account is the D1 row and its session. So after
// every Google sign-in (accepted or refused) and at account deletion, the record is deleted through the Identity
// Toolkit REST API (accounts:delete; accounts:lookup by e-mail first at account deletion), with an access token of the
// FIREBASE_SERVICE_ACCOUNT service account (role roles/firebaseauth.admin, scope identitytoolkit).
//
// Never blocking: it runs after the answer (waitUntil). The target is written to firebase_deletions FIRST and the row
// deleted only when Firebase confirms (or says the user does not exist), so a failure, a timeout or a cut-short
// invocation leaves the row, and the cron retries it (retryFirebaseDeletions: fewest attempts first, so a row that
// keeps failing never blocks newer ones; at MAX_ATTEMPTS the row is deleted, the sweep covers it). And the cron sweeps
// Firebase itself (sweepFirebaseUsers): every user record older than SWEEP_AFTER_MS is deleted, so a record of a
// sign-in that never reached the app (the tab closed between Google and the Worker) never stays either. Without the
// secret (local, tests) all of it is off and nothing is recorded.
import { b64url } from './crypto.ts'
import type { AuthEnv as Env } from './types.ts'

export const IDENTITY_SCOPE = 'https://www.googleapis.com/auth/identitytoolkit'
export const OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token'
export const identityBase = (projectId: string) => `https://identitytoolkit.googleapis.com/v1/projects/${projectId}`
/** Retries per row before the cron leaves it alone (it stays visible in D1 with its last error). */
export const MAX_ATTEMPTS = 20
/** Rows retried per cron run (each: 1 D1 read + up to 3 requests + 1 D1 write). */
export const RETRY_PER_RUN = 5
/** The sweep leaves records younger than this alone (a sign-in in progress has not reached the Worker yet). */
export const SWEEP_AFTER_MS = 10 * 60_000
/** Records read (and at most deleted, in one accounts:batchDelete) per cron run. */
export const SWEEP_LIMIT = 500
const TOKEN_MAX_AGE_MS = 55 * 60_000
const TOKEN_MARGIN_MS = 5 * 60_000

export interface ServiceAccount { client_email: string; private_key: string; private_key_id?: string; project_id?: string }
interface AccessToken { token: string; useUntil: number }

/** The FIREBASE_SERVICE_ACCOUNT secret (the JSON key file), or null when missing or unusable. */
export function parseServiceAccount(raw: string | undefined | null): ServiceAccount | null {
  if (!raw) return null
  try {
    const sa = JSON.parse(raw)
    if (typeof sa?.client_email !== 'string' || typeof sa?.private_key !== 'string' || !sa.private_key.includes('PRIVATE KEY')) return null
    return sa as ServiceAccount
  } catch {
    return null
  }
}

function pemToDer(pem: string): Uint8Array {
  const bin = atob(pem.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, '').replace(/\\n/g, '').replace(/\s+/g, ''))
  return Uint8Array.from(bin, (c) => c.charCodeAt(0))
}

/** One request: a signed service-account JWT (RFC 7523) for an access token of `scope`. Throws on any failure. */
async function exchangeJwt(sa: ServiceAccount, nowMs: number, fetchImpl: typeof fetch, scope: string): Promise<AccessToken> {
  const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)))
  const iat = Math.floor(nowMs / 1000)
  const input = `${enc({ alg: 'RS256', typ: 'JWT', ...(sa.private_key_id ? { kid: sa.private_key_id } : {}) })}.${enc({ iss: sa.client_email, sub: sa.client_email, scope, aud: OAUTH_TOKEN_URL, iat, exp: iat + 3600 })}`
  const key = await crypto.subtle.importKey('pkcs8', pemToDer(sa.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'])
  const assertion = `${input}.${b64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(input)))}`
  const res = await fetchImpl(OAUTH_TOKEN_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString(),
    signal: AbortSignal.timeout(8000),
  })
  let data: any = null
  try { data = await res.json() } catch {}
  if (!res.ok || typeof data?.access_token !== 'string') throw new Error(`oauth ${res.status} ${String(data?.error ?? '').slice(0, 60)}`.trim())
  const life = Number(data.expires_in) > 0 ? Number(data.expires_in) * 1000 : 3600_000
  return { token: data.access_token, useUntil: nowMs + Math.min(TOKEN_MAX_AGE_MS, life - TOKEN_MARGIN_MS) }
}

export interface FirebaseTarget { uid?: string | null; email?: string | null }
export interface FirebaseAdminDeps { fetch?: typeof fetch; now?: () => number }

// The access token in this isolate's memory, per service account.
const memory = new Map<string, AccessToken>()
export const resetFirebaseAdminMemory = () => memory.clear()

async function accessToken(sa: ServiceAccount, f: typeof fetch, now: number): Promise<string> {
  const t = memory.get(sa.client_email)
  if (t && t.useUntil > now) return t.token
  const fresh = await exchangeJwt(sa, now, f, IDENTITY_SCOPE)
  memory.set(sa.client_email, fresh)
  return fresh.token
}

async function call(projectId: string, f: typeof fetch, token: string, method: 'lookup' | 'delete' | 'query' | 'batchDelete', body: unknown): Promise<{ status: number; data: any }> {
  // f is called as a plain function (never through an object: workerd throws "Illegal invocation" on a detached
  // native fetch called with another `this`).
  const res = await f(`${identityBase(projectId)}/accounts:${method}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(8000),
    redirect: 'manual',
  })
  let data: any = null
  try { data = await res.json() } catch {}
  return { status: res.status, data }
}

const gone = (r: { status: number; data: any }) => r.status === 400 && /USER_NOT_FOUND/.test(String(r.data?.error?.message ?? ''))

/** Deletes the Firebase user(s) of a uid or an e-mail. Throws on any failure (never with the e-mail in the message). */
export async function deleteFirebaseUser(projectId: string, sa: ServiceAccount, target: FirebaseTarget, f: typeof fetch, now: number): Promise<void> {
  const token = await accessToken(sa, f, now)
  let uids = target.uid ? [target.uid] : []
  if (!target.uid && target.email) {
    const r = await call(projectId, f, token, 'lookup', { email: [target.email] })
    if (r.status !== 200) throw new Error(`lookup ${r.status}`)
    uids = (Array.isArray(r.data?.users) ? r.data.users : []).map((u: { localId?: string }) => u.localId).filter((x: unknown): x is string => typeof x === 'string')
  }
  for (const localId of uids) {
    const r = await call(projectId, f, token, 'delete', { localId })
    if (r.status !== 200 && !gone(r)) {
      if (r.status === 401) memory.delete(sa.client_email)
      throw new Error(`delete ${r.status} ${String(r.data?.error?.message ?? '').slice(0, 60)}`.trim())
    }
  }
}

/**
 * Records the target, then tries once. 'deleted' (row gone), 'queued' (failed: the cron retries) or 'off' (no
 * service account configured: nothing recorded). Never throws.
 */
export async function forgetFirebaseUser(projectId: string, env: Partial<Env>, db: D1Database, target: FirebaseTarget, deps: FirebaseAdminDeps = {}): Promise<'deleted' | 'queued' | 'off'> {
  const sa = parseServiceAccount(env.FIREBASE_SERVICE_ACCOUNT)
  if (!sa || (!target.uid && !target.email)) return 'off'
  const now = (deps.now ?? Date.now)()
  let id: number | undefined
  try {
    id = (await db.prepare('INSERT INTO firebase_deletions (uid, email, created_at) VALUES (?, ?, ?) RETURNING id')
      .bind(target.uid ? String(target.uid).slice(0, 128) : null, target.uid ? null : target.email ?? null, new Date(now).toISOString()).first<{ id: number }>())?.id
    await deleteFirebaseUser(projectId, sa, target, deps.fetch ?? globalThis.fetch, now)
    if (id) await db.prepare('DELETE FROM firebase_deletions WHERE id = ?').bind(id).run()
    return 'deleted'
  } catch (e) {
    console.error('firebase user deletion:', (e as Error).message)
    if (id) await db.prepare('UPDATE firebase_deletions SET attempts = attempts + 1, last_error = ? WHERE id = ?').bind(String((e as Error).message).slice(0, 200), id).run().catch(() => {})
    return 'queued'
  }
}

/** After a failed retry: a row at MAX_ATTEMPTS is deleted, uid or not (the sweep removes that Firebase user anyway). */
const giveUpStatement = (db: D1Database, id: number) =>
  db.prepare('DELETE FROM firebase_deletions WHERE id = ? AND attempts >= ?').bind(id, MAX_ATTEMPTS)

/** Cron: retries the pending deletions (fewest attempts first, then oldest; RETRY_PER_RUN at most). */
export async function retryFirebaseDeletions(projectId: string, env: Partial<Env>, db: D1Database, deps: FirebaseAdminDeps = {}): Promise<{ deleted: number; failed: number }> {
  const out = { deleted: 0, failed: 0 }
  const sa = parseServiceAccount(env.FIREBASE_SERVICE_ACCOUNT)
  if (!sa) return out
  const { results } = await db.prepare('SELECT id, uid, email FROM firebase_deletions WHERE attempts < ? ORDER BY attempts, id LIMIT ?')
    .bind(MAX_ATTEMPTS, RETRY_PER_RUN).all<{ id: number; uid: string | null; email: string | null }>()
  for (const r of results) {
    try {
      await deleteFirebaseUser(projectId, sa, r, deps.fetch ?? globalThis.fetch, (deps.now ?? Date.now)())
      await db.prepare('DELETE FROM firebase_deletions WHERE id = ?').bind(r.id).run()
      out.deleted++
    } catch (e) {
      out.failed++
      await db.batch([
        db.prepare('UPDATE firebase_deletions SET attempts = attempts + 1, last_error = ? WHERE id = ?').bind(String((e as Error).message).slice(0, 200), r.id),
        giveUpStatement(db, r.id),
      ]).catch(() => {})
    }
  }
  return out
}

/**
 * Cron: lists the project's Firebase users (accounts:query) and deletes every record created more than
 * SWEEP_AFTER_MS ago (accounts:batchDelete, force). The app keeps none, so anything there is left over. Requests: the
 * token exchange (when not cached), one query, one batch delete. Never throws.
 */
export async function sweepFirebaseUsers(projectId: string, env: Partial<Env>, deps: FirebaseAdminDeps = {}): Promise<{ found: number; deleted: number; failed: number }> {
  const out = { found: 0, deleted: 0, failed: 0 }
  const sa = parseServiceAccount(env.FIREBASE_SERVICE_ACCOUNT)
  if (!sa) return out
  const f = deps.fetch ?? globalThis.fetch
  const now = (deps.now ?? Date.now)()
  try {
    const token = await accessToken(sa, f, now)
    const q = await call(projectId, f, token, 'query', { returnUserInfo: true, limit: String(SWEEP_LIMIT) })
    if (q.status !== 200) throw new Error(`query ${q.status}`)
    const old = (Array.isArray(q.data?.userInfo) ? q.data.userInfo : [])
      .filter((u: { localId?: unknown; createdAt?: unknown }) => typeof u.localId === 'string' && Number(u.createdAt) > 0 && now - Number(u.createdAt) > SWEEP_AFTER_MS)
      .map((u: { localId: string }) => u.localId)
    out.found = old.length
    if (!old.length) return out
    const d = await call(projectId, f, token, 'batchDelete', { localIds: old, force: true })
    if (d.status !== 200) throw new Error(`batchDelete ${d.status}`)
    out.failed = Array.isArray(d.data?.errors) ? d.data.errors.length : 0
    out.deleted = old.length - out.failed
  } catch (e) {
    console.error('firebase sweep:', (e as Error).message)
  }
  return out
}
