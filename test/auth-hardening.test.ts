// The security review of the sign-in : ?next= normalisation, the
// rate limiter's reads (indexes, occasional cleanup, junk costs no D1), IPv6 /64 buckets, daily caps per address and
// overall, Firebase user records deleted (and retried by the cron), the sign-out-everywhere hook with a disabled user,
// the last-admin race, the JWKS cache under an outage, the proxy's 502, the audit redaction at account deletion, the
// capped body read.
import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { createJwksCache, JWKS_NEGATIVE_MS, JWKS_STALE_MAX_MS } from '../src/jwt.ts'
import { GOOGLE_JWKS_URL } from '../src/google.ts'
import { identityBase, IDENTITY_SCOPE, MAX_ATTEMPTS, OAUTH_TOKEN_URL, resetFirebaseAdminMemory, retryFirebaseDeletions, SWEEP_AFTER_MS, sweepFirebaseUsers } from '../src/firebase-admin.ts'
import { ipBucket } from '../src/origin.ts'
import { CLEANUP_EVERY, LIMITS, consume, limit } from '../src/rate-limit.ts'
import { DEFAULT_DAILY_SEND_CAP } from '../src/settings.ts'
import { SITEVERIFY_URL, TURNSTILE_ACTION } from '../src/turnstile.ts'
import { MAX_BODY_BYTES } from '../src/http.ts'
import { safeNextPath } from '../src/next-path.ts'
import type { EmailMessage } from '../src/email.ts'
import type { AuthEnv } from '../src/types.ts'
import { auth, handle, newUser, OWNER, person, PROD, PROJECT as FIREBASE_PROJECT_ID, signedOutEverywhereCalls } from './helpers.ts'

const db = () => env.DB
const IDENTITY_BASE = identityBase(FIREBASE_PROJECT_ID)
const scheduled = (e: AuthEnv, deps: { fetch?: typeof fetch }) => auth.scheduled(e, deps)

// ---------------------------------------------------------------- fakes

const gen = () => crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']) as Promise<CryptoKeyPair>
const googleKeys = await gen()
const jwk = { ...(await crypto.subtle.exportKey('jwk', googleKeys.publicKey) as JsonWebKey), kid: 'google-kid', alg: 'RS256', use: 'sig' }
const b64url = (b: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)))
const dec = (s: string) => JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0))))
async function idToken(email: string, uid = 'uid-' + email.split('@')[0]) {
  const now = Math.floor(Date.now() / 1000)
  const h = enc({ alg: 'RS256', kid: 'google-kid', typ: 'JWT' })
  const p = enc({ iss: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`, aud: FIREBASE_PROJECT_ID, auth_time: now - 5, sub: uid, iat: now - 5, exp: now + 3600, email, email_verified: true, firebase: { sign_in_provider: 'google.com' } })
  return `${h}.${p}.${b64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', googleKeys.privateKey, new TextEncoder().encode(`${h}.${p}`)))}`
}
const jwks = createJwksCache({ fetchImpl: async (url: RequestInfo | URL) => (String(url) === GOOGLE_JWKS_URL ? Response.json({ keys: [jwk] }) : new Response('no', { status: 404 })) })

// A service account for the Identity Toolkit calls.
const saKeys = await gen()
const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', saKeys.privateKey) as ArrayBuffer)
const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(String.fromCharCode(...pkcs8)).match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n`
const SA = JSON.stringify({ type: 'service_account', project_id: 'example-project', private_key_id: 'kid-1', private_key: pem, client_email: 'auth-sa@example-project.iam.gserviceaccount.com' })

/** A fake Google for the Identity Toolkit (token endpoint, accounts:lookup, accounts:delete) and Turnstile. */
function fakeIdentity(opts: { deleteStatus?: () => number; users?: Record<string, string[]>; all?: { localId: string; createdAt: string }[] } = {}) {
  const calls: { url: string; body: any; auth: string | null }[] = []
  // Like workerd's native fetch: "Illegal invocation" when called with a foreign `this` (the bug of PR #18).
  const fetch = (async function (this: unknown, input: RequestInfo | URL, init: RequestInit = {}) {
    if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation: function called with incorrect `this` reference.')
    const url = String(input)
    if (url === SITEVERIFY_URL) return Response.json({ success: true, hostname: 'example.com', action: TURNSTILE_ACTION })
    const raw = String(init.body ?? '')
    const body = url === OAUTH_TOKEN_URL ? Object.fromEntries(new URLSearchParams(raw)) : JSON.parse(raw || '{}')
    calls.push({ url, body, auth: new Headers(init.headers).get('authorization') })
    if (url === OAUTH_TOKEN_URL) return Response.json({ access_token: 'ya29.identity', expires_in: 3599 })
    if (url === `${IDENTITY_BASE}/accounts:lookup`) {
      const ids = opts.users?.[body.email?.[0]] ?? []
      return Response.json(ids.length ? { users: ids.map((localId) => ({ localId })) } : {})
    }
    if (url === `${IDENTITY_BASE}/accounts:query`) return Response.json({ recordsCount: String(opts.all?.length ?? 0), userInfo: opts.all ?? [] })
    if (url === `${IDENTITY_BASE}/accounts:batchDelete`) return Response.json({})
    if (url === `${IDENTITY_BASE}/accounts:delete`) {
      const status = opts.deleteStatus?.() ?? 200
      return status === 200 ? Response.json({}) : Response.json({ error: { message: 'BACKEND_ERROR' } }, { status })
    }
    throw new Error(`unexpected fetch ${url}`)
  }) as unknown as typeof globalThis.fetch
  return { fetch, calls, batchDeleted: () => calls.filter((c) => c.url.endsWith('accounts:batchDelete')).flatMap((c) => c.body.localIds), deletes: () => calls.filter((c) => c.url.endsWith('accounts:delete')).map((c) => c.body.localId) }
}

async function call(method: string, path: string, body?: unknown, o: { cookie?: string; ip?: string; fetch?: typeof fetch; env?: Record<string, unknown>; headers?: Record<string, string>; email?: { send(m: EmailMessage): Promise<void> }; now?: () => number; random?: () => number; dbOverride?: unknown } = {}) {
  const headers: Record<string, string> = { ...(method !== 'GET' ? { 'content-type': 'application/json' } : {}), ...o.headers }
  if (o.cookie) headers.cookie = o.cookie
  if (o.ip) headers['cf-connecting-ip'] = o.ip
  const pending: Promise<unknown>[] = []
  const e = { ...env, TURNSTILE_SECRET_KEY: 'real-secret', ...o.env } as any
  if (o.dbOverride) e.DB = o.dbOverride
  const res = await handle(new Request(PROD + path, { method, headers, body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body) }), e,
    { waitUntil: (p) => { pending.push(p) } }, { jwks, fetch: o.fetch, email: o.email, now: o.now, random: o.random })
  await Promise.all(pending)
  const text = await res.text()
  let json: any = null
  try { json = JSON.parse(text) } catch {}
  return { status: res.status, json, text, cookie: res.headers.get('set-cookie') }
}
const jar = (c: string | null) => c!.split(';')[0]

// ---------------------------------------------------------------- 1. ?next=

describe('safeNextPath: the returned path is what is checked', () => {
  it('normalisation never yields another host (dot segments, encoded dots, backslashes, tabs, newlines)', () => {
    for (const bad of ['/.//evil.com', '/a/..//evil.com', '/%2e//evil.com', '/%2E%2E//evil.com', '/./\\evil.com', '/.\\/evil.com',
      '/\tevil.com', '/\t/evil.com', '/\n/evil.com', '/\r//evil.com', '/a/../..//evil.com', '/.//evil.com?x=1#y', '/%09/evil.com']) {
      const out = safeNextPath(bad)
      expect(out, JSON.stringify(bad)).not.toMatch(/^\/\//)
      expect(new URL(out, PROD).origin, JSON.stringify(bad)).toBe(PROD)
    }
    expect(safeNextPath('/.//evil.com')).toBe('/')
    expect(safeNextPath('/a/..//evil.com')).toBe('/')
    expect(safeNextPath('/%2e//evil.com')).toBe('/')
    // Ordinary paths still pass, normalised.
    expect(safeNextPath('/a/../looks/3')).toBe('/looks/3')
    expect(safeNextPath('/i/12?c=3#cores')).toBe('/i/12?c=3#cores')
  })
})

// ---------------------------------------------------------------- 2. rate limiter reads

describe('rate limiter: bounded reads, junk costs nothing', () => {
  it('the cleanup and the counts read through indexes (EXPLAIN QUERY PLAN), never a full scan', async () => {
    const plan = async (sql: string, ...args: unknown[]) => (await db().prepare(`EXPLAIN QUERY PLAN ${sql}`).bind(...args).all<{ detail: string }>()).results.map((r) => r.detail).join(' | ')
    const cleanup = await plan('DELETE FROM auth_rate_events WHERE created_at < ?', 1)
    expect(cleanup).toMatch(/USING (COVERING )?INDEX idx_auth_rate_events_created/)
    expect(cleanup).not.toMatch(/^SCAN auth_rate_events$/m)
    const count = await plan('SELECT COUNT(*) FROM auth_rate_events e WHERE e.bucket = ? AND e.created_at > ?', 'b', 1)
    expect(count).toMatch(/USING (COVERING )?INDEX idx_auth_rate_events /)
  })

  it('the cleanup runs about once in CLEANUP_EVERY accepted attempts, not on every one', async () => {
    const old = Date.now() - 2 * 86400_000
    await db().prepare("INSERT INTO auth_rate_events (bucket, created_at) VALUES ('old', ?)").bind(new Date(old).toISOString()).run()
    const l = await limit('signInPerIp', '198.51.100.1', 'salt')
    await consume(db(), [l], { random: () => 0.5 }) // 0.5 * 50 >= 1: no cleanup
    expect(await db().prepare("SELECT COUNT(*) n FROM auth_rate_events WHERE bucket = 'old'").first()).toEqual({ n: 1 })
    await consume(db(), [l], { random: () => 0.01 }) // 0.5 < 1: cleanup
    expect(await db().prepare("SELECT COUNT(*) n FROM auth_rate_events WHERE bucket = 'old'").first()).toEqual({ n: 0 })
    expect(CLEANUP_EVERY).toBeGreaterThanOrEqual(20)
  })

  it('a malformed link token or ID token answers without a single D1 call', async () => {
    const noDb = new Proxy({}, { get() { throw new Error('D1 touched') } })
    for (const token of [undefined, '', 'x', 'A'.repeat(44), 'A'.repeat(42) + '!', 12]) {
      const r = await call('POST', '/api/auth/email/verify', { token }, { dbOverride: noDb })
      expect(r.status, String(token)).toBe(400)
      expect(r.json.code).toBe('invalid_link')
    }
    for (const idToken of [undefined, '', 'abc', 'a.b', 'a.b.c.d', 'a.b.c!', 'a'.repeat(9000) + '.b.c', { x: 1 }]) {
      const r = await call('POST', '/api/auth/google', { idToken }, { dbOverride: noDb })
      expect(r.status, String(idToken).slice(0, 20)).toBe(401)
    }
    expect(await db().prepare('SELECT COUNT(*) n FROM auth_rate_events').first()).toEqual({ n: 0 })
  })

  it('IPv6 counts per /64: one client cannot rotate through its own addresses', async () => {
    expect(ipBucket('203.0.113.9')).toBe('203.0.113.9')
    expect(ipBucket('2001:db8:1:2::1')).toBe('2001:db8:1:2::/64')
    expect(ipBucket('2001:0db8:0001:0002:ffff:eeee:dddd:cccc')).toBe('2001:db8:1:2::/64')
    expect(ipBucket('2001:db8:1:3::1')).toBe('2001:db8:1:3::/64')
    expect(ipBucket('::ffff:203.0.113.9')).toBe('203.0.113.9')
    expect(ipBucket('::1')).toBe('0:0:0:0::/64')
    expect((await limit('signInPerIp', '2001:db8:1:2::1', 'salt')).bucket).toBe((await limit('signInPerIp', '2001:db8:1:2:aaaa:bbbb:cccc:dddd', 'salt')).bucket)
    expect((await limit('signInPerIp', '2001:db8:1:2::1', 'salt')).bucket).not.toBe((await limit('signInPerIp', '2001:db8:1:3::1', 'salt')).bucket)
    // Through the route: 60 Google sign-ins from many addresses of one /64, then 429 for the whole /64.
    for (let i = 0; i < LIMITS.signInPerIp.max; i++) await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { ip: `2001:db8:1:2::${(i + 1).toString(16)}` })
    expect((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { ip: '2001:db8:1:2:ffff::1' })).status).toBe(429)
    expect((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { ip: '2001:db8:1:99::1' })).status).toBe(200)
  })
})

// ---------------------------------------------------------------- 3. daily caps

describe('magic-link daily caps', () => {
  const mail = () => {
    const sent: EmailMessage[] = []
    return { sent, sender: { async send(m: EmailMessage) { sent.push(m) } } }
  }
  const ident = fakeIdentity()

  it(`at most ${LIMITS.emailPerAddressDay.max} links a day to one address, even spread over the hours`, async () => {
    const m = mail()
    const t0 = Date.now()
    let n = 0
    for (let hour = 0; hour < 3; hour++) {
      for (let i = 0; i < LIMITS.emailPerAddress.max; i++) {
        const r = await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 't' }, { fetch: ident.fetch, email: m.sender, now: () => t0 + hour * 3600_000 + i * 1000, ip: `198.51.100.${hour * 10 + i}` })
        if (r.status === 200) n++
        else expect(r.json.code).toBe('rate_limited')
      }
    }
    expect(n).toBe(LIMITS.emailPerAddressDay.max)
    expect(m.sent).toHaveLength(LIMITS.emailPerAddressDay.max)
  })

  it(`the app sends at most ${DEFAULT_DAILY_SEND_CAP} links a day overall: then "tente mais tarde" for everyone, nothing sent`, async () => {
    const m = mail()
    await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 't' }, { fetch: ident.fetch, email: m.sender })
    expect(m.sent).toHaveLength(1)
    expect(await db().prepare("SELECT COUNT(*) n FROM auth_rate_events WHERE bucket = 'emailSent:global'").first()).toEqual({ n: 1 }) // a send is recorded
    const now = Date.now()
    await db().batch(Array.from({ length: DEFAULT_DAILY_SEND_CAP - 1 }, (_, i) => db().prepare("INSERT INTO auth_rate_events (bucket, created_at) VALUES ('emailSent:global', ?)").bind(new Date(now - i * 1000).toISOString())))
    for (const email of [OWNER, 'estranha@example.com']) {
      const r = await call('POST', '/api/auth/email', { email, turnstileToken: 't' }, { fetch: ident.fetch, email: m.sender, ip: '203.0.113.50' })
      expect(r.status).toBe(429)
      expect(r.json.code).toBe('daily_limit')
    }
    expect(m.sent).toHaveLength(1)
    // A day later the window has moved on.
    expect((await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 't' }, { fetch: ident.fetch, email: m.sender, now: () => now + 86400_000 + 60_000, ip: '203.0.113.51' })).status).toBe(200)
  })
})

// ---------------------------------------------------------------- 4. Firebase user records

describe('the app keeps no Firebase user record', () => {
  const saEnv = { FIREBASE_SERVICE_ACCOUNT: SA }

  it('after a Google sign-in, accepted or refused, the Firebase user is deleted (identitytoolkit scope)', async () => {
    resetFirebaseAdminMemory()
    const g = fakeIdentity()
    expect((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER, 'uid-owner') }, { fetch: g.fetch, env: saEnv })).status).toBe(200)
    expect((await call('POST', '/api/auth/google', { idToken: await idToken('estranha@example.com', 'uid-stranger') }, { fetch: g.fetch, env: saEnv })).status).toBe(403)
    expect(g.deletes()).toEqual(['uid-owner', 'uid-stranger'])
    const tokenCall = g.calls.find((c) => c.url === OAUTH_TOKEN_URL)!
    expect(dec(tokenCall.body.assertion.split('.')[1]).scope).toBe(IDENTITY_SCOPE)
    expect(g.calls.filter((c) => c.url.startsWith(IDENTITY_BASE)).every((c) => c.auth === 'Bearer ya29.identity')).toBe(true)
    expect(await db().prepare('SELECT COUNT(*) n FROM firebase_deletions').first()).toEqual({ n: 0 })
  })

  it('a failed deletion never blocks the sign-in; it stays recorded and the cron retries it', async () => {
    resetFirebaseAdminMemory()
    let status = 503
    const g = fakeIdentity({ deleteStatus: () => status })
    const errors = console.error
    console.error = () => {}
    try {
      expect((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER, 'uid-owner') }, { fetch: g.fetch, env: saEnv })).status).toBe(200)
    } finally {
      console.error = errors
    }
    expect(await db().prepare('SELECT uid, email, attempts, last_error FROM firebase_deletions').first()).toEqual({ uid: 'uid-owner', email: null, attempts: 1, last_error: expect.stringMatching(/delete 503/) })
    status = 200
    await scheduled({ ...env, FIREBASE_SERVICE_ACCOUNT: SA } as AuthEnv, { fetch: g.fetch })
    expect(await db().prepare('SELECT COUNT(*) n FROM firebase_deletions').first()).toEqual({ n: 0 })
    expect(g.deletes()).toEqual(['uid-owner', 'uid-owner'])
  })

  it('account deletion looks the e-mail up in Firebase and deletes what it finds', async () => {
    resetFirebaseAdminMemory()
    await newUser('friend@example.com')
    const g = fakeIdentity({ users: { 'friend@example.com': ['uid-friend'] } })
    const c = jar((await call('POST', '/api/auth/google', { idToken: await idToken('friend@example.com', 'uid-friend') }, { fetch: g.fetch, env: saEnv })).cookie)
    const r = await call('DELETE', '/api/me', { confirmEmail: 'friend@example.com' }, { cookie: c, fetch: g.fetch, env: saEnv })
    expect(r.status).toBe(204)
    expect(g.calls.find((x) => x.url.endsWith('accounts:lookup'))!.body).toEqual({ email: ['friend@example.com'] })
    expect(g.deletes()).toEqual(['uid-friend', 'uid-friend'])
    expect(await db().prepare('SELECT COUNT(*) n FROM firebase_deletions').first()).toEqual({ n: 0 })
  })

  it('without the service account (local, tests) it is off and records nothing', async () => {
    const g = fakeIdentity()
    expect((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { fetch: g.fetch })).status).toBe(200)
    expect(g.calls).toEqual([])
    expect(await db().prepare('SELECT COUNT(*) n FROM firebase_deletions').first()).toEqual({ n: 0 })
  })
})

// ---------------------------------------------------------------- 5. the app's sign-out-everywhere hook

describe('signed out everywhere / disabled: the app\'s hook runs in the same batch', () => {
  it('"sign out everywhere" and an admin disabling a user both run it', async () => {
    signedOutEverywhereCalls.length = 0
    expect((await person(OWNER).call('POST', '/api/auth/logout-all')).status).toBe(204)
    const friend = await newUser('friend@example.com')
    expect((await person(OWNER).call('POST', `/api/admin/users/${friend.id}/disable`, { disabled: true })).status).toBe(200)
    expect(signedOutEverywhereCalls).toEqual([1, friend.id])
    expect(await db().prepare('SELECT COUNT(*) n FROM sessions WHERE user_id = ?').bind(friend.id).first()).toEqual({ n: 0 })
  })
})

// ---------------------------------------------------------------- 7. last admin

describe('the last admin', () => {
  it('two admins deleting their accounts at once: exactly one goes, one admin always stays', async () => {
    // Two admins (the owner is made a plain user here; the per-test reset makes it admin again).
    await newUser('ana@example.com')
    await newUser('bia@example.com')
    await db().batch([
      db().prepare("UPDATE users SET role = 'admin' WHERE email IN ('ana@example.com', 'bia@example.com')"),
      db().prepare("UPDATE users SET role = 'user' WHERE id = 1"),
    ])
    const A = person('ana@example.com'), B = person('bia@example.com')
    const [a, b] = await Promise.all([A.call('DELETE', '/api/me', { confirmEmail: 'ana@example.com' }), B.call('DELETE', '/api/me', { confirmEmail: 'bia@example.com' })])
    expect([a.status, b.status].sort()).toEqual([204, 409])
    expect(await db().prepare("SELECT COUNT(*) n FROM users WHERE role = 'admin'").first()).toEqual({ n: 1 })
  })
})

// ---------------------------------------------------------------- 8. JWKS outage

describe('JWKS cache under an outage', () => {
  function jwksWith() {
    let t = 1_000_000
    let up = true
    let fetches = 0
    const cache = createJwksCache({
      now: () => t,
      fetchImpl: async () => {
        fetches++
        await new Promise((r) => setTimeout(r, 5))
        return up ? Response.json({ keys: [jwk] }) : new Response('down', { status: 503 })
      },
    })
    return { cache, advance: (ms: number) => { t += ms }, setUp: (v: boolean) => { up = v }, fetches: () => fetches }
  }

  it('concurrent fetches of one URL share one request', async () => {
    const j = jwksWith()
    const keys = await Promise.all(Array.from({ length: 5 }, () => j.cache.key(GOOGLE_JWKS_URL, 'google-kid')))
    expect(keys.every((k) => k !== null)).toBe(true)
    expect(j.fetches()).toBe(1)
  })

  it('a failed refresh keeps the cached keys (bounded), and a failure is not retried for a short while', async () => {
    const j = jwksWith()
    expect(await j.cache.key(GOOGLE_JWKS_URL, 'google-kid')).not.toBeNull()
    j.setUp(false)
    j.advance(3600_000 + 1)
    expect(await j.cache.key(GOOGLE_JWKS_URL, 'google-kid')).not.toBeNull() // stale-while-error
    const n = j.fetches()
    expect(await j.cache.key(GOOGLE_JWKS_URL, 'google-kid')).not.toBeNull()
    expect(j.fetches()).toBe(n) // negative cache: no new request within JWKS_NEGATIVE_MS
    j.advance(JWKS_STALE_MAX_MS + JWKS_NEGATIVE_MS)
    await expect(j.cache.key(GOOGLE_JWKS_URL, 'google-kid')).rejects.toMatchObject({ status: 503 }) // too old now
    j.setUp(true)
    j.advance(JWKS_NEGATIVE_MS + 1)
    expect(await j.cache.key(GOOGLE_JWKS_URL, 'google-kid')).not.toBeNull()
  })

  it('with nothing cached, an outage answers 503 without a request per attempt', async () => {
    const j = jwksWith()
    j.setUp(false)
    await expect(j.cache.key(GOOGLE_JWKS_URL, 'google-kid')).rejects.toMatchObject({ status: 503 })
    await expect(j.cache.key(GOOGLE_JWKS_URL, 'google-kid')).rejects.toMatchObject({ status: 503 })
    expect(j.fetches()).toBe(1)
  })
})

// ---------------------------------------------------------------- 9. smaller

describe('smaller items', () => {
  it('the Firebase helper proxy answers 502 when firebaseapp.com cannot be reached', async () => {
    const errors = console.error
    console.error = () => {}
    try {
      const res = await handle(new Request(`${PROD}/__/auth/handler`), env, { waitUntil: () => {} }, { fetch: (async () => { throw new Error('connect failed') }) as unknown as typeof fetch })
      expect(res.status).toBe(502)
    } finally {
      console.error = errors
    }
  })

  it('account deletion redacts the e-mail from the admin audit (invite target, disable details)', async () => {
    const friend = await newUser('friend@example.com')
    const A = person(OWNER)
    await db().prepare("INSERT INTO admin_actions (admin_user_id, action, target, details, at) VALUES (1, 'invite_add', 'invite:friend@example.com', '{}', '2030-01-01T00:00:00.000Z')").run()
    expect((await A.call('POST', `/api/admin/users/${friend.id}/disable`, { disabled: true })).status).toBe(200)
    expect((await A.call('POST', `/api/admin/users/${friend.id}/disable`, { disabled: false })).status).toBe(200)
    expect((await person('friend@example.com').call('DELETE', '/api/me', { confirmEmail: 'friend@example.com' })).status).toBe(204)
    const text = JSON.stringify((await db().prepare('SELECT target, details FROM admin_actions').all()).results)
    expect(text).not.toContain('friend@example.com')
    expect((await A.call('GET', '/api/admin/actions')).text).not.toContain('friend@example.com')
  })

  it('a body over the limit is refused without being read whole (declared or streamed)', async () => {
    const big = JSON.stringify({ email: 'a'.repeat(MAX_BODY_BYTES + 10) })
    const declared = await call('POST', '/api/auth/email', big, { headers: { 'content-length': String(big.length) } })
    expect(declared.status).toBe(413)
    // No Content-Length (a stream): cut as soon as it goes over.
    let pulled = 0
    const stream = new ReadableStream({
      pull(ctrl) {
        pulled++
        if (pulled > 100) return ctrl.close()
        ctrl.enqueue(new TextEncoder().encode('a'.repeat(64_000)))
      },
    })
    const res = await handle(new Request(`${PROD}/api/auth/email`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: stream, duplex: 'half' } as RequestInit),
      { ...env } as AuthEnv, { waitUntil: () => {} })
    expect(res.status).toBe(413)
    expect(pulled).toBeLessThan(10)
  })
})

// ---------------------------------------------------------------- follow-ups after the cutover

describe('the cron sweeps Firebase and retries fairly', () => {
  const saEnv = { FIREBASE_SERVICE_ACCOUNT: SA }

  it('deletes every Firebase user record older than 10 minutes (one batchDelete), leaves newer ones', async () => {
    resetFirebaseAdminMemory()
    const now = Date.now()
    const g = fakeIdentity({ all: [
      { localId: 'abandoned', createdAt: String(now - SWEEP_AFTER_MS - 60_000) },
      { localId: 'old', createdAt: String(now - 86400_000) },
      { localId: 'in-progress', createdAt: String(now - 60_000) },
    ] })
    expect(await sweepFirebaseUsers(FIREBASE_PROJECT_ID, saEnv, { fetch: g.fetch, now: () => now })).toEqual({ found: 2, deleted: 2, failed: 0 })
    expect(g.batchDeleted()).toEqual(['abandoned', 'old'])
    expect(g.calls.find((c) => c.url.endsWith('accounts:batchDelete'))!.body.force).toBe(true)
    // Through the cron, with the native-like fetch: no Illegal invocation.
    await scheduled({ ...env, FIREBASE_SERVICE_ACCOUNT: SA } as AuthEnv, { fetch: g.fetch })
    expect(g.calls.filter((c) => c.url.endsWith('accounts:query')).length).toBe(2)
    // Without the service account: nothing.
    expect(await sweepFirebaseUsers(FIREBASE_PROJECT_ID, {}, { fetch: g.fetch })).toEqual({ found: 0, deleted: 0, failed: 0 })
  })

  it('retries fewest attempts first (a failing row never blocks newer ones); at the max the e-mail is dropped', async () => {
    resetFirebaseAdminMemory()
    const T = new Date().toISOString()
    await db().batch([
      ...Array.from({ length: 6 }, (_, i) => db().prepare('INSERT INTO firebase_deletions (uid, created_at, attempts) VALUES (?, ?, 7)').bind(`stuck-${i}`, T)),
      db().prepare("INSERT INTO firebase_deletions (uid, created_at, attempts) VALUES ('new-one', ?, 0)").bind(T),
    ])
    let n = 0
    const g = fakeIdentity({ deleteStatus: () => (++n, 200) })
    await retryFirebaseDeletions(FIREBASE_PROJECT_ID, saEnv, db(), { fetch: g.fetch })
    expect(g.deletes()[0]).toBe('new-one')
    // A row that reaches MAX_ATTEMPTS is deleted, with a uid or not (the sweep covers Firebase anyway).
    await db().batch([
      db().prepare('DELETE FROM firebase_deletions'),
      db().prepare("INSERT INTO firebase_deletions (uid, email, created_at, attempts) VALUES ('u1', 'a@example.com', ?, ?)").bind(T, MAX_ATTEMPTS - 1),
      db().prepare("INSERT INTO firebase_deletions (email, created_at, attempts) VALUES ('b@example.com', ?, ?)").bind(T, MAX_ATTEMPTS - 1),
    ])
    const failing = fakeIdentity({ deleteStatus: () => 503, users: { 'b@example.com': ['ub'] } })
    const errors = console.error
    console.error = () => {}
    try {
      await retryFirebaseDeletions(FIREBASE_PROJECT_ID, saEnv, db(), { fetch: failing.fetch })
    } finally {
      console.error = errors
    }
    expect((await db().prepare('SELECT uid, email, attempts FROM firebase_deletions').all()).results).toEqual([])
  })
})

describe('junk of a valid shape writes nothing', () => {
  it('forged ID tokens (alg, kid, aud, iss, exp wrong; unsigned) are refused before any D1 call', async () => {
    const noDb = new Proxy({}, { get() { throw new Error('D1 touched') } })
    const now = Math.floor(Date.now() / 1000)
    const forge = (h: Record<string, unknown>, p: Record<string, unknown>) => `${enc({ alg: 'RS256', kid: 'k', ...h })}.${enc({
      aud: FIREBASE_PROJECT_ID, iss: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`, exp: now + 600, ...p })}.c2ln`
    for (const [name, t] of [
      ['alg none', forge({ alg: 'none' }, {})], ['HS256', forge({ alg: 'HS256' }, {})], ['no kid', forge({ kid: undefined }, {})],
      ['other aud', forge({}, { aud: 'x' })], ['other iss', forge({}, { iss: 'https://accounts.google.com' })], ['expired', forge({}, { exp: now - 3600 })],
      ['no exp', forge({}, { exp: undefined })], ['payload not JSON', `${enc({ alg: 'RS256', kid: 'k' })}.bm90IGpzb24.c2ln`],
    ] as const) {
      const r = await call('POST', '/api/auth/google', { idToken: t }, { dbOverride: noDb })
      expect(r.status, name).toBe(401)
    }
  })

  it('a plausible but unsigned token, or an unknown link token, reads but never writes', async () => {
    const now = Math.floor(Date.now() / 1000)
    const plausible = `${enc({ alg: 'RS256', kid: 'google-kid' })}.${enc({ aud: FIREBASE_PROJECT_ID, iss: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`, exp: now + 600 })}.c2ln`
    for (let i = 0; i < 5; i++) {
      expect((await call('POST', '/api/auth/google', { idToken: plausible })).status).toBe(401)
      expect((await call('POST', '/api/auth/email/verify', { token: 'C'.repeat(43) })).status).toBe(400)
    }
    expect(await db().prepare('SELECT (SELECT COUNT(*) FROM auth_rate_events) r, (SELECT COUNT(*) FROM sessions) s, (SELECT COUNT(*) FROM login_tokens) t').first()).toEqual({ r: 0, s: 0, t: 0 })
  })
})

describe('the daily magic-link cap is an admin setting', () => {
  it('default 90; the admin changes it (audited) and sees today\'s count; the form follows it', async () => {
    const A = person(OWNER)
    const before = (await A.call('GET', '/api/admin/invites')).json
    expect(before).toMatchObject({ magicLinkDailyCap: DEFAULT_DAILY_SEND_CAP, magicLinksSentToday: 0 })
    for (const bad of [-1, 1.5, '10', 10_001, null]) expect((await A.call('PUT', '/api/admin/settings', { magicLinkDailyCap: bad })).json.code, String(bad)).toBe('invalid_cap')
    expect((await A.call('PUT', '/api/admin/settings', {})).json.code).toBe('invalid_settings')
    expect((await A.call('PUT', '/api/admin/settings', { magicLinkDailyCap: 1 })).json).toEqual({ policy: 'invite_only', magicLinkDailyCap: 1 })
    const sent: EmailMessage[] = []
    const sender = { async send(m: EmailMessage) { sent.push(m) } }
    const ident = fakeIdentity()
    expect((await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 't' }, { fetch: ident.fetch, email: sender, ip: '203.0.113.60' })).status).toBe(200)
    const second = await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 't' }, { fetch: ident.fetch, email: sender, ip: '203.0.113.61' })
    expect(second.json.code).toBe('daily_limit')
    expect(sent).toHaveLength(1)
    expect((await A.call('GET', '/api/admin/invites')).json).toMatchObject({ magicLinkDailyCap: 1, magicLinksSentToday: 1 })
    expect((await A.call('PUT', '/api/admin/settings', { magicLinkDailyCap: 5 })).status).toBe(200)
    expect((await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 't' }, { fetch: ident.fetch, email: sender, ip: '203.0.113.62' })).status).toBe(200)
    const log = (await A.call('GET', '/api/admin/actions')).json.actions
    expect(log.map((a: any) => [a.action, a.details])).toEqual([['magic_link_cap', { from: 1, to: 5 }], ['magic_link_cap', { from: 90, to: 1 }]])
    // The per-address caps stay fixed.
    expect(LIMITS.emailPerAddress.max).toBe(5)
    expect(LIMITS.emailPerAddressDay.max).toBe(10)
    // A non-admin cannot.
    await newUser('friend@example.com')
    expect((await person('friend@example.com').call('PUT', '/api/admin/settings', { magicLinkDailyCap: 1000 })).status).toBe(403)
  })
})
