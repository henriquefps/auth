// The sign-in, against the package with the neutral test configuration (helpers.ts): sessions and
// their cookie, session fixation, the magic link (single use, expiry, no enumeration, rate limits, Turnstile), Google
// through Firebase (ID-token verification, negative cases), the invite-only policy, disabled users, account deletion,
// the dev helper, the Firebase auth-helper proxy and ?next=. Everything offline: a fake Turnstile, a fake e-mail sender
// (or a fake Resend), and a test signer for Firebase ID tokens.
import { env } from 'cloudflare:test'
import { describe, expect, it, vi } from 'vitest'
import { BLOCKED_NEXT, blockedNextFor, createAuth, inviteMessage, LINK_TTL_MS, safeNextPath } from '../src/index.ts'
import { safeEqual, sha256Hex } from '../src/crypto.ts'
import { DEFAULT_BRAND_COLOR, emailLang, magicLinkMessage, RESEND_URL, type EmailMessage, type EmailSender } from '../src/email.ts'
import { MAX_AUTH_AGE_S, GOOGLE_JWKS_URL, verifyFirebaseIdToken } from '../src/google.ts'
import { createJwksCache } from '../src/jwt.ts'
import { LIMITS } from '../src/rate-limit.ts'
import { MAX_SESSIONS, SESSION_TTL_MS, summarizeUserAgent } from '../src/sessions.ts'
import { SITEVERIFY_URL, TURNSTILE_ACTION } from '../src/turnstile.ts'
import type { AuthDeps } from '../src/types.ts'
import { call as rawCall, handle, jar, LOCAL, newUser, OWNER, person, PROD, PROJECT as FIREBASE_PROJECT_ID, signedOutEverywhereCalls } from './helpers.ts'

const db = () => env.DB
const FIREBASE_AUTH_HOST = `${FIREBASE_PROJECT_ID}.firebaseapp.com`
const DEFAULT_FROM = 'Example <login@example.com>'
const TEST_SECRET_PASS = '1x0000000000000000000000000000000AA'

// ---------------------------------------------------------------- fakes

/** A Firebase ID-token signer: its own RSA key, served as Google's securetoken JWKS. */
const keys = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']) as CryptoKeyPair
const otherKeys = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']) as CryptoKeyPair
const jwk = { ...(await crypto.subtle.exportKey('jwk', keys.publicKey) as JsonWebKey), kid: 'google-kid', alg: 'RS256', use: 'sig' }
const b64url = (b: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)))
let jwksAvailable = true
const jwks = createJwksCache({
  fetchImpl: async (url) => {
    if (!jwksAvailable) return new Response('down', { status: 503 })
    return String(url) === GOOGLE_JWKS_URL ? Response.json({ keys: [jwk] }) : new Response('no', { status: 404 })
  },
})

async function idToken(email: string, over: Record<string, unknown> = {}, { header = {} as Record<string, unknown>, key = keys.privateKey } = {}) {
  const now = Math.floor(Date.now() / 1000)
  const h = enc({ alg: 'RS256', kid: 'google-kid', typ: 'JWT', ...header })
  const p = enc({
    iss: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`, aud: FIREBASE_PROJECT_ID, auth_time: now - 5, user_id: 'uid-1', sub: 'uid-1',
    iat: now - 5, exp: now + 3600, email, email_verified: true, firebase: { identities: { 'google.com': ['1'], email: [email] }, sign_in_provider: 'google.com' },
    ...over,
  })
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(`${h}.${p}`))
  return `${h}.${p}.${b64url(sig)}`
}

/** A fake Turnstile siteverify: `answer` decides each verdict; records what was posted. */
function fakeTurnstile(answer: (token: string) => Record<string, unknown> | 'down' = (t) => ({ success: t === 'ok-token', hostname: 'example.com', action: TURNSTILE_ACTION })) {
  const posts: Record<string, string>[] = []
  const fetch = (async (url: string, init?: RequestInit) => {
    if (String(url) !== SITEVERIFY_URL) throw new Error(`unexpected fetch ${url}`)
    const form = init!.body as FormData
    const fields = Object.fromEntries([...form.entries()].map(([k, v]) => [k, String(v)]))
    posts.push(fields)
    const a = answer(fields.response)
    if (a === 'down') throw new Error('network down')
    return Response.json(a)
  }) as unknown as typeof globalThis.fetch
  return { fetch, posts }
}

/** A fake e-mail sender: keeps every message. */
function fakeMail() {
  const sent: EmailMessage[] = []
  const sender: EmailSender = { async send(m) { sent.push(m) } }
  return { sender, sent }
}

const linkToken = (m: EmailMessage) => /\/sign-in\/link\?token=([A-Za-z0-9_-]{43})/.exec(m.text)![1]

interface CallOpts { origin?: string; cookie?: string; ip?: string; auth?: AuthDeps; env?: Record<string, unknown>; headers?: Record<string, string> }

const call = (method: string, path: string, body?: unknown, o: CallOpts = {}) => rawCall(method, path, body, { ...o, deps: { jwks, ...o.auth } })

const sessions = async () => (await db().prepare('SELECT id_hash, user_id, method, user_agent, expires_at FROM sessions ORDER BY created_at').all<any>()).results

// ---------------------------------------------------------------- sessions and the cookie

describe('sessions and the cookie', () => {
  it('a sign-in sets __Host-example_session: HttpOnly, Secure, SameSite=Lax, Path=/, 30 days, no Domain; only its hash is stored', async () => {
    const r = await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { headers: { 'user-agent': 'Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36' } })
    expect(r.status).toBe(200)
    expect(r.json).toEqual({ ok: true, next: '/' })
    const c = r.cookie!
    expect(c).toMatch(/^__Host-example_session=[A-Za-z0-9_-]{43}; /)
    const attrs = c.split(';').slice(1).map((x) => x.trim())
    expect(attrs).toEqual(expect.arrayContaining(['Path=/', 'HttpOnly', 'Secure', 'SameSite=Lax', `Max-Age=${SESSION_TTL_MS / 1000}`]))
    expect(c).not.toMatch(/Domain=/i)
    const token = jar(c).split('=')[1]
    const rows = await sessions()
    expect(rows).toHaveLength(1)
    expect(rows[0]).toMatchObject({ id_hash: await sha256Hex(token), user_id: 1, method: 'google', user_agent: 'Chrome · Android' })
    expect(JSON.stringify(rows)).not.toContain(token)
    const me = await call('GET', '/api/me', undefined, { cookie: jar(c) })
    expect(me.json).toMatchObject({ user: { id: 1, email: OWNER } })
  })

  it('on plain-http localhost (development) the cookie is example_session without Secure; the names never cross over', async () => {
    const r = await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { origin: LOCAL })
    expect(r.cookie).toMatch(/^example_session=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=/)
    expect(r.cookie).not.toMatch(/Secure/)
    const token = jar(r.cookie).split('=')[1]
    expect((await call('GET', '/api/me', undefined, { origin: LOCAL, cookie: `example_session=${token}` })).status).toBe(200)
    // The dev name is not read on https, nor the secure name on http.
    expect((await call('GET', '/api/me', undefined, { cookie: `example_session=${token}` })).status).toBe(401)
    expect((await call('GET', '/api/me', undefined, { origin: LOCAL, cookie: `__Host-example_session=${token}` })).status).toBe(401)
  })

  it('session fixation: an id the browser had before signing in is deleted, and a new one is issued', async () => {
    // Someone planted their own valid session in the victim's browser (or any id): the sign-in replaces it.
    const planted = jar((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) })).cookie)
    expect(await sessions()).toHaveLength(1)
    const r = await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { cookie: planted })
    const fresh = jar(r.cookie)
    expect(fresh).not.toBe(planted)
    expect(await sessions()).toHaveLength(1) // the planted one is gone
    expect((await call('GET', '/api/me', undefined, { cookie: planted })).status).toBe(401)
    expect((await call('GET', '/api/me', undefined, { cookie: fresh })).status).toBe(200)
    // An id the server never issued is never stored or accepted.
    const forged = `__Host-example_session=${'A'.repeat(43)}`
    const r2 = await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { cookie: forged })
    expect(jar(r2.cookie)).not.toBe(forged)
    expect((await call('GET', '/api/me', undefined, { cookie: forged })).status).toBe(401)
  })

  it('an unknown or malformed cookie is 401 and the cookie is cleared', async () => {
    for (const cookie of [`__Host-example_session=${'x'.repeat(43)}`, '__Host-example_session=short', '__Host-example_session=../../etc']) {
      const r = await call('GET', '/api/items', undefined, { cookie })
      expect(r.status, cookie).toBe(401)
      expect(r.json.code).toBe('unauthorized')
      expect(r.cookie).toMatch(/^__Host-example_session=; .*Max-Age=0/)
    }
  })

  it('30 days sliding: moved at most once an hour (cookie re-sent), expired after 30 idle days', async () => {
    const t0 = Date.now()
    const c = jar((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) })).cookie)
    const [before] = await sessions()
    const at = (ms: number) => ({ cookie: c, auth: { now: () => t0 + ms } })
    const soon = await call('GET', '/api/me', undefined, at(10 * 60_000))
    expect(soon.status).toBe(200)
    expect(soon.cookie).toBeNull() // under an hour: nothing written, nothing re-sent
    const later = await call('GET', '/api/me', undefined, at(2 * 3600_000))
    expect(later.status).toBe(200)
    expect(later.cookie).toBe(`${c}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL_MS / 1000}`)
    const [after] = await sessions()
    expect(Date.parse(after.expires_at)).toBeGreaterThan(Date.parse(before.expires_at))
    // 29 days after that last move: still in. 31 idle days: out.
    expect((await call('GET', '/api/me', undefined, at(2 * 3600_000 + 29 * 86400_000))).status).toBe(200)
    const gone = await call('GET', '/api/me', undefined, at(2 * 3600_000 + 29 * 86400_000 + 31 * 86400_000))
    expect(gone.status).toBe(401)
  })

  it('sign-out deletes this session only; "sair de todos os aparelhos" deletes every one of the user', async () => {
    const a = jar((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) })).cookie)
    const b = jar((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) })).cookie)
    const out = await call('POST', '/api/auth/logout', undefined, { cookie: a })
    expect(out.status).toBe(204)
    expect(out.cookie).toMatch(/Max-Age=0/)
    expect((await call('GET', '/api/me', undefined, { cookie: a })).status).toBe(401)
    expect((await call('GET', '/api/me', undefined, { cookie: b })).status).toBe(200)
    // Sign-out without a session is harmless.
    expect((await call('POST', '/api/auth/logout')).status).toBe(204)
    const c = jar((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) })).cookie)
    signedOutEverywhereCalls.length = 0
    expect((await call('POST', '/api/auth/logout-all', undefined, { cookie: c })).status).toBe(204)
    expect(await sessions()).toEqual([])
    expect(signedOutEverywhereCalls).toEqual([1]) // the app's hook ran in the same batch
    expect((await call('GET', '/api/me', undefined, { cookie: b })).status).toBe(401)
    expect((await call('POST', '/api/auth/logout-all')).status).toBe(401) // needs a session
  })

  it(`keeps at most ${MAX_SESSIONS} sessions per person (the oldest go) and summarizes the User-Agent only`, async () => {
    for (let i = 0; i < MAX_SESSIONS + 3; i++) await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) })
    expect(await sessions()).toHaveLength(MAX_SESSIONS)
    expect(summarizeUserAgent('Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1')).toBe('Safari · iOS')
    expect(summarizeUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 Edg/131.0')).toBe('Edge · Windows')
    expect(summarizeUserAgent(null)).toBeNull()
  })

  it('the CSRF guard covers the sign-in routes too (cross-site 403, non-JSON 415)', async () => {
    const ok = await idToken(OWNER)
    expect((await call('POST', '/api/auth/google', { idToken: ok }, { headers: { origin: 'https://evil.example.com' } })).status).toBe(403)
    expect((await call('POST', '/api/auth/google', { idToken: ok }, { headers: { 'sec-fetch-site': 'cross-site' } })).status).toBe(403)
    expect((await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 'ok-token' }, { headers: { 'content-type': 'text/plain' } })).status).toBe(415)
    expect((await call('POST', '/api/auth/logout', undefined, { headers: { 'content-type': 'application/x-www-form-urlencoded' } })).status).toBe(415)
    expect(await sessions()).toEqual([])
  })
})

// ---------------------------------------------------------------- the magic link

describe('magic link', () => {
  const send = (email: unknown, o: CallOpts & { token?: string } = {}) =>
    call('POST', '/api/auth/email', { email, turnstileToken: o.token ?? 'ok-token' }, { ...o, auth: { fetch: fakeTurnstile().fetch, ...o.auth } })

  it('end to end: request, e-mail (pt-BR from Accept-Language, text + HTML, the link), a GET that spends nothing, the confirmation, the session', async () => {
    const mail = fakeMail()
    const ts = fakeTurnstile()
    const r = await call('POST', '/api/auth/email', { email: ' DEV@example.com ', turnstileToken: 'ok-token' }, { ip: '203.0.113.7', headers: { 'accept-language': 'pt-BR,pt;q=0.9' }, auth: { fetch: ts.fetch, email: mail.sender } })
    expect(r.status).toBe(200)
    expect(r.json).toEqual({ ok: true })
    expect(ts.posts).toEqual([{ secret: 'real-secret', response: 'ok-token', remoteip: '203.0.113.7' }])
    expect(mail.sent).toHaveLength(1)
    const m = mail.sent[0]
    expect(m.to).toBe(OWNER)
    expect(m.subject).toBe('Seu link para entrar no Example')
    expect(m.text).toMatch(/^https:\/\/example\.com\/sign-in\/link\?token=[A-Za-z0-9_-]{43}$/m)
    expect(m.text).toContain('15 minutos')
    expect(m.html).toContain(`href="https://example.com/sign-in/link?token=${linkToken(m)}"`)
    expect(m.html).toContain(DEFAULT_BRAND_COLOR)
    const token = linkToken(m)
    const row = await db().prepare('SELECT token_hash, email, used_at FROM login_tokens').first<any>()
    expect(row).toEqual({ token_hash: await sha256Hex(token), email: OWNER, used_at: null })
    // Opening the link (what a mail scanner does) is the SPA page: the Worker never runs, nothing is spent.
    const page = await call('GET', `/sign-in/link?token=${token}`)
    expect(page.status).not.toBe(401)
    expect((await db().prepare('SELECT used_at FROM login_tokens').first<any>()).used_at).toBeNull()
    // The confirmation signs in as the owner (users.id 1): the same account as Google for this address.
    const v = await call('POST', '/api/auth/email/verify', { token, next: 'https://evil.example.com/' })
    expect(v.status).toBe(200)
    expect(v.json).toEqual({ ok: true, next: '/' }) // never a next from the request: no open redirect
    expect(v.cookie).toMatch(/^__Host-example_session=/)
    expect((await call('GET', '/api/me', undefined, { cookie: jar(v.cookie) })).json).toMatchObject({ user: { id: 1 } })
    expect((await sessions())[0]).toMatchObject({ user_id: 1, method: 'email' })
  })

  it('English by default: the magic link without Accept-Language, the invite without email.lang (pt-BR when set)', async () => {
    const mail = fakeMail()
    await send(OWNER, { auth: { email: mail.sender } })
    expect(mail.sent[0].subject).toBe('Your link to sign in to Example')
    expect(mail.sent[0].text).toContain('15 minutes')
    expect(inviteMessage('Example', {}, 'a@example.com', `${PROD}/sign-in?email=a`).subject).toBe('Your invite to Example')
    expect(inviteMessage('Example', { lang: 'pt-BR' }, 'a@example.com', `${PROD}/sign-in?email=a`).subject).toBe('Seu convite para o Example')
  })

  it('a custom signInPath: the link goes under it, and ?next= may not go there', async () => {
    const custom = createAuth({ app: 'example', appName: 'Example', signInPath: '/login' })
    const mail = fakeMail()
    const pending: Promise<unknown>[] = []
    const r = await custom.handle(new Request(`${PROD}/api/auth/email`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: OWNER, turnstileToken: 'ok-token' }) }),
      { ...env, TURNSTILE_SECRET_KEY: 'real-secret' }, { waitUntil: (p) => { pending.push(p) } }, { fetch: fakeTurnstile().fetch, email: mail.sender })
    await Promise.all(pending)
    expect(r!.status).toBe(200)
    expect(mail.sent[0].text).toMatch(/^https:\/\/example\.com\/login\/link\?token=[A-Za-z0-9_-]{43}$/m)
    expect(blockedNextFor('/login')).toEqual(['login', 'api', '__', 'cdn-cgi'])
    expect(safeNextPath('/login/link?token=x', blockedNextFor('/login'))).toBe('/')
    expect(safeNextPath('/sign-in', blockedNextFor('/login'))).toBe('/sign-in')
  })

  it('custom refusal paths: the 403 points to them and ?next= may not go there', async () => {
    const custom = createAuth({ app: 'example', appName: 'Example', signInPath: '/login', notInvitedPath: '/waitlist/closed', disabledPath: '/blocked' })
    const dev = async (email: string) => {
      const res = await custom.handle(new Request(`${LOCAL}/api/auth/dev`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email }) }),
        { ...env, DEV_SIGN_IN: '1' }, { waitUntil: () => {} })
      return { status: res!.status, json: await res!.json() as any }
    }
    expect(await dev('nobody@example.com')).toEqual({ status: 403, json: { code: 'not_invited', message: expect.any(String), to: '/waitlist/closed' } })
    await newUser('off@example.com')
    await db().prepare("UPDATE users SET disabled_at = '2030-01-01T00:00:00.000Z' WHERE email = 'off@example.com'").run()
    expect(await dev('off@example.com')).toEqual({ status: 403, json: { code: 'account_disabled', message: expect.any(String), to: '/blocked' } })
    // Only signInPath given: both stay under it.
    const under = createAuth({ app: 'example', appName: 'Example', signInPath: '/login' })
    const r = await under.handle(new Request(`${LOCAL}/api/auth/dev`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'nobody@example.com' }) }),
      { ...env, DEV_SIGN_IN: '1' }, { waitUntil: () => {} })
    expect(((await r!.json()) as any).to).toBe('/login/not-invited')
    const blocked = blockedNextFor('/login', '/waitlist/closed', '/blocked')
    expect(blocked).toEqual(['login', 'waitlist', 'blocked', 'api', '__', 'cdn-cgi'])
    expect(safeNextPath('/blocked', blocked)).toBe('/')
    expect(safeNextPath('/waitlist/closed?x=1', blocked)).toBe('/')
    expect(safeNextPath('/notes', blocked)).toBe('/notes')
    expect(() => createAuth({ app: 'example', appName: 'Example', disabledPath: 'blocked' })).toThrow(/start with one \//)
    expect(() => createAuth({ app: 'example', appName: 'Example', notInvitedPath: '//evil.example.com' })).toThrow(/start with one \//)
  })

  it('single use (also when confirmed twice at once) and 15 minutes', async () => {
    const mail = fakeMail()
    await send(OWNER, { auth: { email: mail.sender } })
    const token = linkToken(mail.sent[0])
    const [a, b] = await Promise.all([call('POST', '/api/auth/email/verify', { token }), call('POST', '/api/auth/email/verify', { token })])
    expect([a.status, b.status].sort()).toEqual([200, 400])
    expect(await sessions()).toHaveLength(1)
    const again = await call('POST', '/api/auth/email/verify', { token })
    expect(again.status).toBe(400)
    expect(again.json.code).toBe('invalid_link')
    // Expiry: a link confirmed after 15 minutes is refused (and the same code: nothing tells why).
    const t0 = Date.now()
    await send(OWNER, { auth: { email: mail.sender, now: () => t0 } })
    const late = linkToken(mail.sent[1])
    expect((await call('POST', '/api/auth/email/verify', { token: late }, { auth: { now: () => t0 + LINK_TTL_MS + 1000 } })).json.code).toBe('invalid_link')
    expect((await call('POST', '/api/auth/email/verify', { token: late }, { auth: { now: () => t0 + LINK_TTL_MS - 1000 } })).status).toBe(200)
    // Malformed or unknown tokens: the same answer, no lookup needed for the malformed ones.
    for (const token of [undefined, '', 'x', 'A'.repeat(43), 'A'.repeat(44), { $ne: null }]) {
      expect((await call('POST', '/api/auth/email/verify', { token })).json.code).toBe('invalid_link')
    }
  })

  it('no account enumeration: the same answer for an account, an invite, a stranger and a disabled account; links only to the first two', async () => {
    await newUser('desativada@example.com')
    await db().prepare("UPDATE users SET disabled_at = '2030-01-01T00:00:00.000Z' WHERE email = 'desativada@example.com'").run()
    await db().prepare("INSERT INTO invites (email, created_at) VALUES ('convidada@example.com', '2030-01-01T00:00:00.000Z')").run()
    const mail = fakeMail()
    const answers = []
    for (const email of [OWNER, 'convidada@example.com', 'estranha@example.com', 'desativada@example.com']) {
      const r = await send(email, { auth: { email: mail.sender } })
      answers.push({ status: r.status, text: r.text, cookie: r.cookie })
    }
    expect(new Set(answers.map((a) => JSON.stringify(a))).size).toBe(1)
    expect(answers[0]).toEqual({ status: 200, text: '{"ok":true}', cookie: null })
    expect(mail.sent.map((m) => m.to)).toEqual([OWNER, 'convidada@example.com'])
    expect((await db().prepare('SELECT email FROM login_tokens ORDER BY email').all<any>()).results.map((r) => r.email)).toEqual(['convidada@example.com', OWNER])
    // Nothing was created for the stranger.
    expect(await db().prepare("SELECT COUNT(*) n FROM users WHERE email = 'estranha@example.com'").first()).toEqual({ n: 0 })
    // The invited address creates its account on confirmation; the invite is marked accepted.
    const v = await call('POST', '/api/auth/email/verify', { token: linkToken(mail.sent[1]) })
    expect(v.status).toBe(200)
    expect(await db().prepare("SELECT accepted_at IS NOT NULL a FROM invites WHERE email = 'convidada@example.com'").first()).toEqual({ a: 1 })
    expect((await call('GET', '/api/me', undefined, { cookie: jar(v.cookie) })).json.user.email).toBe('convidada@example.com')
  })

  it('a link whose address lost its admission before the click (invite removed) creates nothing', async () => {
    await db().prepare("INSERT INTO invites (email, created_at) VALUES ('convidada@example.com', '2030-01-01T00:00:00.000Z')").run()
    const mail = fakeMail()
    await send('convidada@example.com', { auth: { email: mail.sender } })
    await db().prepare("DELETE FROM invites WHERE email = 'convidada@example.com'").run()
    const v = await call('POST', '/api/auth/email/verify', { token: linkToken(mail.sent[0]) })
    expect(v.status).toBe(403)
    expect(v.json.code).toBe('not_invited')
    expect(v.cookie).toBeNull()
    expect(await db().prepare("SELECT COUNT(*) n FROM users WHERE email = 'convidada@example.com'").first()).toEqual({ n: 0 })
  })

  it('rate limits: 5 an hour per address, 20 an hour per IP (429 + Retry-After), counted before any lookup; room again after the hour', async () => {
    const mail = fakeMail()
    const t0 = Date.now()
    const at = (ms: number) => ({ email: mail.sender, now: () => t0 + ms })
    for (let i = 0; i < LIMITS.emailPerAddress.max; i++) expect((await send(OWNER, { ip: '198.51.100.1', auth: at(i) })).status).toBe(200)
    const sixth = await send(OWNER, { ip: '198.51.100.2', auth: at(10) })
    expect(sixth.status).toBe(429)
    expect(sixth.json.code).toBe('rate_limited')
    expect(Number(sixth.headers.get('retry-after'))).toBeGreaterThan(3500)
    // A stranger's address is limited the same way (the limit does not tell whether the address exists).
    for (let i = 0; i < LIMITS.emailPerAddress.max; i++) await send('estranha@example.com', { ip: `198.51.100.${10 + i}`, auth: at(20 + i) })
    expect((await send('estranha@example.com', { ip: '198.51.100.99', auth: at(30) })).status).toBe(429)
    expect(mail.sent).toHaveLength(LIMITS.emailPerAddress.max)
    // After the hour: room again.
    expect((await send(OWNER, { ip: '198.51.100.3', auth: at(3600_000 + 1000) })).status).toBe(200)
    // Per IP: 20 different addresses from one IP, then 429.
    for (let i = 0; i < LIMITS.emailPerIp.max; i++) expect((await send(`p${i}@example.com`, { ip: '192.0.2.50', auth: at(i) })).status, `ip ${i}`).toBe(200)
    expect((await send('p-extra@example.com', { ip: '192.0.2.50', auth: at(100) })).status).toBe(429)
    // The buckets hold hashes, never the address or the IP.
    const buckets = (await db().prepare('SELECT DISTINCT bucket FROM auth_rate_events').all<any>()).results.map((r) => r.bucket).join(' ')
    expect(buckets).not.toMatch(/@|192\.0\.2|198\.51/)
  })

  it('confirmations and Google sign-ins: 60 real sign-ins an hour per IP (junk is never counted)', async () => {
    // Junk of the right shape (an unknown link token, a forged ID token) writes nothing, so it never fills the limit.
    for (let i = 0; i < 70; i++) expect((await call('POST', '/api/auth/email/verify', { token: 'B'.repeat(43) }, { ip: '192.0.2.9' })).status).toBe(400)
    expect(await db().prepare('SELECT COUNT(*) n FROM auth_rate_events').first()).toEqual({ n: 0 })
    for (let i = 0; i < LIMITS.signInPerIp.max; i++) expect((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { ip: '192.0.2.9' })).status).toBe(200)
    expect((await call('POST', '/api/auth/email/verify', { token: 'B'.repeat(43) }, { ip: '192.0.2.9' })).status).toBe(429)
    expect((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { ip: '192.0.2.9' })).status).toBe(429)
    expect((await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) }, { ip: '192.0.2.10' })).status).toBe(200)
  })

  it('Turnstile: missing, failed, wrong host or action, network down, no secret: nothing is sent', async () => {
    const mail = fakeMail()
    const cases: [string, CallOpts & { token?: string }, number, string][] = [
      ['no token', { token: '' }, 400, 'turnstile_failed'],
      ['refused', { token: 'bad-token' }, 400, 'turnstile_failed'],
      ['another hostname', { auth: { fetch: fakeTurnstile(() => ({ success: true, hostname: 'evil.example.com', action: TURNSTILE_ACTION })).fetch } }, 400, 'turnstile_failed'],
      ['another action', { auth: { fetch: fakeTurnstile(() => ({ success: true, hostname: 'example.com', action: 'signup' })).fetch } }, 400, 'turnstile_failed'],
      ['success not true', { auth: { fetch: fakeTurnstile(() => ({ success: 'true', hostname: 'example.com', action: TURNSTILE_ACTION })).fetch } }, 400, 'turnstile_failed'],
      ['network down', { auth: { fetch: fakeTurnstile(() => 'down').fetch } }, 503, 'unavailable'],
      ['no secret', { env: { TURNSTILE_SECRET_KEY: '' } }, 503, 'unavailable'],
    ]
    for (const [name, o, status, code] of cases) {
      const r = await send(OWNER, { ...o, auth: { email: mail.sender, ...o.auth } })
      expect(r.status, name).toBe(status)
      expect(r.json.code, name).toBe(code)
    }
    expect(mail.sent).toEqual([])
    expect(await db().prepare('SELECT COUNT(*) n FROM login_tokens').first()).toEqual({ n: 0 })
    expect(await db().prepare('SELECT COUNT(*) n FROM auth_rate_events').first()).toEqual({ n: 0 }) // refused before counting
    // Cloudflare's test secret passes without the hostname / action checks, but ONLY on a local request: on the real
    // host it fails closed (a test secret deployed by mistake opens nothing).
    const testAnswer = fakeTurnstile(() => ({ success: true, hostname: 'example.com', action: '' }))
    const deployed = await send(OWNER, { env: { TURNSTILE_SECRET_KEY: TEST_SECRET_PASS }, auth: { email: mail.sender, fetch: testAnswer.fetch } })
    expect(deployed.status).toBe(503)
    expect(testAnswer.posts).toEqual([]) // refused before asking Cloudflare
    const local = await send(OWNER, { origin: LOCAL, env: { TURNSTILE_SECRET_KEY: TEST_SECRET_PASS }, auth: { email: mail.sender, fetch: testAnswer.fetch } })
    expect(local.status).toBe(200)
    expect(mail.sent).toHaveLength(1)
  })

  it('400 for something that is not an e-mail; 503 without APP_ORIGIN', async () => {
    for (const email of [undefined, '', 'nope', 'a@b', '<x>@example.com', 'a'.repeat(300) + '@example.com']) {
      expect((await send(email)).json.code, String(email)).toBe('invalid_email')
    }
    expect((await send(OWNER, { env: { APP_ORIGIN: '' } })).status).toBe(503)
  })

  it('Resend: the request it gets (sender, bearer, both bodies); a refusal is logged without the link', async () => {
    const calls: { url: string; init: RequestInit }[] = []
    let status = 200
    const fetch = (async (url: string, init?: RequestInit) => {
      if (String(url) === SITEVERIFY_URL) return Response.json({ success: true, hostname: 'example.com', action: TURNSTILE_ACTION })
      calls.push({ url: String(url), init: init! })
      return Response.json({ id: 'x', echo: 'the link' }, { status })
    }) as unknown as typeof globalThis.fetch
    const resendEnv = { RESEND_API_KEY: 're_test_key' } // no EMAIL_FROM, no email.from: login@ the APP_ORIGIN host
    await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 't' }, { env: resendEnv, auth: { fetch }, headers: { 'accept-language': 'en-US,en;q=0.9' } })
    expect(calls).toHaveLength(1)
    expect(calls[0].url).toBe(RESEND_URL)
    expect((calls[0].init.headers as Record<string, string>).Authorization).toBe('Bearer re_test_key')
    const body = JSON.parse(String(calls[0].init.body))
    expect(body).toMatchObject({ from: DEFAULT_FROM, to: [OWNER], subject: 'Your link to sign in to Example' })
    expect(body.text).toContain('/sign-in/link?token=')
    expect(body.html).toContain('/sign-in/link?token=')
    status = 422
    const errors: string[] = []
    const spy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errors.push(a.map(String).join(' ')) })
    try {
      const r = await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 't' }, { env: resendEnv, auth: { fetch } })
      expect(r.status).toBe(200) // the answer never depends on the send
    } finally {
      spy.mockRestore()
    }
    expect(errors.join('\n')).toMatch(/Resend answered 422/)
    expect(errors.join('\n')).not.toMatch(/token=|sign-in\/link/)
  })

  it('the e-mail: language from Accept-Language (English by default, pt-BR built in), the address escaped in HTML', () => {
    expect(emailLang(null)).toBe('en')
    expect(emailLang('en-GB,en;q=0.9')).toBe('en')
    expect(emailLang('pt-PT,en;q=0.5')).toBe('pt-BR')
    expect(emailLang('fr-FR')).toBe('en')
    expect(emailLang('fr-FR', 'pt-BR')).toBe('pt-BR')
    const m = magicLinkMessage('Example', {}, 'a@example.com', 'https://example.com/sign-in/link?token=a"><script>', 'pt-BR')
    expect(m.html).not.toContain('<script>')
    expect(m.html).toContain('&quot;&gt;&lt;script&gt;')
  })

  it('the e-mail palette and font: the neutral greys and system fonts by default, the app\'s own when set, unsafe values ignored', () => {
    const url = 'https://example.com/sign-in/link?token=a'
    const plain = magicLinkMessage('Example', {}, 'a@example.com', url, 'en').html
    for (const v of ['#f4f4f5', '#18181b', '#52525b', '#e4e4e7', "font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;"]) expect(plain).toContain(v)
    const brand = { textColor: '#111111', mutedColor: '#666666', borderColor: '#dddddd', backgroundColor: '#fafaf9', fontFamily: "Inter, 'Helvetica Neue', sans-serif" }
    for (const html of [magicLinkMessage('Example', { brand }, 'a@example.com', url, 'en').html, inviteMessage('Example', { brand }, 'a@example.com', url).html]) {
      expect(html).toContain(`background:#fafaf9;font-family:Inter, 'Helvetica Neue', sans-serif;color:#111111;`)
      expect(html).toContain('border:1px solid #dddddd')
      expect(html).toContain('color:#666666')
      for (const v of ['#f4f4f5', '#18181b', '#52525b', '#e4e4e7', 'Segoe UI']) expect(html).not.toContain(v)
    }
    const bad = magicLinkMessage('Example', { brand: { textColor: 'red;x:y', fontFamily: 'x;}</style><script>' } }, 'a@example.com', url, 'en').html
    expect(bad).toContain("font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b;")
    expect(bad).not.toContain('<script>')
    // A custom template gets the whole palette.
    let seen: unknown
    magicLinkMessage('Example', { brand, magicLinkTemplate: (i) => { seen = i.brand; return { subject: '', text: '', html: '' } } }, 'a@example.com', url, 'en')
    expect(seen).toEqual({ color: DEFAULT_BRAND_COLOR, logoUrl: '', ...brand })
  })
})

// ---------------------------------------------------------------- Google (Firebase ID tokens)

describe('Google sign-in (Firebase ID token)', () => {
  it('the owner\'s Google account is users.id 1 (e-mail case does not matter)', async () => {
    const r = await call('POST', '/api/auth/google', { idToken: await idToken('Dev@Example.com') })
    expect(r.status).toBe(200)
    expect((await call('GET', '/api/me', undefined, { cookie: jar(r.cookie) })).json.user).toEqual({ id: 1, email: OWNER, role: 'admin' })
    expect(await db().prepare('SELECT COUNT(*) n FROM users').first()).toEqual({ n: 1 })
  })

  it('refuses every token that is not a fresh, verified Google sign-in of this project (401, nothing created)', async () => {
    const now = Math.floor(Date.now() / 1000)
    const bad: [string, string][] = [
      ['wrong aud', await idToken(OWNER, { aud: 'other-project' })],
      ['wrong iss', await idToken(OWNER, { iss: 'https://securetoken.google.com/other-project' })],
      ['iss of accounts.google.com', await idToken(OWNER, { iss: 'https://accounts.google.com' })],
      ['expired', await idToken(OWNER, { exp: now - 120 })],
      ['issued in the future', await idToken(OWNER, { iat: now + 600 })],
      ['auth_time in the future', await idToken(OWNER, { auth_time: now + 600 })],
      ['sign-in too old', await idToken(OWNER, { auth_time: now - MAX_AUTH_AGE_S - 120 })],
      ['no auth_time', await idToken(OWNER, { auth_time: undefined })],
      ['unverified e-mail', await idToken(OWNER, { email_verified: false })],
      ['email_verified as a string', await idToken(OWNER, { email_verified: 'true' })],
      ['password provider', await idToken(OWNER, { firebase: { sign_in_provider: 'password' } })],
      ['anonymous provider', await idToken(OWNER, { firebase: { sign_in_provider: 'anonymous' } })],
      ['custom token provider', await idToken(OWNER, { firebase: { sign_in_provider: 'custom' } })],
      ['no e-mail', await idToken(OWNER, { email: undefined })],
      ['no sub', await idToken(OWNER, { sub: '' })],
      ['signed by another key', await idToken(OWNER, {}, { key: otherKeys.privateKey })],
      ['unknown kid', await idToken(OWNER, {}, { header: { kid: 'nope' } })],
      ['alg none', `${enc({ alg: 'none', kid: 'google-kid' })}.${enc({ aud: FIREBASE_PROJECT_ID })}.`],
      ['alg HS256', (await idToken(OWNER, {}, { header: { alg: 'HS256' } }))],
      ['garbage', 'a.b.c'],
      ['not a string', 42 as unknown as string],
    ]
    for (const [name, token] of bad) {
      const r = await call('POST', '/api/auth/google', { idToken: token })
      expect(r.status, name).toBe(401)
      expect(r.json.code, name).toBe('invalid_token')
      expect(r.cookie, name).toBeNull()
    }
    // Tampering with a good token's payload breaks the signature.
    const [h, , sig] = (await idToken('estranha@example.com')).split('.')
    expect((await call('POST', '/api/auth/google', { idToken: `${h}.${enc({ email: OWNER })}.${sig}` })).status).toBe(401)
    expect(await sessions()).toEqual([])
    expect(await db().prepare('SELECT COUNT(*) n FROM users').first()).toEqual({ n: 1 })
  })

  it('Google keys unreachable: 503 unavailable (fails closed)', async () => {
    jwks.clear()
    jwksAvailable = false
    try {
      const r = await call('POST', '/api/auth/google', { idToken: await idToken(OWNER) })
      expect(r.status).toBe(503)
      expect(r.json.code).toBe('unavailable')
    } finally {
      jwksAvailable = true
      jwks.clear()
    }
  })

  it('verifyFirebaseIdToken returns the e-mail and the uid', async () => {
    expect(await verifyFirebaseIdToken(await idToken('Pessoa@Example.com'), FIREBASE_PROJECT_ID, { jwks })).toEqual({ email: 'pessoa@example.com', uid: 'uid-1' })
  })
})

// ---------------------------------------------------------------- invite-only, open, disabled

describe('sign-up policy and disabled users', () => {
  it('invite_only: a stranger gets 403 not_invited and nothing is created; an invite lets them in once', async () => {
    const r = await call('POST', '/api/auth/google', { idToken: await idToken('estranha@example.com') })
    expect(r.status).toBe(403)
    expect(r.json.code).toBe('not_invited')
    expect(r.json.to).toBe('/sign-in/not-invited')
    expect(r.cookie).toBeNull()
    expect(await db().prepare('SELECT (SELECT COUNT(*) FROM users) u, (SELECT COUNT(*) FROM sessions) s').first()).toEqual({ u: 1, s: 0 })
    // The admin invites them (Convites).
    const A = person(OWNER)
    const inv = await A.call('POST', '/api/admin/invites', { email: 'Estranha@Example.com' })
    expect(inv.status).toBe(200)
    expect(inv.json).toMatchObject({ email: 'estranha@example.com', invitedBy: OWNER, acceptedAt: null })
    expect((await A.call('POST', '/api/admin/invites', { email: 'estranha@example.com' })).json.code).toBe('already_invited')
    expect((await A.call('POST', '/api/admin/invites', { email: OWNER })).json.code).toBe('already_member')
    expect((await A.call('POST', '/api/admin/invites', { email: 'nope' })).json.code).toBe('invalid_email')
    const ok = await call('POST', '/api/auth/google', { idToken: await idToken('estranha@example.com') })
    expect(ok.status).toBe(200)
    const me = (await call('GET', '/api/me', undefined, { cookie: jar(ok.cookie) })).json
    expect(me.user).toMatchObject({ email: 'estranha@example.com', role: 'user' })
    const list = (await A.call('GET', '/api/admin/invites')).json
    expect(list.policy).toBe('invite_only')
    expect(list.invites).toEqual([{ id: inv.json.id, email: 'estranha@example.com', invitedBy: OWNER, createdAt: expect.any(String), acceptedAt: expect.any(String), emailedAt: null, emailCount: 0 }])
    // Removing an accepted invite does not remove the account.
    expect((await A.call('DELETE', `/api/admin/invites/${inv.json.id}`)).json).toEqual({ removed: 1 })
    expect((await call('GET', '/api/me', undefined, { cookie: jar(ok.cookie) })).status).toBe(200)
    expect((await A.call('DELETE', `/api/admin/invites/${inv.json.id}`)).status).toBe(404)
    expect((await A.call('GET', '/api/admin/actions')).json.actions.map((a: any) => a.action)).toEqual(['invite_remove', 'invite_add'])
  })

  it('open: anyone with a verified Google e-mail gets an account; back to invite_only, existing accounts keep working', async () => {
    const A = person(OWNER)
    expect((await A.call('PUT', '/api/admin/settings', { signupPolicy: 'closed' })).json.code).toBe('invalid_policy')
    expect((await A.call('PUT', '/api/admin/settings', { signupPolicy: 'open' })).json).toEqual({ policy: 'open', magicLinkDailyCap: 90 })
    const r = await call('POST', '/api/auth/google', { idToken: await idToken('aberta@example.com') })
    expect(r.status).toBe(200)
    expect((await A.call('PUT', '/api/admin/settings', { signupPolicy: 'invite_only' })).status).toBe(200)
    expect((await call('POST', '/api/auth/google', { idToken: await idToken('aberta@example.com') })).status).toBe(200)
    expect((await call('POST', '/api/auth/google', { idToken: await idToken('outra@example.com') })).status).toBe(403)
    const log = (await A.call('GET', '/api/admin/actions')).json.actions
    expect(log.map((a: any) => [a.action, a.details])).toEqual([['signup_policy', { from: 'open', to: 'invite_only' }], ['signup_policy', { from: 'invite_only', to: 'open' }]])
  })

  it('disabling a user deletes their sessions at once and refuses every sign-in; enabling lets them back', async () => {
    const friend = await newUser('friend@example.com')
    const fc = jar((await call('POST', '/api/auth/google', { idToken: await idToken('friend@example.com') })).cookie)
    expect((await call('GET', '/api/items', undefined, { cookie: fc })).status).toBe(200)
    const A = person(OWNER)
    expect((await A.call('POST', `/api/admin/users/${friend.id}/disable`, { disabled: true })).json).toMatchObject({ id: friend.id, disabledAt: expect.any(String) })
    expect(await db().prepare('SELECT COUNT(*) n FROM sessions WHERE user_id = ?').bind(friend.id).first()).toEqual({ n: 0 })
    expect((await call('GET', '/api/items', undefined, { cookie: fc })).status).toBe(401)
    const g = await call('POST', '/api/auth/google', { idToken: await idToken('friend@example.com') })
    expect(g.status).toBe(403)
    expect(g.json.code).toBe('account_disabled')
    expect(g.json.to).toBe('/sign-in/disabled')
    const users = (await A.call('GET', '/api/admin/users')).json.users
    expect(users.find((u: any) => u.id === friend.id)).toMatchObject({ disabledAt: expect.any(String), sessions: 0 })
    // Not oneself, not an admin, a boolean only.
    expect((await A.call('POST', '/api/admin/users/1/disable', { disabled: true })).json.code).toBe('self')
    expect((await A.call('POST', `/api/admin/users/${friend.id}/disable`, { disabled: 'yes' })).json.code).toBe('invalid_body')
    expect((await A.call('POST', '/api/admin/users/9999/disable', { disabled: true })).status).toBe(404)
    await db().prepare("UPDATE users SET role = 'admin' WHERE id = ?").bind(friend.id).run()
    expect((await A.call('POST', `/api/admin/users/${friend.id}/disable`, { disabled: true })).json.code).toBe('is_admin')
    await db().prepare("UPDATE users SET role = 'user' WHERE id = ?").bind(friend.id).run()
    expect((await A.call('POST', `/api/admin/users/${friend.id}/disable`, { disabled: false })).json.disabledAt).toBeNull()
    expect((await call('POST', '/api/auth/google', { idToken: await idToken('friend@example.com') })).status).toBe(200)
    expect((await A.call('GET', '/api/admin/actions')).json.actions.map((a: any) => a.action)).toEqual(['user_enable', 'user_disable'])
  })
})

// ---------------------------------------------------------------- account deletion

describe('account deletion', () => {
  it('deletes the user and every row of every per-user table; the confirmation must be the account e-mail', async () => {
    const friend = await newUser('friend@example.com')
    await db().prepare("INSERT INTO invites (email, invited_by, created_at, accepted_at) VALUES ('friend@example.com', 1, '2030-01-01T00:00:00.000Z', '2030-01-01T00:00:00.000Z')").run()
    const B = person('friend@example.com')
    await db().prepare('INSERT INTO test_items (user_id) VALUES (?)').bind(friend.id).run()
    await db().prepare("INSERT INTO interest_signups (email, created_at) VALUES ('friend@example.com', '2030-01-01T00:00:00.000Z')").run()
    await db().prepare("INSERT INTO login_tokens (token_hash, email, created_at, expires_at) VALUES (?, 'friend@example.com', '2030-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z')").bind('a'.repeat(64)).run()
    expect((await B.call('DELETE', '/api/me', {})).json.code).toBe('confirm_required')
    expect((await B.call('DELETE', '/api/me', { confirmEmail: 'friend@example.co' })).json.code).toBe('confirm_required')
    const r = await B.call('DELETE', '/api/me', { confirmEmail: ' Friend@Example.com ' })
    expect(r.status).toBe(204)
    expect(r.headers.get('set-cookie')).toMatch(/Max-Age=0/)
    // Every table with a user_id column: nothing of the deleted user.
    const tables = (await db().prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name <> 'd1_migrations'").all<{ name: string }>()).results.map((t) => t.name)
    let perUser = 0
    for (const t of tables) {
      const cols = (await db().prepare(`SELECT name FROM pragma_table_info('${t}')`).all<{ name: string }>()).results.map((c) => c.name)
      if (!cols.includes('user_id')) continue
      perUser++
      expect(await db().prepare(`SELECT COUNT(*) n FROM ${t} WHERE user_id = ?`).bind(friend.id).first(), t).toEqual({ n: 0 })
    }
    expect(perUser).toBeGreaterThanOrEqual(2) // sessions and the app's own test_items (cascade)
    expect(await db().prepare("SELECT (SELECT COUNT(*) FROM users WHERE email = 'friend@example.com') u, (SELECT COUNT(*) FROM invites WHERE email = 'friend@example.com') i, (SELECT COUNT(*) FROM login_tokens WHERE email = 'friend@example.com') t, (SELECT COUNT(*) FROM interest_signups) l").first())
      .toEqual({ u: 0, i: 0, t: 0, l: 0 })
    expect((await B.call('GET', '/api/me')).status).toBe(401)
    // Without an invite now, the same Google account cannot come back.
    expect((await call('POST', '/api/auth/google', { idToken: await idToken('friend@example.com') })).json.code).toBe('not_invited')
  })

  it('the only admin cannot delete the account', async () => {
    const r = await person(OWNER).call('DELETE', '/api/me', { confirmEmail: OWNER })
    expect(r.status).toBe(409)
    expect(r.json.code).toBe('last_admin')
  })

  it('safeEqual compares in constant time over hashes (any length)', async () => {
    expect(await safeEqual('a@example.com', 'a@example.com')).toBe(true)
    expect(await safeEqual('a@example.com', 'a@example.co')).toBe(false)
    expect(await safeEqual('', 'x'.repeat(1000))).toBe(false)
  })
})

// ---------------------------------------------------------------- the dev helper

describe('dev sign-in helper', () => {
  const devEnv = { DEV_SIGN_IN: '1' }
  it('works only on localhost with DEV_SIGN_IN=1 (else a plain 404)', async () => {
    const ok = await call('POST', '/api/auth/dev', {}, { origin: LOCAL, env: devEnv })
    expect(ok.status).toBe(200)
    expect(ok.cookie).toMatch(/^example_session=/)
    expect((await sessions())[0]).toMatchObject({ user_id: 1, method: 'dev' })
    expect((await call('GET', '/api/auth/config', undefined, { origin: LOCAL, env: devEnv })).json.devSignIn).toBe(true)
    // Production host, a forged non-loopback client, or the flag off: 404, nothing created.
    expect((await call('POST', '/api/auth/dev', {}, { env: devEnv })).status).toBe(404)
    expect((await call('POST', '/api/auth/dev', {}, { origin: LOCAL, env: devEnv, ip: '203.0.113.1' })).status).toBe(404)
    expect((await call('POST', '/api/auth/dev', {}, { origin: LOCAL })).status).toBe(404)
    expect((await call('GET', '/api/auth/dev/outbox', undefined, { env: devEnv })).status).toBe(404)
    expect((await call('GET', '/api/auth/config', undefined, { env: devEnv })).json).toEqual({ turnstileSiteKey: env.TURNSTILE_SITE_KEY, devSignIn: false, signupOpen: false, google: true, interest: true })
    expect(await sessions()).toHaveLength(1)
    // Another existing user by e-mail; an unknown one is refused.
    await newUser('friend@example.com')
    expect((await call('POST', '/api/auth/dev', { email: 'friend@example.com' }, { origin: LOCAL, env: devEnv })).status).toBe(200)
    expect((await call('POST', '/api/auth/dev', { email: 'nobody@example.com' }, { origin: LOCAL, env: devEnv })).json.code).toBe('not_invited')
  })

  it('without a Resend key, localhost + DEV_SIGN_IN keeps the magic links in a dev outbox', async () => {
    const turnstile = fakeTurnstile(() => ({ success: true, hostname: 'example.com', action: '' })).fetch
    const r = await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 'x' }, { origin: LOCAL, env: { ...devEnv, TURNSTILE_SECRET_KEY: TEST_SECRET_PASS }, auth: { fetch: turnstile } })
    expect(r.status).toBe(200)
    const box = (await call('GET', '/api/auth/dev/outbox', undefined, { origin: LOCAL, env: devEnv })).json.messages
    const m = box[box.length - 1]
    expect(m.to).toBe(OWNER)
    expect(m.text).toMatch(/^http:\/\/localhost:8787\/sign-in\/link\?token=/m) // the local origin, for a local request
    // In production (no key): nothing is sent and nothing kept.
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      await call('POST', '/api/auth/email', { email: OWNER, turnstileToken: 'ok-token' }, { env: devEnv, auth: { fetch: fakeTurnstile().fetch } })
    } finally {
      errors.mockRestore()
    }
    expect((await call('GET', '/api/auth/dev/outbox', undefined, { origin: LOCAL, env: devEnv })).json.messages).toHaveLength(box.length)
  })
})

// ---------------------------------------------------------------- Firebase auth helper proxy, next paths

describe('the Firebase auth helper on our domain (/__/auth/*)', () => {
  it('forwards to the project host without our cookies or Cloudflare headers, and drops cookies it sets', async () => {
    const seen: { url: string; init: RequestInit }[] = []
    const fetch = (async (url: string, init?: RequestInit) => {
      seen.push({ url: String(url), init: init! })
      return new Response('<html>handler</html>', { status: 200, headers: { 'content-type': 'text/html', 'set-cookie': 'x=1' } })
    }) as unknown as typeof globalThis.fetch
    const res = await handle(new Request(`${PROD}/__/auth/handler?apiKey=k&authType=signInViaRedirect`, {
      headers: { cookie: '__Host-example_session=secret; CF_Authorization=jwt', 'cf-access-jwt-assertion': 'jwt', 'cf-connecting-ip': '1.2.3.4', accept: 'text/html' },
    }), env, { waitUntil: () => {} }, { fetch })
    expect(res.status).toBe(200)
    expect(await res.text()).toBe('<html>handler</html>')
    expect(res.headers.get('set-cookie')).toBeNull()
    expect(seen[0].url).toBe(`https://${FIREBASE_AUTH_HOST}/__/auth/handler?apiKey=k&authType=signInViaRedirect`)
    const h = seen[0].init.headers as Headers
    expect(h.get('cookie')).toBeNull()
    expect(h.get('cf-access-jwt-assertion')).toBeNull()
    expect(h.get('cf-connecting-ip')).toBeNull()
    expect(h.get('accept')).toBe('text/html')
    expect(seen[0].init.redirect).toBe('manual')
    const put = await handle(new Request(`${PROD}/__/auth/handler`, { method: 'PUT' }), env, { waitUntil: () => {} }, { fetch })
    expect(put.status).toBe(405)
  })

  it('safeNextPath: only same-origin paths survive (no open redirect through ?next=)', () => {
    for (const bad of ['https://evil.example.com', '//evil.example.com', '/\\evil.example.com', '\\\\evil', 'javascript:alert(1)', '/%2F%2Fevil.example.com', '', null, undefined, '/sign-in', '/sign-in/link?token=x', '/api/me', 'x'.repeat(600)]) {
      expect(safeNextPath(bad as string), String(bad)).toBe('/')
    }
    // An app adds its own blocked first segments (here /go).
    expect(safeNextPath('/go/1', [...BLOCKED_NEXT, 'go'])).toBe('/')
    expect(safeNextPath('/i/12?c=3#cores')).toBe('/i/12?c=3#cores')
    expect(safeNextPath('/profile#notificacoes')).toBe('/profile#notificacoes')
    expect(safeNextPath('/looks/3')).toBe('/looks/3')
  })
})
