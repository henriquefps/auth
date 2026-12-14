// User management and the interest list, the invite
// e-mail, the per-app e-mail customisation, and the guards an app uses for its own routes.
import { env } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { createAuth } from '../src/index.ts'
import { DEFAULT_BRAND_COLOR, EmailRefusedError, inviteMessage, magicLinkMessage, type EmailMessage, type EmailSender } from '../src/email.ts'
import { enter } from '../src/policy.ts'
import { interestExpireStatement, INTEREST_KEEP_DAYS } from '../src/interest.ts'
import { SITEVERIFY_URL, TURNSTILE_INTEREST_ACTION } from '../src/turnstile.ts'
import type { AuthEnv } from '../src/types.ts'
import { auth, call as rawCall, newUser, OWNER, person, PROD } from './helpers.ts'

const db = () => env.DB
const count = async (table: string) => (await db().prepare(`SELECT COUNT(*) n FROM ${table}`).first<{ n: number }>())!.n
const interestRows = async () => (await db().prepare('SELECT email, created_at FROM interest_signups ORDER BY id').all<{ email: string; created_at: string }>()).results

function turnstile(action = TURNSTILE_INTEREST_ACTION) {
  return (async (url: string, init?: RequestInit) => {
    if (String(url) !== SITEVERIFY_URL) throw new Error(`unexpected fetch ${url}`)
    const token = String((init!.body as FormData).get('response'))
    return Response.json({ success: token === 'ok-token', hostname: 'example.com', action })
  }) as unknown as typeof fetch
}

function fakeMail(fail?: Error) {
  const sent: EmailMessage[] = []
  const sender: EmailSender = { async send(m) { if (fail) throw fail; sent.push(m) } }
  return { sender, sent }
}

type O = { ip?: string; cookie?: string; env?: Record<string, unknown>; fetch?: typeof fetch; email?: EmailSender }
const call = (method: string, path: string, body?: unknown, o: O = {}) =>
  rawCall(method, path, body, { ip: o.ip ?? '203.0.113.7', cookie: o.cookie, env: o.env, deps: { fetch: o.fetch ?? turnstile(), email: o.email } })
const admin = () => person(OWNER)

describe('the interest list', () => {
  it('answers the same for an account, an invite, a disabled account, an address already on the list and a new one; only the new one is added', async () => {
    await newUser('conta@example.com')
    await newUser('desativada@example.com')
    await db().prepare("UPDATE users SET disabled_at = '2030-01-01T00:00:00.000Z' WHERE email = 'desativada@example.com'").run()
    await db().prepare("INSERT INTO invites (email, created_at) VALUES ('convidada@example.com', '2030-01-01T00:00:00.000Z')").run()
    const answers = []
    let i = 0
    for (const email of [OWNER, 'conta@example.com', 'Convidada@Example.com', 'desativada@example.com', 'nova@example.com', 'nova@example.com']) {
      const r = await call('POST', '/api/interest', { email, turnstileToken: 'ok-token' }, { ip: `198.51.100.${++i}` })
      answers.push([r.status, r.text, [...r.headers.entries()].filter(([k]) => k !== 'date').sort()])
    }
    for (const a of answers) expect(a).toEqual(answers[0])
    expect(answers[0][0]).toBe(200)
    expect(JSON.parse(answers[0][1] as string)).toEqual({ ok: true })
    expect((await interestRows()).map((r) => r.email)).toEqual(['nova@example.com'])
    expect(await count('invites')).toBe(1)
    expect(await count('login_tokens')).toBe(0)
  })

  it('the second request keeps the first date', async () => {
    await call('POST', '/api/interest', { email: 'nova@example.com', turnstileToken: 'ok-token' }, { ip: '198.51.100.1' })
    const first = (await interestRows())[0].created_at
    await new Promise((r) => setTimeout(r, 5))
    await call('POST', '/api/interest', { email: 'nova@example.com', turnstileToken: 'ok-token' }, { ip: '198.51.100.2' })
    expect(await interestRows()).toEqual([{ email: 'nova@example.com', created_at: first }])
  })

  it('refuses a bad address, a failed or missing check (fails closed), and goes over neither limit', async () => {
    expect((await call('POST', '/api/interest', { email: 'nope', turnstileToken: 'ok-token' })).json.code).toBe('invalid_email')
    expect((await call('POST', '/api/interest', { email: 'a@example.com', turnstileToken: 'bad' })).json.code).toBe('turnstile_failed')
    expect((await call('POST', '/api/interest', { email: 'a@example.com' })).json.code).toBe('turnstile_failed')
    expect((await call('POST', '/api/interest', { email: 'a@example.com', turnstileToken: 'ok-token' }, { env: { TURNSTILE_SECRET_KEY: '' } })).status).toBe(503)
    // The sign-in widget's token (action "login") is not the interest form's.
    expect((await call('POST', '/api/interest', { email: 'a@example.com', turnstileToken: 'ok-token' }, { fetch: turnstile('login') })).json.code).toBe('turnstile_failed')
    for (let n = 1; n <= 3; n++) expect((await call('POST', '/api/interest', { email: 'b@example.com', turnstileToken: 'ok-token' }, { ip: `192.0.2.${n}` })).status).toBe(200)
    expect((await call('POST', '/api/interest', { email: 'b@example.com', turnstileToken: 'ok-token' }, { ip: '192.0.2.99' })).status).toBe(429)
    for (let n = 1; n <= 10; n++) expect((await call('POST', '/api/interest', { email: `c${n}@example.com`, turnstileToken: 'ok-token' }, { ip: '192.0.2.200' })).status).toBe(200)
    const over = await call('POST', '/api/interest', { email: 'c11@example.com', turnstileToken: 'ok-token' }, { ip: '192.0.2.200' })
    expect([over.status, over.json.code]).toEqual([429, 'rate_limited'])
    expect(await count('interest_signups')).toBe(11)
  })

  it('the admin lists, invites (the invite e-mail goes) and removes; the audit of a removal has no address', async () => {
    const mail = fakeMail()
    const ids = (await db().prepare(`INSERT INTO interest_signups (email, created_at) VALUES ('um@example.com', ?1), ('dois@example.com', ?1), ('velho@example.com', '2020-01-01T00:00:00.000Z') RETURNING id`)
      .bind(new Date().toISOString()).all<{ id: number }>()).results.map((r) => r.id)
    const A = admin()
    const list = await A.call('GET', '/api/admin/interest')
    expect(list.json.total).toBe(3)
    expect(list.json.last7Days).toBe(2)
    expect(list.json.signups.map((s: any) => s.email)).toEqual(['dois@example.com', 'um@example.com', 'velho@example.com'])
    const inv = await A.call('POST', `/api/admin/interest/${ids[0]}/invite`, {}, { deps: { email: mail.sender } })
    expect(inv.status).toBe(200)
    expect(inv.json).toMatchObject({ emailed: true, emailError: null, invite: { email: 'um@example.com', emailCount: 1 } })
    expect(mail.sent.map((m) => m.to)).toEqual(['um@example.com'])
    // The daily e-mail cap reached: the invite is made, the e-mail waits, and the answer says why.
    await db().prepare("INSERT INTO settings (key, value, updated_at) VALUES ('magic_link_daily_cap', '0', '2030-01-01T00:00:00.000Z')").run()
    const capped = await A.call('POST', `/api/admin/interest/${ids[1]}/invite`, {}, { deps: { email: mail.sender } })
    expect(capped.json).toMatchObject({ emailed: false, emailError: 'daily_limit', invite: { email: 'dois@example.com' } })
    expect((await db().prepare('SELECT email FROM invites ORDER BY id').all()).results.map((r: any) => r.email)).toEqual(['um@example.com', 'dois@example.com'])
    expect((await A.call('DELETE', `/api/admin/interest/${ids[2]}`)).json).toEqual({ removed: 1 })
    expect((await A.call('DELETE', `/api/admin/interest/${ids[2]}`)).status).toBe(404)
    expect(await count('interest_signups')).toBe(0)
    const audit = (await db().prepare("SELECT action, target, details FROM admin_actions WHERE action IN ('invite_add', 'interest_remove') ORDER BY id").all<any>()).results
    expect(audit).toEqual([
      { action: 'invite_add', target: 'invite:um@example.com', details: '{"from":"interest"}' },
      { action: 'invite_add', target: 'invite:dois@example.com', details: '{"from":"interest"}' },
      { action: 'interest_remove', target: `interest:${ids[2]}`, details: '{}' },
    ])
    expect(JSON.stringify(await db().prepare('SELECT * FROM admin_actions').all())).not.toContain('velho@')
    await newUser('friend@example.com')
    expect((await person('friend@example.com').call('GET', '/api/admin/interest')).status).toBe(403)
  })

  it('an address already an account: inviting takes it off the list and says so', async () => {
    await newUser('ja@example.com')
    const id = (await db().prepare("INSERT INTO interest_signups (email, created_at) VALUES ('ja@example.com', '2030-01-01T00:00:00.000Z') RETURNING id").first<{ id: number }>())!.id
    const r = await admin().call('POST', `/api/admin/interest/${id}/invite`, { sendEmail: false })
    expect([r.status, r.json.code]).toEqual([409, 'already_member'])
    expect(await count('interest_signups')).toBe(0)
  })

  it('a row leaves the list with an invite made another way, with the account created, with the account deleted, and after 180 days', async () => {
    const add = (email: string, at = '2030-01-01T00:00:00.000Z') => db().prepare('INSERT INTO interest_signups (email, created_at) VALUES (?, ?)').bind(email, at).run()
    await add('convite@example.com')
    await admin().call('POST', '/api/admin/invites', { email: 'convite@example.com' })
    expect(await interestRows()).toEqual([])
    await db().prepare("INSERT INTO settings (key, value, updated_at) VALUES ('signup_policy', 'open', '2030-01-01T00:00:00.000Z')").run()
    await add('entrou@example.com')
    expect(await enter(db(), 'entrou@example.com')).toHaveProperty('user')
    expect(await interestRows()).toEqual([])
    await add('apagada@example.com')
    await newUser('apagada@example.com')
    expect((await person('apagada@example.com').call('DELETE', '/api/me', { confirmEmail: 'apagada@example.com' })).status).toBe(204)
    expect(await interestRows()).toEqual([])
    const now = Date.parse('2031-01-01T00:00:00.000Z')
    await add('velho@example.com', new Date(now - (INTEREST_KEEP_DAYS + 1) * 86_400_000).toISOString())
    await add('recente@example.com', new Date(now - 10 * 86_400_000).toISOString())
    await interestExpireStatement(db(), now).run()
    expect((await interestRows()).map((r) => r.email)).toEqual(['recente@example.com'])
    // auth.scheduled runs the same expiry.
    await add('velho2@example.com', '2020-01-01T00:00:00.000Z')
    await auth.scheduled(env as AuthEnv)
    expect((await interestRows()).map((r) => r.email)).toEqual(['recente@example.com'])
  })

  it('an app with interest: false has no form and no list', async () => {
    const off = createAuth({ app: 'other', appName: 'Other', interest: false })
    const req = (method: string, path: string) => new Request(PROD + path, { method, headers: { 'content-type': 'application/json' }, body: method === 'GET' ? undefined : '{}' })
    expect((await off.handle(req('POST', '/api/interest'), env as AuthEnv, { waitUntil: () => {} }))!.status).toBe(404)
  })
})

describe('the invite e-mail', () => {
  const resend = { RESEND_API_KEY: '' }

  it('goes once a day per invite, counts against the daily cap, links to the sign-in page with the address prefilled', async () => {
    const mail = fakeMail()
    const A = admin()
    const inv = (await A.call('POST', '/api/admin/invites', { email: 'Nova@Example.com' })).json
    const t0 = Date.now()
    const sent = await A.call('POST', `/api/admin/invites/${inv.id}/email`, undefined, { env: resend, deps: { email: mail.sender, now: () => t0 } })
    expect(sent.status).toBe(200)
    expect(sent.json).toMatchObject({ emailCount: 1 })
    const m = mail.sent[0]
    expect(m).toMatchObject({ to: 'nova@example.com', subject: 'Your invite to Example' })
    expect(m.text).toContain('https://example.com/sign-in?email=nova%40example.com')
    expect(m.html).toContain(DEFAULT_BRAND_COLOR)
    expect((await A.call('POST', `/api/admin/invites/${inv.id}/email`, undefined, { deps: { email: mail.sender, now: () => t0 + 3600_000 } })).json.code).toBe('too_soon')
    expect((await A.call('POST', `/api/admin/invites/${inv.id}/email`, undefined, { deps: { email: mail.sender, now: () => t0 + 86400_000 + 1 } })).json.emailCount).toBe(2)
    expect(await db().prepare("SELECT COUNT(*) n FROM auth_rate_events WHERE bucket = 'emailSent:global'").first()).toEqual({ n: 2 })
    const log = (await A.call('GET', '/api/admin/actions')).json.actions.filter((a: any) => a.action === 'invite_email')
    expect(log.map((a: any) => a.details)).toEqual([{ outcome: 'sent', count: 2 }, { outcome: 'sent', count: 1 }])
  })

  it('adding an invite with sendEmail: true sends it and starts the 24-hour hold; without a provider the invite stays and says why', async () => {
    const mail = fakeMail()
    const A = admin()
    const t0 = Date.now()
    const added = await A.call('POST', '/api/admin/invites', { email: 'nova@example.com', sendEmail: true }, { deps: { email: mail.sender, now: () => t0 } })
    expect(added.json).toMatchObject({ email: 'nova@example.com', emailed: true, emailError: null, emailCount: 1, emailedAt: new Date(t0).toISOString() })
    expect(mail.sent.map((m) => m.to)).toEqual(['nova@example.com'])
    const again = await A.call('POST', `/api/admin/invites/${added.json.id}/email`, undefined, { deps: { email: mail.sender, now: () => t0 + 86400_000 - 1 } })
    expect([again.status, again.json.code]).toEqual([429, 'too_soon'])
    expect(mail.sent).toHaveLength(1)
    expect((await A.call('GET', '/api/admin/invites')).json.invites[0]).toMatchObject({ emailedAt: new Date(t0).toISOString(), emailCount: 1 })
    expect((await A.call('POST', '/api/admin/invites', { email: 'outra@example.com', sendEmail: true })).json).toMatchObject({ email: 'outra@example.com', emailed: false, emailError: 'unavailable' })
    expect((await A.call('POST', '/api/admin/invites', { email: 'mais@example.com', sendEmail: 'yes' })).json.code).toBe('invalid_body')
    expect(await count('invites')).toBe(2)
  })

  it('a refusal gives the claim back (no 24 hours, no cap count); a timeout keeps it', async () => {
    const A = admin()
    const inv = (await A.call('POST', '/api/admin/invites', { email: 'nova@example.com' })).json
    const errors = console.error
    console.error = () => {}
    try {
      const refused = await A.call('POST', `/api/admin/invites/${inv.id}/email`, undefined, { deps: { email: fakeMail(new EmailRefusedError(422)).sender } })
      expect([refused.status, refused.json.code]).toEqual([502, 'send_failed'])
      expect(await db().prepare('SELECT emailed_at, email_count FROM invites').first()).toEqual({ emailed_at: null, email_count: 0 })
      expect(await count('auth_rate_events')).toBe(0)
      const timeout = await A.call('POST', `/api/admin/invites/${inv.id}/email`, undefined, { deps: { email: fakeMail(new Error('timeout')).sender } })
      expect(timeout.status).toBe(502)
      expect(await db().prepare('SELECT email_count FROM invites').first()).toEqual({ email_count: 1 })
    } finally {
      console.error = errors
    }
    // No provider configured, an accepted invite.
    expect((await A.call('POST', `/api/admin/invites/${inv.id}/email`)).status).toBe(429) // the claim of the timeout stands
    await db().prepare("UPDATE invites SET accepted_at = '2030-01-01T00:00:00.000Z', emailed_at = NULL").run()
    expect((await A.call('POST', `/api/admin/invites/${inv.id}/email`, undefined, { deps: { email: fakeMail().sender } })).json.code).toBe('already_member')
  })
})

describe('the e-mail is the app\'s own', () => {
  it('app name, brand colour, logo and any string per language', () => {
    const m = magicLinkMessage('Demo', { brand: { color: '#7a3cff', logoUrl: 'https://demo.example.com/icon.png' }, magicLinkText: { en: { subject: 'Your Demo link', footer: 'Demo · your notes' } } },
      'a@example.com', 'https://demo.example.com/sign-in/link?token=x', 'en')
    expect(m.subject).toBe('Your Demo link')
    expect(m.html).toContain('#7a3cff')
    expect(m.html).not.toContain(DEFAULT_BRAND_COLOR)
    expect(m.html).toContain('src="https://demo.example.com/icon.png"')
    expect(m.text).toContain('Demo · your notes')
    expect(m.text).toContain('Tap the button below to sign in to Demo')
    // A colour or logo that is not one is ignored (never injected into the HTML).
    const bad = magicLinkMessage('Demo', { brand: { color: 'red;background:url(x)', logoUrl: 'javascript:alert(1)' } }, 'a@example.com', 'https://demo.example.com/x', 'pt-BR')
    expect(bad.html).not.toContain('javascript:')
    expect(bad.html).not.toContain('url(x)')
  })

  it('a full template override (HTML and text), for the magic link and the invite', () => {
    const cfg = {
      lang: 'en' as const,
      magicLinkTemplate: ({ url, appName, text }: { url: string; appName: string; text: { title: string } }) => ({ subject: `[${appName}] ${text.title}`, text: `go: ${url}`, html: `<a href="${url}">go</a>` }),
      inviteTemplate: ({ url }: { url: string }) => ({ subject: 'Join', text: url, html: `<p>${url}</p>` }),
      inviteText: { en: { points: ['One', 'Two'] } },
    }
    expect(magicLinkMessage('Demo', cfg, 'a@example.com', 'https://demo.example.com/l', 'en')).toEqual({ to: 'a@example.com', subject: '[Demo] Sign in to Demo', text: 'go: https://demo.example.com/l', html: '<a href="https://demo.example.com/l">go</a>' })
    expect(inviteMessage('Demo', cfg, 'a@example.com', 'https://demo.example.com/sign-in?email=a')).toMatchObject({ subject: 'Join', text: 'https://demo.example.com/sign-in?email=a' })
    const points = inviteMessage('Demo', { lang: 'en', inviteText: { en: { points: ['One', 'Two'] } } }, 'a@example.com', 'https://demo.example.com/sign-in')
    expect(points.text).toContain('- One\n- Two')
    expect(points.subject).toBe('Your invite to Demo')
  })
})

describe('guards for the app\'s own routes', () => {
  it('auth.handle refuses cross-site or non-JSON writes to ANY /api path, the app\'s included, before the app runs', async () => {
    expect((await rawCall('POST', '/api/items', {}, { headers: { origin: 'https://evil.example.com' } })).status).toBe(403)
    expect((await rawCall('POST', '/api/items', {}, { headers: { 'content-type': 'text/plain' } })).status).toBe(415)
    expect((await rawCall('GET', '/api/items', undefined, { headers: { 'sec-fetch-site': 'cross-site' } })).status).toBe(401) // reads are never refused
    expect((await rawCall('POST', '/elsewhere', 'x', { headers: { 'content-type': 'text/plain' } })).status).toBe(200) // outside /api
  })

  it('requireUser, requireAdmin, getSession, signOut', async () => {
    await newUser('friend@example.com')
    const ctx = { waitUntil: () => {} }
    const asPerson = async (email: string) => {
      const r = await person(email).call('GET', '/api/me')
      expect(r.status).toBe(200)
    }
    await asPerson(OWNER)
    const req = (cookie?: string) => new Request(`${PROD}/api/x`, { headers: cookie ? { cookie } : {} })
    expect(((await auth.requireUser(req(), env as AuthEnv, ctx)) as Response).status).toBe(401)
    const { createSession, sessionCookie } = await import('../src/sessions.ts')
    const cookieOf = async (id: number) => sessionCookie('example', new URL(PROD), (await createSession(db(), id, 'email')).token).split(';')[0]
    const ownerCookie = await cookieOf(1)
    const friendId = (await db().prepare("SELECT id FROM users WHERE email = 'friend@example.com'").first<{ id: number }>())!.id
    const friendCookie = await cookieOf(friendId)
    const s = await auth.requireAdmin(req(ownerCookie), env as AuthEnv, ctx)
    expect(s).not.toBeInstanceOf(Response)
    expect(((await auth.requireAdmin(req(friendCookie), env as AuthEnv, ctx)) as Response).status).toBe(403)
    expect((await auth.getSession(req(friendCookie), env as AuthEnv))!.user).toMatchObject({ email: 'friend@example.com', role: 'user' })
    const out = await auth.signOut(req(friendCookie), env as AuthEnv)
    expect(out.status).toBe(204)
    expect(out.headers.get('set-cookie')).toMatch(/Max-Age=0/)
    expect(await auth.getSession(req(friendCookie), env as AuthEnv)).toBeNull()
  })

  it('every admin route: 401 signed out, 403 for a non-admin', async () => {
    await newUser('friend@example.com')
    const F = person('friend@example.com')
    const admins = auth.routes.filter((r) => r.access === 'admin')
    expect(admins.length).toBeGreaterThanOrEqual(11)
    for (const r of admins) {
      const path = r.path.replace(':id', '1')
      const body = r.method === 'GET' ? undefined : {}
      expect((await rawCall(r.method, path, body)).status, `${r.method} ${r.path}`).toBe(401)
      expect((await F.call(r.method, path, body)).status, `${r.method} ${r.path}`).toBe(403)
    }
  })

  it('the hooks add to /api/me and /api/auth/config', async () => {
    const withHooks = createAuth({ app: 'demo', appName: 'Demo', hooks: { me: async (_db, u) => ({ plan: u.id === 1 ? 'owner' : 'free' }), config: async () => ({ affiliateLinks: false }) } })
    const { createSession, sessionCookie } = await import('../src/sessions.ts')
    const cookie = sessionCookie('demo', new URL(PROD), (await createSession(db(), 1, 'email')).token).split(';')[0]
    const me = await withHooks.handle(new Request(`${PROD}/api/me`, { headers: { cookie } }), env as AuthEnv, { waitUntil: () => {} })
    expect(await me!.json()).toEqual({ plan: 'owner', user: { id: 1, email: OWNER, role: 'admin' } })
    const conf = await withHooks.handle(new Request(`${PROD}/api/auth/config`), env as AuthEnv, { waitUntil: () => {} })
    expect(await conf!.json()).toMatchObject({ affiliateLinks: false, google: false, signupOpen: false })
    // Without a Firebase project, Google sign-in is off.
    const g = await withHooks.handle(new Request(`${PROD}/api/auth/google`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }), env as AuthEnv, { waitUntil: () => {} })
    expect(g!.status).toBe(404)
    // The other app's cookie name: example's session is not demo's.
    const otherCookie = cookie.replace('__Host-demo_session', '__Host-example_session')
    expect((await withHooks.handle(new Request(`${PROD}/api/me`, { headers: { cookie: otherCookie } }), env as AuthEnv, { waitUntil: () => {} }))!.status).toBe(401)
  })
})
