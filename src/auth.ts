// createAuth: one app's sign-in. Everything per app comes from the config; the data is the app's own D1 (env.DB), the
// tables of migrations/. auth.handle answers the package's routes and refuses cross-site writes to any /api path;
// requireUser / requireAdmin guard the app's own routes.
//
// No account enumeration: POST /api/auth/email answers the same for every well-formed address once Turnstile and the
// rate limits pass; whether a link is sent (invited or existing e-mail only) is decided after the answer, in
// waitUntil, so not even the timing differs. Every token is random (32 bytes) and stored only as its SHA-256.
import { adminRoutes } from './admin.ts'
import { safeEqual, sha256Hex, TOKEN_RE, randomToken } from './crypto.ts'
import { devOutbox, emailAllowed, emailLang, emailSender, magicLinkMessage, type EmailConfig, type EmailSender } from './email.ts'
import { forgetFirebaseUser, retryFirebaseDeletions, sweepFirebaseUsers } from './firebase-admin.ts'
import { plausibleFirebaseIdToken, verifyFirebaseIdToken } from './google.ts'
import { ApiError, crossSiteRefusal, errorResponse, json, readJson } from './http.ts'
import { interestAddStatement, interestExpireStatement } from './interest.ts'
import { JwtError } from './jwt.ts'
import { DEFAULT_SIGN_IN_PATH } from './next-path.ts'
import { appOrigin, clientIp, isLocalRequest } from './origin.ts'
import { checkEntry, enter } from './policy.ts'
import { isFirebaseAuthPath, proxyFirebaseAuth } from './proxy.ts'
import { consume, dailySendCapReached, limit, limitedFor, rateSalt, recordSendStatement, recordStatements, type Limit } from './rate-limit.ts'
import { clearSessionCookie, createSession, deleteSession, deleteUserSessions, loadSession, readSessionCookie, sessionCookie, touchSession, type Session, type SessionMethod } from './sessions.ts'
import { policyOf, policyStatement } from './settings.ts'
import { TURNSTILE_INTEREST_ACTION, verifyTurnstile } from './turnstile.ts'
import type { AuthDeps, AuthEnv, User } from './types.ts'
import { isAdmin, normalizeEmail, requireUserId } from './users.ts'

/** A magic link is valid this long, once. */
export const LINK_TTL_MS = 15 * 60_000

export interface AuthConfig {
  /** Short id, [a-z0-9-]: the cookie `__Host-<app>_session` and the rate-limit hash prefix. */
  app: string
  /** The name people read in e-mails ("Example"). */
  appName: string
  /** The Firebase project of Google sign-in; without it Google sign-in and the /__/auth proxy are off. */
  firebaseProjectId?: string
  /** The web sign-in page (default /sign-in): the magic link goes to <signInPath>/link?token=, invites to <signInPath>?email=. */
  signInPath?: string
  /** Where a refused sign-in of an e-mail without an invite goes (default <signInPath>/not-invited): the 403's `to`. */
  notInvitedPath?: string
  /** Where a refused sign-in of a disabled account goes (default <signInPath>/disabled): the 403's `to`. */
  disabledPath?: string
  /** POST /api/interest and the admin's interest list (default true). */
  interest?: boolean
  /** The local dev helper's default account (POST /api/auth/dev without an e-mail). */
  devEmail?: string
  email?: EmailConfig
  hooks?: AuthHooks
}

/** What the app adds to the package's own actions. Each is optional. */
export interface AuthHooks {
  /** Statements in the batch that signs a person out everywhere (their own "sign out everywhere", an admin disabling them): e.g. push devices. */
  signedOutEverywhere?: (db: D1Database, userId: number) => D1PreparedStatement[]
  /** Statements in the account-deletion batch, after the user row's DELETE (rows without a cascade, caches to purge later). */
  accountDeleted?: (db: D1Database, user: User) => D1PreparedStatement[]
  /** Extra fields of GET /api/me (beside `user`). */
  me?: (db: D1Database, user: User, env: AuthEnv) => Promise<Record<string, unknown>>
  /** Extra fields of GET /api/auth/config. */
  config?: (db: D1Database, env: AuthEnv) => Promise<Record<string, unknown>>
}

/** A signed-in request: who, its session, and `finish` to re-send the slid cookie on the app's answer. */
export interface Signed {
  user: User
  session: Session
  finish(res: Response): Response
}

/** What every route handler gets. */
export interface Ctx {
  request: Request
  url: URL
  env: AuthEnv
  db: D1Database
  deps: AuthDeps
  now: number
  params: Record<string, string>
  waitUntil(p: Promise<unknown>): void
}
export type SignedCtx = Ctx & { user: User; session: Session }

export interface Route {
  method: string
  path: string
  /** public: no session read; user: a session; admin: a session of an admin. */
  access: 'public' | 'user' | 'admin'
  handler(c: Ctx & Partial<Pick<SignedCtx, 'user' | 'session'>>): Promise<Response>
}

export interface ExecutionCtx { waitUntil(p: Promise<unknown>): void }

/** The package's helpers that need the config, for its own modules (admin.ts). */
export interface Internals {
  config: Required<Pick<AuthConfig, 'app' | 'appName' | 'signInPath' | 'interest'>> & AuthConfig
  sender(c: Ctx): EmailSender | null
}

function compile(path: string): RegExp {
  return new RegExp(`^${path.replace(/:(\w+)/g, '(?<$1>[^/]+)')}$`)
}

export function createAuth(config: AuthConfig) {
  if (!/^[a-z0-9-]{1,32}$/.test(config.app)) throw new Error('createAuth: app must be [a-z0-9-]{1,32}.')
  const cfg = { signInPath: DEFAULT_SIGN_IN_PATH, interest: true, ...config }
  for (const p of [cfg.signInPath, cfg.notInvitedPath, cfg.disabledPath]) {
    if (p !== undefined && !/^\/(?!\/)/.test(p)) throw new Error('createAuth: signInPath, notInvitedPath and disabledPath must start with one /.')
  }
  const refusalTo = {
    not_invited: cfg.notInvitedPath ?? `${cfg.signInPath}/not-invited`,
    account_disabled: cfg.disabledPath ?? `${cfg.signInPath}/disabled`,
  }
  const { app, appName, firebaseProjectId: projectId, hooks = {} } = cfg
  const emailCfg = cfg.email ?? {}
  // Default sender: login@ the host of APP_ORIGIN.
  const fromOf = (env: AuthEnv) => emailCfg.from ?? `${appName} <login@${URL.parse(env.APP_ORIGIN ?? '')?.hostname || 'localhost'}>`

  // Copied to a local before the call: a stored native fetch called through an object throws "Illegal invocation" in workerd.
  const fetchOf = (c: Ctx): typeof fetch => c.deps.fetch ?? globalThis.fetch
  const sender = (c: Ctx) => c.deps.email ?? emailSender(c.env, fromOf(c.env), { local: isLocalRequest(c.request), fetchImpl: fetchOf(c) })
  const internals: Internals = { config: cfg, sender }
  const lim = async (c: Ctx, kind: Parameters<typeof limit>[0], value: string): Promise<Limit> => limit(kind, value, rateSalt(c.env), app)
  const devSignInAllowed = (c: Ctx) => c.env.DEV_SIGN_IN === '1' && isLocalRequest(c.request)
  const clear = (c: Ctx) => clearSessionCookie(app, c.url)
  const signedOut = (c: Ctx) => new Response(null, { status: 204, headers: { 'set-cookie': clear(c), 'cache-control': 'no-store' } })

  const rateLimited = (waitMs: number) => {
    const r = errorResponse(429, 'rate_limited', 'Too many attempts: try again later.')
    r.headers.set('retry-after', String(Math.ceil(waitMs / 1000)))
    return r
  }
  /** The 403 of a refused sign-in; `to` is the app's page for it. */
  const refused = (reason: 'not_invited' | 'account_disabled') =>
    json(403, { code: reason, message: reason === 'not_invited' ? 'This e-mail has no invite yet.' : 'This account is disabled.', to: refusalTo[reason] })

  /** Opens a session for `user` (a new id; the one the browser had, if any, is deleted) and answers with its cookie. */
  async function signedIn(c: Ctx, user: User, method: SessionMethod): Promise<Response> {
    const { token } = await createSession(c.db, user.id, method, {
      userAgent: c.request.headers.get('user-agent'), replacing: readSessionCookie(app, c.request), now: c.now,
    })
    return json(200, { ok: true, next: '/' }, { 'set-cookie': sessionCookie(app, c.url, token) })
  }

  /** After the neutral answer: send a link only to an existing (not disabled) or admissible e-mail. */
  async function sendLink(c: Ctx, email: string, origin: string): Promise<void> {
    const entry = await checkEntry(c.db, email)
    if (entry.kind === 'denied') return
    // dev only (EMAIL_ALLOWLIST): an address off the list gets nothing, and no token or send count is spent on it.
    if (!emailAllowed(c.env, email)) return console.log('magic link: address not in EMAIL_ALLOWLIST (dev), nothing sent')
    const s = sender(c)
    if (!s) return console.error('magic link: no e-mail provider configured (RESEND_API_KEY)')
    // The global daily cap again, right before sending (the request checked it before answering).
    if (await dailySendCapReached(c.db, c.now)) return console.error('magic link: daily send cap reached')
    const token = randomToken()
    await c.db.batch([
      c.db.prepare('DELETE FROM login_tokens WHERE expires_at <= ?').bind(new Date(c.now).toISOString()),
      c.db.prepare('INSERT INTO login_tokens (token_hash, email, created_at, expires_at) VALUES (?, ?, ?, ?)')
        .bind(await sha256Hex(token), email, new Date(c.now).toISOString(), new Date(c.now + LINK_TTL_MS).toISOString()),
      recordSendStatement(c.db, c.now),
    ])
    try {
      await s.send(magicLinkMessage(appName, emailCfg, email, `${origin}${cfg.signInPath}/link?token=${token}`, emailLang(c.request.headers.get('accept-language'), emailCfg.lang)))
    } catch (e) {
      console.error('magic link: send failed:', (e as Error).message) // never the link
    }
  }

  /** Turnstile for a public form; null when it passed, else the refusal. */
  async function human(c: Ctx, token: unknown, origin: string, action?: string): Promise<Response | null> {
    const ts = await verifyTurnstile(c.env, token, clientIp(c.request), { fetch: fetchOf(c), expectedHost: new URL(origin).hostname, local: isLocalRequest(c.request), action })
    if (ts === 'unavailable') return errorResponse(503, 'unavailable', 'The human check is not available now.')
    if (ts !== 'ok') return errorResponse(400, 'turnstile_failed', 'The human check failed: try again.')
    return null
  }

  /**
   * DELETE /api/me: the account and everything of it (every per-user table cascades from users). The only admin cannot
   * go: decided in the DELETE itself (no window between a count and the delete). The rest of the batch runs only once
   * the user row is gone: the invite, pending links, the interest row and the e-mail in the admin audit (redacted).
   */
  async function deleteAccount(db: D1Database, user: User, confirmEmail: unknown): Promise<void> {
    const uid = requireUserId(user.id)
    const typed = normalizeEmail(confirmEmail) ?? ''
    if (!(await safeEqual(typed, user.email))) throw new ApiError(400, 'confirm_required', 'Type the account e-mail to confirm.')
    const gone = 'NOT EXISTS (SELECT 1 FROM users WHERE id = ?)'
    const [del] = await db.batch([
      db.prepare(`DELETE FROM users WHERE id = ?1 AND (role <> 'admin'
          OR (SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled_at IS NULL AND id <> ?1) >= 1)`).bind(uid),
      db.prepare(`DELETE FROM login_tokens WHERE email = ? AND ${gone}`).bind(user.email, uid),
      db.prepare(`DELETE FROM invites WHERE email = ? AND ${gone}`).bind(user.email, uid),
      db.prepare(`DELETE FROM interest_signups WHERE email = ? AND ${gone}`).bind(user.email, uid),
      db.prepare(`UPDATE admin_actions SET target = 'invite:(deleted account)' WHERE target = ? AND ${gone}`).bind(`invite:${user.email}`, uid),
      db.prepare(`UPDATE admin_actions SET details = json_set(details, '$.email', '(deleted account)') WHERE target = ? AND json_valid(details) AND ${gone}`).bind(`user:${uid}`, uid),
      ...(hooks.accountDeleted?.(db, user) ?? []),
    ])
    if ((del.meta?.changes ?? 0) === 0) throw new ApiError(409, 'last_admin', 'The only admin cannot delete the account.')
  }

  const route = (method: string, path: string, access: Route['access'], handler: Route['handler']): Route => ({ method, path, access, handler })

  const routes = ([
    route('GET', '/api/auth/config', 'public', async (c) => {
      // A D1 failure must not break the sign-in page: invite-only then.
      let signupOpen = false
      let extra: Record<string, unknown> = {}
      try {
        signupOpen = policyOf(await policyStatement(c.db).all()) === 'open'
        extra = (await hooks.config?.(c.db, c.env)) ?? {}
      } catch {}
      return json(200, { ...extra, turnstileSiteKey: c.env.TURNSTILE_SITE_KEY ?? '', devSignIn: devSignInAllowed(c), signupOpen, google: !!projectId, interest: cfg.interest })
    }),

    route('POST', '/api/auth/email', 'public', async (c) => {
      const body = await readJson(c.request, 'invalid_email')
      const email = normalizeEmail(typeof body.email === 'string' ? body.email : '')
      if (!email) throw new ApiError(400, 'invalid_email', 'A valid e-mail is required.')
      const origin = appOrigin(c.request, c.env)
      if (!origin) return errorResponse(503, 'unavailable', 'APP_ORIGIN is not configured.')
      const no = await human(c, body.turnstileToken, origin)
      if (no) return no
      // The app's own sending quota (everyone together): the same answer for every address, so it tells nothing.
      if (await dailySendCapReached(c.db, c.now)) return errorResponse(429, 'daily_limit', 'No more sign-in e-mails today: try again later or use Google.')
      const ip = clientIp(c.request)
      const wait = await consume(c.db, [await lim(c, 'emailPerAddress', email), await lim(c, 'emailPerAddressDay', email), await lim(c, 'emailPerIp', ip)], { now: c.now, random: c.deps.random })
      if (wait) return rateLimited(wait)
      c.waitUntil(sendLink(c, email, origin).catch((e) => console.error('magic link:', (e as Error).message)))
      return json(200, { ok: true })
    }),

    route('POST', '/api/auth/email/verify', 'public', async (c) => {
      const invalid = () => errorResponse(400, 'invalid_link', 'This link is invalid, expired or already used.')
      // The shape first: junk costs no D1 call at all.
      const { token } = await readJson(c.request, 'invalid_link')
      if (typeof token !== 'string' || !TOKEN_RE.test(token)) return invalid()
      // Read-only limit check: an unknown token writes nothing; only a confirmation that opens a session is counted.
      const l = [await lim(c, 'signInPerIp', clientIp(c.request))]
      const wait = await limitedFor(c.db, l, c.now)
      if (wait) return rateLimited(wait)
      const now = new Date(c.now).toISOString()
      // Single use, atomically: only the first confirmation flips used_at and gets the e-mail back.
      const row = await c.db.prepare('UPDATE login_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? RETURNING email')
        .bind(now, await sha256Hex(token), now).first<{ email: string }>()
      if (!row) return invalid()
      await c.db.batch(recordStatements(c.db, l, c.now))
      const r = await enter(c.db, row.email, c.now)
      if ('denied' in r) return refused(r.denied)
      return signedIn(c, r.user, 'email')
    }),

    route('POST', '/api/auth/google', 'public', async (c) => {
      const invalid = () => errorResponse(401, 'invalid_token', 'The Google sign-in could not be verified.')
      if (!projectId) return errorResponse(404, 'not_found', 'No such route.')
      const { idToken } = await readJson(c.request, 'invalid_token', 401)
      // The unsigned token first (shape, alg, kid, aud, iss, exp): junk costs no D1 call at all.
      if (!plausibleFirebaseIdToken(idToken, projectId, c.now)) return invalid()
      // Read-only limit check; only a token Google really signed is counted, so forged ones write nothing.
      const l = [await lim(c, 'signInPerIp', clientIp(c.request))]
      const wait = await limitedFor(c.db, l, c.now)
      if (wait) return rateLimited(wait)
      let id: { email: string; uid: string }
      try {
        id = await verifyFirebaseIdToken(idToken, projectId, { jwks: c.deps.jwks, now: () => c.now })
      } catch (e) {
        if (e instanceof JwtError && e.status >= 500) return errorResponse(503, 'unavailable', 'Google keys unavailable: try again.')
        return invalid()
      }
      await c.db.batch(recordStatements(c.db, l, c.now))
      // The app keeps no Firebase user: the record this sign-in created goes, accepted or refused.
      c.waitUntil(forgetFirebaseUser(projectId, c.env, c.db, { uid: id.uid }, { fetch: fetchOf(c), now: () => c.now }))
      const r = await enter(c.db, id.email, c.now)
      if ('denied' in r) return refused(r.denied)
      return signedIn(c, r.user, 'google')
    }),

    route('POST', '/api/auth/logout', 'public', async (c) => {
      await deleteSession(c.db, readSessionCookie(app, c.request))
      return signedOut(c)
    }),

    // Local development only (404 anywhere else): sign in as a user of the local table.
    route('POST', '/api/auth/dev', 'public', async (c) => {
      if (!devSignInAllowed(c)) return errorResponse(404, 'not_found', 'No such route.')
      const body = await readJson(c.request)
      const email = normalizeEmail(typeof body.email === 'string' && body.email ? body.email : cfg.devEmail)
      const row = email ? await checkEntry(c.db, email) : null
      if (!row || row.kind === 'new') return refused('not_invited')
      if (row.kind === 'denied') return refused(row.reason)
      return signedIn(c, row.user, 'dev')
    }),
    route('GET', '/api/auth/dev/outbox', 'public', async (c) => {
      if (!devSignInAllowed(c)) return errorResponse(404, 'not_found', 'No such route.')
      return json(200, { messages: devOutbox.map(({ to, subject, text }) => ({ to, subject, text })) })
    }),

    // A visitor asks for an account while sign-up is invite-only. Always {ok:true} once the form is valid, whatever
    // the address; the row is added after the answer and only for an address with neither an account nor an invite.
    // No e-mail is sent: nobody can make the app mail an address through this form.
    route('POST', '/api/interest', 'public', async (c) => {
      if (!cfg.interest) return errorResponse(404, 'not_found', 'No such route.')
      const body = await readJson(c.request, 'invalid_email')
      const email = normalizeEmail(typeof body.email === 'string' ? body.email : '')
      if (!email) throw new ApiError(400, 'invalid_email', 'A valid e-mail is required.')
      const origin = appOrigin(c.request, c.env)
      if (!origin) return errorResponse(503, 'unavailable', 'APP_ORIGIN is not configured.')
      const no = await human(c, body.turnstileToken, origin, TURNSTILE_INTEREST_ACTION)
      if (no) return no
      const wait = await consume(c.db, [await lim(c, 'interestPerIp', clientIp(c.request)), await lim(c, 'interestPerAddress', email)], { now: c.now, random: c.deps.random })
      if (wait) return rateLimited(wait)
      c.waitUntil(interestAddStatement(c.db, email, new Date(c.now).toISOString()).run().catch((e: unknown) => console.error('interest list:', (e as Error).message)))
      return json(200, { ok: true })
    }),

    route('GET', '/api/me', 'user', async (c) => {
      const u = c.user!
      return json(200, { ...((await hooks.me?.(c.db, u, c.env)) ?? {}), user: { id: u.id, email: u.email, role: u.role } })
    }),
    // Every session of the user (and what the app adds: push devices, say): no browser of theirs stays signed in.
    route('POST', '/api/auth/logout-all', 'user', async (c) => {
      await c.db.batch([deleteUserSessions(c.db, c.user!.id), ...(hooks.signedOutEverywhere?.(c.db, c.user!.id) ?? [])])
      return signedOut(c)
    }),
    route('DELETE', '/api/me', 'user', async (c) => {
      const body = await readJson(c.request, 'confirm_required')
      await deleteAccount(c.db, c.user!, body.confirmEmail)
      // The Firebase user of this e-mail, if one is left (looked up by e-mail; retried by the cron on failure).
      if (projectId) c.waitUntil(forgetFirebaseUser(projectId, c.env, c.db, { email: c.user!.email }, { fetch: fetchOf(c), now: () => c.now }))
      return signedOut(c)
    }),

    ...adminRoutes(internals),
  ] as Route[]).map((r) => ({ ...r, re: compile(r.path) }))

  const ctxOf = (request: Request, env: AuthEnv, ctx: ExecutionCtx, deps: AuthDeps = {}): Ctx => ({
    request, url: new URL(request.url), env, db: env.DB, deps, now: (deps.now ?? Date.now)(), params: {}, waitUntil: (p) => ctx.waitUntil(p),
  })

  /** The session of the request's cookie, or null; `clear` when a cookie names no live session. No writes. */
  async function lookup(c: Ctx): Promise<{ who: { user: User; session: Session } | null; clear: string | null }> {
    const token = readSessionCookie(app, c.request)
    const who = token ? await loadSession(c.db, token, c.now) : null
    const stale = !who && (token !== null || (c.request.headers.get('cookie') ?? '').includes(`${app}_session=`))
    return { who, clear: stale ? clear(c) : null }
  }

  /** A signed-in request, sliding its session (one D1 write an hour, after the answer); or the 401 to send. */
  async function signed(c: Ctx): Promise<Signed | Response> {
    const { who, clear: stale } = await lookup(c)
    if (!who) {
      const r = errorResponse(401, 'unauthorized', 'Sign in.')
      if (stale) r.headers.append('set-cookie', stale)
      return r
    }
    const slide = touchSession(c.db, who.session, c.now)
    if (slide) c.waitUntil(slide.run().catch(() => {}))
    const token = readSessionCookie(app, c.request)
    return {
      ...who,
      finish(res) {
        // Re-send the slid cookie with the answer, unless the route set or cleared it itself.
        if (!slide || !token || res.headers.has('set-cookie')) return res
        const out = new Response(res.body, res)
        out.headers.append('set-cookie', sessionCookie(app, c.url, token))
        return out
      },
    }
  }

  const forbidden = () => errorResponse(403, 'forbidden', 'Only an admin can do this.')

  async function run(c: Ctx, fn: () => Promise<Response>): Promise<Response> {
    try {
      return await fn()
    } catch (e) {
      if (e instanceof ApiError) return errorResponse(e.status, e.code, e.message)
      console.error(`${c.request.method} ${c.url.pathname}:`, e)
      return errorResponse(500, 'internal', 'Something went wrong.')
    }
  }

  return {
    config: cfg,
    routes,

    /**
     * Answers the package's routes (and the /__/auth proxy); null when the request is not one of them. Before that,
     * any non-GET under /api must pass the CSRF guard: call it first and every /api write of the app is guarded too.
     */
    async handle(request: Request, env: AuthEnv, ctx: ExecutionCtx, deps: AuthDeps = {}): Promise<Response | null> {
      const c = ctxOf(request, env, ctx, deps)
      if (projectId && isFirebaseAuthPath(c.url.pathname)) return proxyFirebaseAuth(request, `${projectId}.firebaseapp.com`, deps.fetch)
      const csrf = crossSiteRefusal(request, env)
      if (csrf) return csrf
      let pathHit = false
      for (const r of routes) {
        const m = r.re.exec(c.url.pathname)
        if (!m) continue
        pathHit = true
        if (r.method !== request.method) continue
        c.params = { ...m.groups }
        return run(c, async () => {
          if (r.access === 'public') return r.handler(c)
          const s = await signed(c)
          if (s instanceof Response) return s
          if (r.access === 'admin' && !isAdmin(s.user)) return forbidden()
          return s.finish(await run(c, () => r.handler({ ...c, user: s.user, session: s.session })))
        })
      }
      return pathHit ? errorResponse(405, 'method_not_allowed', 'Method not allowed.') : null
    },

    /** The signed-in user and session of a request, or null. Reads only. */
    async getSession(request: Request, env: AuthEnv, deps: AuthDeps = {}) {
      return (await lookup(ctxOf(request, env, { waitUntil: () => {} }, deps))).who
    },

    /** A signed-in request (`finish(res)` re-sends the slid cookie), or the 401 Response to return. */
    requireUser(request: Request, env: AuthEnv, ctx: ExecutionCtx, deps: AuthDeps = {}): Promise<Signed | Response> {
      return signed(ctxOf(request, env, ctx, deps))
    },

    /** As requireUser, and 403 unless the user is an admin (users.role, read from D1 now). */
    async requireAdmin(request: Request, env: AuthEnv, ctx: ExecutionCtx, deps: AuthDeps = {}): Promise<Signed | Response> {
      const s = await signed(ctxOf(request, env, ctx, deps))
      return s instanceof Response || isAdmin(s.user) ? s : forbidden()
    },

    /** Signs this browser out (deletes its session) and answers 204 with the cookie cleared. */
    async signOut(request: Request, env: AuthEnv): Promise<Response> {
      const c = ctxOf(request, env, { waitUntil: () => {} })
      await deleteSession(c.db, readSessionCookie(app, request))
      return signedOut(c)
    },

    /** Statements that sign a user out everywhere (with the app's hook), for the app's own batches. */
    signOutEverywhereStatements: (db: D1Database, userId: number) => [deleteUserSessions(db, userId), ...(hooks.signedOutEverywhere?.(db, userId) ?? [])],

    /** The cron: Firebase deletions retried and leftovers swept, old interest rows expired. Never throws. */
    async scheduled(env: AuthEnv, deps: AuthDeps = {}): Promise<void> {
      const now = (deps.now ?? Date.now)()
      await env.DB.batch([interestExpireStatement(env.DB, now), env.DB.prepare('DELETE FROM login_tokens WHERE expires_at <= ?').bind(new Date(now).toISOString())])
        .catch((e) => console.error('auth cron:', (e as Error).message))
      if (!projectId) return
      const opts = { fetch: deps.fetch, now: () => now }
      await retryFirebaseDeletions(projectId, env, env.DB, opts).catch((e) => console.error('firebase retry:', (e as Error).message))
      await sweepFirebaseUsers(projectId, env, opts)
    },
  }
}

export type Auth = ReturnType<typeof createAuth>
