// The app the tests run: a neutral configuration on the defaults (English, /sign-in, the sender from APP_ORIGIN), plus
// one protected route of its own (/api/items) and a hook per kind (sign out everywhere, account deletion).
import { env } from 'cloudflare:test'
import { createAuth } from '../src/index.ts'
import { createSession, sessionCookie } from '../src/sessions.ts'
import type { AuthDeps, AuthEnv } from '../src/types.ts'

export const OWNER = 'dev@example.com'
export const PROD = 'https://example.com'
export const LOCAL = 'http://localhost:8787'
export const PROJECT = 'example-project'

export const signedOutEverywhereCalls: number[] = []

export const auth = createAuth({
  app: 'example',
  appName: 'Example',
  firebaseProjectId: PROJECT,
  devEmail: OWNER,
  hooks: {
    signedOutEverywhere: (db, userId) => {
      signedOutEverywhereCalls.push(userId)
      return [db.prepare('DELETE FROM test_items WHERE user_id = ? AND id < 0').bind(userId)]
    },
  },
})

/** The test Worker: the package first, then the app's own routes behind requireUser. */
export async function handle(request: Request, e: AuthEnv, ctx: { waitUntil(p: Promise<unknown>): void }, deps: AuthDeps = {}): Promise<Response> {
  const own = await auth.handle(request, e, ctx, deps)
  if (own) return own
  const url = new URL(request.url)
  if (url.pathname === '/api/items') {
    const s = await auth.requireUser(request, e, ctx, deps)
    if (s instanceof Response) return s
    return s.finish(Response.json({ items: [] }))
  }
  return new Response('app page', { status: 200 })
}

export async function newUser(email: string): Promise<{ id: number }> {
  return (await env.DB.prepare("INSERT INTO users (email, created_at) VALUES (?, '2026-11-30T00:00:00.000Z') RETURNING id").bind(email).first<{ id: number }>())!
}

export interface Answer { status: number; json: any; text: string; headers: Headers; cookie: string | null }

export async function call(method: string, path: string, body?: unknown, o: { origin?: string; cookie?: string; ip?: string; deps?: AuthDeps; env?: Record<string, unknown>; headers?: Record<string, string> } = {}): Promise<Answer> {
  const headers: Record<string, string> = { ...(method !== 'GET' ? { 'content-type': 'application/json' } : {}), ...o.headers }
  if (o.cookie) headers.cookie = o.cookie
  if (o.ip) headers['cf-connecting-ip'] = o.ip
  const pending: Promise<unknown>[] = []
  const res = await handle(new Request((o.origin ?? PROD) + path, { method, headers, body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body) }),
    { ...env, TURNSTILE_SECRET_KEY: 'real-secret', ...o.env } as AuthEnv, { waitUntil: (p) => { pending.push(p) } }, o.deps)
  await Promise.all(pending)
  const text = await res.text()
  let json: any = null
  try { json = JSON.parse(text) } catch {}
  return { status: res.status, json, text, headers: res.headers, cookie: res.headers.get('set-cookie') }
}

/** A signed-in person (a session made directly), calling as them. */
export function person(email: string) {
  let cookie: Promise<string> | null = null
  const session = () => (cookie ??= (async () => {
    const u = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first<{ id: number }>()
    const { token } = await createSession(env.DB, u!.id, 'email')
    return sessionCookie('example', new URL(PROD), token).split(';')[0]
  })())
  return {
    call: async (method: string, path: string, body?: unknown, o: Parameters<typeof call>[3] = {}) => call(method, path, body, { ...o, cookie: await session() }),
  }
}

/** The `name=value` part of a Set-Cookie, to send back. */
export const jar = (setCookie: string | null) => setCookie!.split(';')[0]
