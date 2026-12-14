// Cloudflare Turnstile, verified server-side (siteverify) before a magic link is even considered. One widget per app
// (managed mode, the app's domain and localhost); its site key is public (vars TURNSTILE_SITE_KEY), its secret a
// Worker secret (TURNSTILE_SECRET_KEY). Locally, Cloudflare's documented test keys. Fails closed: no secret, a network
// error or any answer but success = refused.
import type { AuthEnv as Env } from './types.ts'

export const SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'
/** The action the widget is rendered with on the sign-in page (web/SignInPage.tsx). */
export const TURNSTILE_ACTION = 'login'
/** The action of the interest form (web/InterestForm.tsx). */
export const TURNSTILE_INTEREST_ACTION = 'interest'
const MAX_TOKEN = 2048

/** Cloudflare's documented test secrets (1x… passes, 2x… fails, 3x… "token already spent"). */
const isTestSecret = (s: string) => /^[123]x0{30,}AA$/.test(s)

export type TurnstileOutcome = 'ok' | 'missing' | 'failed' | 'unavailable'

/**
 * `local`: the request was made on this machine (origin.ts isLocalRequest). Cloudflare's test secrets pass any token
 * from any host, so they are honoured only there: a test secret on a deployed Worker fails closed ('unavailable').
 */
export async function verifyTurnstile(env: Partial<Env>, token: unknown, ip: string | null,
  { fetch = globalThis.fetch as typeof globalThis.fetch, expectedHost = null as string | null, local = false, action = TURNSTILE_ACTION } = {}): Promise<TurnstileOutcome> {
  const secret = String(env.TURNSTILE_SECRET_KEY ?? '').trim()
  if (!secret) return 'unavailable'
  if (isTestSecret(secret) && !local) {
    console.error('turnstile: a test secret is configured on a non-local request; refusing')
    return 'unavailable'
  }
  if (typeof token !== 'string' || !token || token.length > MAX_TOKEN) return 'missing'
  const form = new FormData()
  form.set('secret', secret)
  form.set('response', token)
  if (ip && ip !== 'local') form.set('remoteip', ip)
  let body: { success?: boolean; hostname?: string; action?: string } | null
  try {
    const res = await fetch(SITEVERIFY_URL, { method: 'POST', body: form, signal: AbortSignal.timeout(8000), redirect: 'manual' })
    if (!res.ok) return 'unavailable'
    body = await res.json()
  } catch {
    return 'unavailable'
  }
  if (!body || body.success !== true) return 'failed'
  // The real widget answers with the page's hostname and our action; the test secrets (local only, above) answer
  // with placeholders.
  if (!isTestSecret(secret)) {
    if (expectedHost && body.hostname !== expectedHost) return 'failed'
    if (body.action !== action) return 'failed'
  }
  return 'ok'
}
