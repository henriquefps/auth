// RS256 JWTs checked against a JWKS (Web Crypto + fetch only): Google's securetoken keys for Firebase ID tokens
// (google.ts).
import { b64urlBytes, b64urlJson } from './crypto.ts'

const JWKS_TTL_MS = 3600_000
const JWKS_REFRESH_MIN_MS = 60_000 // unknown kid: at most one new fetch a minute
/** A refresh that fails keeps the cached keys working this much longer (Google rotates keys over days). */
export const JWKS_STALE_MAX_MS = 6 * 3600_000
/** After a failed fetch, no new attempt for this long (an outage does not cost a request per sign-in). */
export const JWKS_NEGATIVE_MS = 30_000
export const MAX_TOKEN = 8192

/** Three base64url parts within MAX_TOKEN: checked before anything costs a D1 call or a request. */
export const looksLikeJwt = (t: unknown): t is string =>
  typeof t === 'string' && t.length > 0 && t.length <= MAX_TOKEN && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(t)

export class JwtError extends Error {
  status: number
  constructor(message: string, status = 401) {
    super(message)
    this.status = status
  }
}

export interface JwksCache {
  key(url: string, kid: string): Promise<CryptoKey | null>
  clear(): void
}

/**
 * JWKS cache per URL (isolate memory): refreshed hourly and at most once a minute for an unknown kid; concurrent
 * fetches of one URL share one request; a failed refresh keeps the cached keys for JWKS_STALE_MAX_MS more
 * (stale-while-error); with nothing cached, a failure is remembered JWKS_NEGATIVE_MS (503 without a new request).
 */
export function createJwksCache({
  fetchImpl = (input: RequestInfo | URL, init?: RequestInit) => globalThis.fetch(input, init),
  now = () => Date.now(),
} = {}): JwksCache {
  const entries = new Map<string, { keys: Map<string, CryptoKey>; at: number; lastForced: number }>()
  const inflight = new Map<string, Promise<Map<string, CryptoKey>>>()
  const failedAt = new Map<string, number>()

  async function fetchKeys(url: string): Promise<Map<string, CryptoKey>> {
    const res = await fetchImpl(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8000), redirect: 'manual' })
    if (!res.ok) throw new JwtError(`Could not get the signing keys (HTTP ${res.status}).`, 503)
    const j: any = await res.json()
    const keys = new Map<string, CryptoKey>()
    for (const k of j && Array.isArray(j.keys) ? j.keys : []) {
      if (k.kty !== 'RSA' || !k.kid || (k.use && k.use !== 'sig') || (k.alg && k.alg !== 'RS256')) continue
      try {
        keys.set(k.kid, await crypto.subtle.importKey('jwk', { kty: 'RSA', n: k.n, e: k.e, alg: 'RS256', ext: true },
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']))
      } catch {}
    }
    return keys
  }

  /** One request per URL at a time; a failure is remembered (negative cache). */
  function load(url: string): Promise<Map<string, CryptoKey>> {
    const last = failedAt.get(url)
    if (last !== undefined && now() - last < JWKS_NEGATIVE_MS) return Promise.reject(new JwtError('Signing keys unavailable (recent failure).', 503))
    let p = inflight.get(url)
    if (!p) {
      p = fetchKeys(url)
        .then((keys) => { failedAt.delete(url); return keys })
        .catch((e) => {
          failedAt.set(url, now())
          throw e instanceof JwtError ? e : new JwtError(`Could not get the signing keys (${(e as Error)?.message ?? 'network'}).`, 503)
        })
        .finally(() => inflight.delete(url))
      inflight.set(url, p)
    }
    return p
  }

  return {
    async key(url, kid) {
      let e = entries.get(url)
      const t = now()
      if (!e || t - e.at > JWKS_TTL_MS) {
        try {
          e = { keys: await load(url), at: now(), lastForced: now() }
          entries.set(url, e)
        } catch (err) {
          if (!e || t - e.at > JWKS_TTL_MS + JWKS_STALE_MAX_MS) throw err
          // stale-while-error: the keys we had still verify tokens they signed
        }
      }
      if (!e.keys.has(kid) && t - e.lastForced > JWKS_REFRESH_MIN_MS) {
        e.lastForced = t
        try {
          e.keys = await load(url)
          e.at = now()
        } catch {
          // keep the keys we have; the unknown kid stays unknown
        }
      }
      return e.keys.get(kid) || null
    },
    clear() {
      entries.clear()
      failedAt.clear()
    },
  }
}

/**
 * Checks the shape, the algorithm (RS256 only, never "none" or HS*) and the signature against the key `kid` of
 * `jwksUrl`. Returns the claims; the caller checks them. Throws JwtError(401).
 */
export async function verifyRs256(token: unknown, jwksUrl: string, jwks: JwksCache): Promise<Record<string, any>> {
  if (!looksLikeJwt(token)) throw new JwtError('Malformed token.')
  const parts = token.split('.')
  let header: any, claims: any
  try {
    header = b64urlJson(parts[0])
    claims = b64urlJson(parts[1])
  } catch {
    throw new JwtError('Malformed token.')
  }
  if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string') throw new JwtError('Invalid algorithm or kid.')
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) throw new JwtError('Malformed token.')
  const key = await jwks.key(jwksUrl, header.kid)
  if (!key) throw new JwtError('Unknown token key.')
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]))
  if (!ok) throw new JwtError('Invalid signature.')
  return claims
}
