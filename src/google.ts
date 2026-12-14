// Google sign-in through Firebase Authentication (one Firebase project per app). The browser signs in with the
// Firebase JS SDK and sends the Firebase ID token; the Worker verifies it itself (no Firebase Admin SDK): RS256
// against Google's securetoken JWKS (cached), aud = the project, iss = securetoken.google.com/<project>, exp / iat /
// auth_time, a sub, email_verified true and the sign-in provider google.com. The verified e-mail is the identity
// (users.email): a Google account and a magic link for the same address are the same user.
import { normalizeEmail } from './users.ts'
import { b64urlJson } from './crypto.ts'
import { createJwksCache, JwtError, looksLikeJwt, verifyRs256, type JwksCache } from './jwt.ts'

export const GOOGLE_JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'
const SKEW_S = 60
/**
 * The web app signs in and sends the token at once, keeping no Firebase session of its own (session persistence,
 * signed out right after): an older sign-in is refused, so a leaked ID token cannot open sessions for an hour.
 */
export const MAX_AUTH_AGE_S = 600

const defaultJwks = createJwksCache()

/**
 * A cheap look at the UNSIGNED token, before anything costs a D1 call or a request: RS256 with a kid, our audience
 * and issuer, not expired. Junk that only has the right shape stops here; the real check is verifyFirebaseIdToken.
 */
export function plausibleFirebaseIdToken(token: unknown, projectId: string, nowMs = Date.now()): boolean {
  if (!looksLikeJwt(token)) return false
  try {
    const [h, p] = token.split('.')
    const header = b64urlJson(h), c = b64urlJson(p)
    if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid || header.kid.length > 128) return false
    if (!c || c.aud !== projectId || c.iss !== `https://securetoken.google.com/${projectId}`) return false
    return typeof c.exp === 'number' && c.exp + SKEW_S >= Math.floor(nowMs / 1000)
  } catch {
    return false
  }
}

export interface GoogleIdentity { email: string; uid: string }

export async function verifyFirebaseIdToken(token: unknown, projectId: string, { jwks = defaultJwks, now = () => Date.now() }:
  { jwks?: JwksCache; now?: () => number } = {}): Promise<GoogleIdentity> {
  const c = await verifyRs256(token, GOOGLE_JWKS_URL, jwks)
  const t = Math.floor(now() / 1000)
  if (c.aud !== projectId) throw new JwtError('Invalid audience.')
  if (c.iss !== `https://securetoken.google.com/${projectId}`) throw new JwtError('Invalid issuer.')
  if (typeof c.exp !== 'number' || c.exp + SKEW_S < t) throw new JwtError('Token expired.')
  if (typeof c.iat !== 'number' || c.iat - SKEW_S > t) throw new JwtError('Token issued in the future.')
  if (typeof c.auth_time !== 'number' || c.auth_time - SKEW_S > t) throw new JwtError('Invalid auth_time.')
  if (t - c.auth_time > MAX_AUTH_AGE_S) throw new JwtError('Sign-in too old.')
  if (typeof c.sub !== 'string' || !c.sub || c.sub.length > 128) throw new JwtError('Invalid subject.')
  if (c.firebase?.sign_in_provider !== 'google.com') throw new JwtError('Not a Google sign-in.')
  if (c.email_verified !== true) throw new JwtError('E-mail not verified.')
  const email = typeof c.email === 'string' ? normalizeEmail(c.email) : null
  if (!email) throw new JwtError('E-mail missing.')
  return { email, uid: c.sub }
}
