// Small crypto helpers of the sign-in (Web Crypto only). Tokens, session ids and their hashes never reach a log.
const encoder = new TextEncoder()

export function b64url(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let s = ''
  for (let i = 0; i < view.length; i++) s += String.fromCharCode(view[i])
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function b64urlBytes(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4))
  const out = new Uint8Array(b.length)
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i)
  return out
}

export const b64urlJson = (s: string): any => JSON.parse(new TextDecoder().decode(b64urlBytes(s)))

/** A random secret of 32 bytes, base64url (43 characters): session ids and magic-link tokens. */
export const randomToken = () => b64url(crypto.getRandomValues(new Uint8Array(32)))

/** The shape randomToken produces; anything else is refused before a database lookup. */
export const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/

export async function sha256Hex(text: string): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', encoder.encode(text))
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/**
 * Constant-time comparison: compares the SHA-256 of both, so neither the content nor the length leaks through
 * timing. Used wherever a secret is compared with a value outside the database's own lookup (the typed e-mail of
 * the account deletion, hash re-checks after a lookup).
 */
export async function safeEqual(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([crypto.subtle.digest('SHA-256', encoder.encode(a)), crypto.subtle.digest('SHA-256', encoder.encode(b))])
  return (crypto.subtle as SubtleCrypto & { timingSafeEqual(a: ArrayBuffer, b: ArrayBuffer): boolean }).timingSafeEqual(da, db)
}
