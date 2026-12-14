// ?next= after sign-in: only a same-origin app path survives. What is RETURNED is checked, not only the raw string:
// normalisation can turn '/.//evil.com', '/a/..//evil.com' or '/%2e//evil.com' into '//evil.com', which a browser reads
// as another host. Shared by the Worker and the web components (no dependencies).

/** The web sign-in page when the app names none. */
export const DEFAULT_SIGN_IN_PATH = '/sign-in'

/**
 * First path segments never redirected to: the sign-in page's, the API, Firebase's helper, Cloudflare's own, and those
 * of any other path given (refusal pages outside the sign-in path).
 */
export const blockedNextFor = (signInPath: string = DEFAULT_SIGN_IN_PATH, ...more: (string | undefined)[]) =>
  [...new Set([signInPath, ...more].map((p) => p?.split('/')[1] ?? '').filter(Boolean).concat('api', '__', 'cdn-cgi'))]
export const BLOCKED_NEXT = blockedNextFor()

export function safeNextPath(raw: string | null | undefined, blocked: readonly string[] = BLOCKED_NEXT): string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 500) return '/'
  if (!raw.startsWith('/') || raw.startsWith('//') || /[\\\u0000-\u001f\u007f]/.test(raw) || /%(2f|5c)/i.test(raw)) return '/'
  let u: URL
  try {
    u = new URL(raw, 'https://next.invalid')
  } catch {
    return '/'
  }
  if (u.origin !== 'https://next.invalid') return '/'
  if (u.pathname.startsWith('//') || /[\\\u0000-\u001f\u007f]/.test(u.pathname)) return '/'
  const first = u.pathname.split('/')[1] ?? ''
  if (blocked.includes(first)) return '/'
  const out = u.pathname + u.search + u.hash
  return out.startsWith('/') && !out.startsWith('//') && !out.startsWith('/\\') ? out : '/'
}
