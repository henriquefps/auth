// Which origin a request belongs to, and whether it was made on this machine. Links in e-mails are built from
// APP_ORIGIN, or from the request's own origin only for a local request (and, in dev only, a preview of the dev
// Worker): the Host header alone is never trusted in production.
import { isDevEnv, type AuthEnv as Env } from './types.ts'

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1'])
const LOOPBACK_IPS = new Set(['127.0.0.1', '::1'])

/**
 * A request made on this machine: a loopback URL and, when Cloudflare (or `wrangler dev`) names the client, a
 * loopback client. A deployed Worker's URL is always its custom domain and it sees the real
 * client in CF-Connecting-IP, so this is false in production even with a forged Host.
 */
export function isLocalRequest(request: Request): boolean {
  let host: string
  try {
    host = new URL(request.url).hostname.toLowerCase()
  } catch {
    return false
  }
  if (!LOOPBACK_HOSTS.has(host)) return false
  const ip = request.headers.get('CF-Connecting-IP')
  return ip === null || LOOPBACK_IPS.has(ip)
}

/** The plain-http loopback (local development): the only place the session cookie is not `Secure`. */
export const isPlainLoopback = (url: URL) => url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname.toLowerCase())

/**
 * The origin links point to: the request's own on this machine, else APP_ORIGIN (null when unset or invalid). In dev
 * only (APP_ENV "dev"), a preview's own origin: an https request to a host ONE label under APP_ORIGIN's host
 * (`<branch>.dev.example.com` for APP_ORIGIN `https://dev.example.com`, which only previews of the dev Worker are served on), so a preview's magic link
 * comes back to the preview and its Turnstile hostname is the preview's. Production never looks at the request's host.
 */
export function appOrigin(request: Request, env: Partial<Env>): string | null {
  if (isLocalRequest(request)) return new URL(request.url).origin
  let app: URL
  try {
    app = new URL(String(env.APP_ORIGIN ?? ''))
  } catch {
    return null
  }
  if (app.protocol !== 'https:') return null
  if (isDevEnv(env)) {
    const own = new URL(request.url)
    const host = own.hostname.toLowerCase()
    const label = host.endsWith('.' + app.hostname) ? host.slice(0, -app.hostname.length - 1) : ''
    if (own.protocol === 'https:' && !own.port && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return `https://${host}`
  }
  return app.origin
}

/** The client's IP as Cloudflare reports it ("local" for a request without one: wrangler dev, tests). */
export const clientIp = (request: Request) => (request.headers.get('CF-Connecting-IP') ?? 'local').slice(0, 64)

/**
 * The rate-limit key of an IP: an IPv4 address as is, an IPv6 address as its /64 (one subscriber usually holds a
 * whole /64, so counting single IPv6 addresses would let one client rotate through billions of them).
 */
export function ipBucket(ip: string): string {
  if (!ip.includes(':')) return ip
  let addr = ip.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0]
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(addr) // ::ffff:1.2.3.4
  if (v4 && /^::ffff:/.test(addr)) return v4[1]
  const [head, tail] = addr.includes('::') ? addr.split('::') : [addr, null]
  const h = head ? head.split(':') : []
  const t = tail ? tail.split(':') : []
  const groups = tail === null ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t]
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return addr.slice(0, 64)
  return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':') + '::/64'
}
