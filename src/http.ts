// JSON answers, the API error, the capped body read and the CSRF guard.
import type { AuthEnv } from './types.ts'

export const json = (status: number, data: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  })

export const errorResponse = (status: number, code: string, message: string) => json(status, { code, message })

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  constructor(status: number, code: string, message: string) {
    super(message)
    this.status = status
    this.code = code
  }
}

export const MAX_BODY_BYTES = 200_000

/** The JSON body as an object (`{}` when empty), read at most MAX_BODY_BYTES (413 past it, declared or streamed). */
export async function readJson(request: Request, invalidCode = 'invalid_json', status = 400): Promise<Record<string, unknown>> {
  const declared = Number(request.headers.get('content-length') ?? '')
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) throw new ApiError(413, 'too_large', 'Body too large.')
  let text = ''
  if (request.body) {
    const reader = request.body.getReader()
    const decoder = new TextDecoder()
    let size = 0
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => {})
        throw new ApiError(413, 'too_large', 'Body too large.')
      }
      text += decoder.decode(value, { stream: true })
    }
    text += decoder.decode()
  }
  if (!text) return {}
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    throw new ApiError(status, invalidCode, 'Body is not valid JSON.')
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ApiError(status, invalidCode, 'Body must be a JSON object.')
  return v as Record<string, unknown>
}

/**
 * Defence in depth against cross-site requests (CSRF) for every /api request that changes something (the cookie is
 * SameSite=Lax, which already stops most): the body must be JSON (a cross-site form cannot send application/json
 * without a CORS preflight), the browser must not call it cross-site (Sec-Fetch-Site), and an Origin, when sent, must
 * be the app's own. Returns the refusal, or null to go on.
 */
export function crossSiteRefusal(request: Request, env: Partial<AuthEnv>): Response | null {
  const url = new URL(request.url)
  if (request.method === 'GET' || request.method === 'HEAD' || !url.pathname.startsWith('/api/')) return null
  const site = request.headers.get('sec-fetch-site')
  const origin = request.headers.get('origin')
  const own = new Set([url.origin, env.APP_ORIGIN].filter(Boolean))
  if (site === 'cross-site' || (origin !== null && !own.has(origin))) return errorResponse(403, 'cross_site', 'Cross-site requests are not allowed.')
  const type = (request.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase()
  if (type !== 'application/json') return errorResponse(415, 'unsupported_media_type', 'Send JSON (Content-Type: application/json).')
  return null
}
