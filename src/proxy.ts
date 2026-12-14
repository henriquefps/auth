// Firebase's auth helper served on our own domain (/__/auth/*, as Firebase documents for signInWithRedirect on
// browsers that block third-party storage, Safari first): the Worker forwards these paths to the project's
// firebaseapp.com host. Nothing of ours leaves: the request's cookies (the app's session, Access's) are dropped,
// and no cookie the helper sets comes back.

export const isFirebaseAuthPath = (pathname: string) => pathname === '/__/auth' || pathname.startsWith('/__/auth/')

const DROP_REQUEST = new Set(['cookie', 'host', 'cf-access-jwt-assertion', 'authorization'])

/** `host`: `<project>.firebaseapp.com`. */
export async function proxyFirebaseAuth(request: Request, host: string, fetchImpl: typeof fetch = globalThis.fetch): Promise<Response> {
  if (!['GET', 'HEAD', 'POST'].includes(request.method)) return new Response('Method not allowed', { status: 405 })
  const url = new URL(request.url)
  const headers = new Headers()
  for (const [k, v] of request.headers) if (!DROP_REQUEST.has(k.toLowerCase()) && !k.toLowerCase().startsWith('cf-')) headers.set(k, v)
  let res: Response
  try {
    res = await fetchImpl(`https://${host}${url.pathname}${url.search}`, {
      method: request.method,
      headers,
      body: request.method === 'POST' ? await request.arrayBuffer() : undefined,
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    })
  } catch (e) {
    console.error('firebase auth helper:', (e as Error)?.message)
    return new Response('Bad gateway', { status: 502, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } })
  }
  const out = new Response(res.body, res)
  out.headers.delete('set-cookie')
  return out
}
