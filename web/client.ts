// The browser side's plumbing (no React): the /api/auth calls, Cloudflare Turnstile (loaded only where a form needs
// it), Google through the Firebase JS SDK (modular, auth only, its own lazy chunk) and sign-out.
import type { FirebaseOptions } from 'firebase/app'
import { safeNextPath } from '../src/next-path.ts'

export interface Answer<T = Record<string, unknown>> { status: number; code: string | null; data: T | null }

/** A JSON call to the app's API (the CSRF guard wants JSON on every write). status 0 = the network failed. */
export async function api<T = Record<string, unknown>>(method: string, path: string, body?: unknown): Promise<Answer<T>> {
  try {
    const res = await fetch(path, {
      method,
      headers: { Accept: 'application/json', ...(method === 'GET' ? {} : { 'Content-Type': 'application/json' }) },
      body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
      credentials: 'same-origin',
    })
    let data: any = null
    try {
      data = await res.json()
    } catch {
      // 204, or not JSON
    }
    return { status: res.status, code: res.ok ? null : (data?.code ?? null), data: res.ok ? data : null }
  } catch {
    return { status: 0, code: 'network', data: null }
  }
}

/** GET /api/auth/config. */
export interface PublicConfig { turnstileSiteKey: string; devSignIn: boolean; signupOpen: boolean; google: boolean; interest: boolean; [extra: string]: unknown }
export const authConfig = async () => (await api<PublicConfig>('GET', '/api/auth/config')).data

/** Signed in already? */
export const hasSession = async () => (await api('GET', '/api/me')).status === 200

/** Where to go after signing in: `?next=` when it is a same-origin app path, else "/". */
export const nextPath = (blocked?: readonly string[]) => safeNextPath(new URLSearchParams(location.search).get('next'), blocked)

const withTimeout = <T>(p: Promise<T>, ms: number) => Promise.race([p, new Promise<undefined>((r) => setTimeout(r, ms))])

/**
 * Sign-out: the app's own steps first (forget the push device, say), then POST logout, clear the
 * caches, go to `to`. Each step has a timeout so sign-out never hangs.
 */
export async function signOut({ before, to = '/' }: { before?: () => Promise<unknown>; to?: string } = {}): Promise<void> {
  if (before) await withTimeout(before().catch(() => {}), 3000)
  await withTimeout(api('POST', '/api/auth/logout'), 5000)
  if ('caches' in window) await withTimeout(caches.keys().then((ks) => Promise.all(ks.map((k) => caches.delete(k)))).catch(() => {}), 3000)
  location.replace(to)
}

// ---------------------------------------------------------------- Turnstile

export interface TurnstileApi {
  render(el: HTMLElement, opts: Record<string, unknown>): string
  reset(id?: string): void
  remove(id?: string): void
}
declare global {
  interface Window { turnstile?: TurnstileApi }
}

let turnstileLoad: Promise<TurnstileApi> | null = null

/** Loads Cloudflare Turnstile's script once (explicit rendering). */
export function loadTurnstile(): Promise<TurnstileApi> {
  turnstileLoad ??= new Promise<TurnstileApi>((resolve, reject) => {
    if (window.turnstile) return resolve(window.turnstile)
    const s = document.createElement('script')
    s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
    s.async = true
    s.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new Error('turnstile missing')))
    s.onerror = () => {
      turnstileLoad = null
      reject(new Error('turnstile failed to load'))
    }
    document.head.appendChild(s)
  })
  return turnstileLoad
}

// ---------------------------------------------------------------- Google (Firebase Authentication)

export interface GoogleSetup {
  /** The Firebase web config of the app's project. */
  config: FirebaseOptions
  /**
   * Hosts where the Worker proxies /__/auth/* (production, the dev host): the auth domain is the page's own host there,
   * so the redirect fallback works on browsers that block third-party storage (Safari). Elsewhere, config.authDomain.
   */
  proxiedHosts?: string[]
  /** Google's UI language. */
  languageCode?: string
}

const REDIRECT_FLAG = 'auth.googleRedirect'
type FirebaseAuth = typeof import('firebase/auth')
let authPromise: Promise<{ a: FirebaseAuth; auth: import('firebase/auth').Auth }> | null = null

function firebaseAuth(g: GoogleSetup) {
  authPromise ??= Promise.all([import('firebase/app'), import('firebase/auth')]).then(([app, a]) => {
    const name = 'auth'
    const authDomain = g.proxiedHosts?.includes(location.hostname) ? location.hostname : g.config.authDomain
    const fb = app.getApps().find((x) => x.name === name) ?? app.initializeApp({ ...g.config, authDomain }, name)
    // Session persistence (this tab only) and signed out right after: Firebase keeps no session; the app's cookie is the session.
    const auth = a.initializeAuth(fb, { persistence: a.browserSessionPersistence, popupRedirectResolver: a.browserPopupRedirectResolver })
    auth.languageCode = g.languageCode ?? 'en'
    return { a, auth }
  })
  return authPromise
}

/** Warms the Firebase chunk while the person reads the page (no network call to Google). */
export const preloadGoogle = (g: GoogleSetup) => void firebaseAuth(g).catch(() => {})

const POPUP_FALLBACK = new Set(['auth/popup-blocked', 'auth/operation-not-supported-in-this-environment', 'auth/web-storage-unsupported'])
export const POPUP_CLOSED = new Set(['auth/popup-closed-by-user', 'auth/cancelled-popup-request', 'auth/user-cancelled'])

/**
 * A Firebase ID token of a fresh Google sign-in: a popup, or (popup blocked, an in-app browser) a full-page redirect,
 * after which this returns null and the page comes back with `googleRedirectResult`.
 */
export async function googleIdToken(g: GoogleSetup): Promise<string | null> {
  const { a, auth } = await firebaseAuth(g)
  const provider = new a.GoogleAuthProvider()
  provider.setCustomParameters({ prompt: 'select_account' })
  try {
    const cred = await a.signInWithPopup(auth, provider)
    const token = await cred.user.getIdToken()
    await a.signOut(auth).catch(() => {})
    return token
  } catch (e) {
    if (!POPUP_FALLBACK.has((e as { code?: string })?.code ?? '')) throw e
    try {
      sessionStorage.setItem(REDIRECT_FLAG, '1')
    } catch {
      // private mode: the redirect still works
    }
    await a.signInWithRedirect(auth, provider)
    return null
  }
}

/** After the redirect fallback: the ID token, or null when this page load is not coming back from Google. */
export async function googleRedirectResult(g: GoogleSetup): Promise<string | null> {
  let flagged = false
  try {
    flagged = sessionStorage.getItem(REDIRECT_FLAG) === '1'
    sessionStorage.removeItem(REDIRECT_FLAG)
  } catch {
    // ignore
  }
  if (!flagged) return null
  const { a, auth } = await firebaseAuth(g)
  const cred = await a.getRedirectResult(auth)
  if (!cred) return null
  const token = await cred.user.getIdToken()
  await a.signOut(auth).catch(() => {})
  return token
}
