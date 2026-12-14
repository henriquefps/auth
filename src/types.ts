// The shapes every module shares: the Worker's bindings the package reads, the user, the test seams.
import type { EmailSender } from './email.ts'
import type { JwksCache } from './jwt.ts'

/**
 * The bindings and vars the package reads, by name. Only DB is required; each feature is
 * off (and fails closed) while its secret is missing.
 */
export interface AuthEnv {
  DB: D1Database
  /** https origin of the app: the links in e-mails (a var). */
  APP_ORIGIN?: string
  /** "dev" on the dev Worker and its previews: preview origins for links. Unset in production. */
  APP_ENV?: string
  /** Resend API key (Worker secret): sends the magic links and invites. */
  RESEND_API_KEY?: string
  /** The sender, "App <login@example.com>" (vars); else the config's email.from, else login@ the APP_ORIGIN host. */
  EMAIL_FROM?: string
  /** dev only: comma-separated addresses the Worker may send to. Unset = no limit. */
  EMAIL_ALLOWLIST?: string
  /** Turnstile widget: public site key (vars) and secret (Worker secret). */
  TURNSTILE_SITE_KEY?: string
  TURNSTILE_SECRET_KEY?: string
  /** JSON key of a service account with roles/firebaseauth.admin: deletes the Firebase user records. */
  FIREBASE_SERVICE_ACCOUNT?: string
  /** "1" in .dev.vars only: POST /api/auth/dev and the dev outbox, for requests made on localhost. */
  DEV_SIGN_IN?: string
  /** versionMetadata binding: its id salts the rate-limit buckets (never stored in D1). */
  CF_VERSION_METADATA?: { id?: string }
}

export const isDevEnv = (env: Partial<AuthEnv>) => env.APP_ENV === 'dev'

export type UserRole = 'user' | 'admin'

export interface User {
  id: number
  email: string
  createdAt: string
  lastSeenAt: string | null
  /** users.role, read from D1 on every request (never from the cookie). */
  role: UserRole
  /** users.disabled_at: set by an admin; no session or sign-in works while set. */
  disabledAt: string | null
}

/** Test seams: Google's keys, the fetch for Turnstile / Resend / Identity Toolkit, the e-mail sender, the clock. */
export interface AuthDeps {
  jwks?: JwksCache
  fetch?: typeof fetch
  email?: EmailSender
  now?: () => number
  /** The rate limiter's coin for its occasional cleanup. */
  random?: () => number
}
