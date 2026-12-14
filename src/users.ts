// The users row: e-mail normalisation, the row as a User, the id guard.
import type { User } from './types.ts'

const EMAIL_RE = /^[^\s@<>"'`;,()\\]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/

/** Is this user an admin? Server-side only: the role comes from the users row. */
export const isAdmin = (user: Pick<User, 'role'> | null | undefined): boolean => user?.role === 'admin'

/** Throws unless `userId` is a person id (positive integer). */
export function requireUserId(userId: unknown): number {
  const n = typeof userId === 'string' && /^\d{1,12}$/.test(userId) ? Number(userId) : userId
  if (typeof n !== 'number' || !Number.isSafeInteger(n) || n <= 0) throw new Error('userId required (isolation between people).')
  return n
}

/** Normalized e-mail (lower case, trimmed) or null when it does not look like one. */
export function normalizeEmail(email: unknown): string | null {
  const e = String(email ?? '').trim().toLowerCase()
  return e.length <= 254 && EMAIL_RE.test(e) ? e : null
}

export interface UserRow { id: number; email: string; created_at: string; last_seen_at: string | null; role?: string | null; disabled_at?: string | null }

export const toUser = (r: UserRow | null): User | null =>
  r ? { id: r.id, email: r.email, createdAt: r.created_at, lastSeenAt: r.last_seen_at || null, role: r.role === 'admin' ? 'admin' : 'user', disabledAt: r.disabled_at || null } : null
