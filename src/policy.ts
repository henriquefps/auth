// Who may sign in, and who may create an account. The sign-up policy is a setting in D1 (settings.signup_policy),
// changed by an admin without a deploy:
//   invite_only (default)  an e-mail on the invite list (invites) may create its account; nobody else.
//   open                   anyone who signs in with a verified e-mail gets an account.
// Existing accounts always come in, whatever the policy, unless an admin disabled them (users.disabled_at).
// A refused sign-in creates nothing: no user, no session, no data.
import { interestDeleteEmailStatement } from './interest.ts'
import { policyOf, policyStatement } from './settings.ts'
import { normalizeEmail, toUser, type UserRow } from './users.ts'
import type { User } from './types.ts'

/** What a sign-in with this (verified) e-mail would do, read in one D1 call. */
export type Entry =
  | { kind: 'user'; user: User }
  | { kind: 'new'; email: string; invited: boolean }
  | { kind: 'denied'; reason: 'not_invited' | 'account_disabled' }

export async function checkEntry(db: D1Database, email: string): Promise<Entry> {
  const e = normalizeEmail(email)
  if (!e) return { kind: 'denied', reason: 'not_invited' }
  const [u, inv, pol] = await db.batch([
    db.prepare('SELECT * FROM users WHERE email = ?').bind(e),
    db.prepare('SELECT id FROM invites WHERE email = ?').bind(e),
    policyStatement(db),
  ])
  const row = (u.results[0] ?? null) as UserRow | null
  if (row) {
    const user = toUser(row)!
    return user.disabledAt ? { kind: 'denied', reason: 'account_disabled' } : { kind: 'user', user }
  }
  const invited = inv.results.length > 0
  return invited || policyOf(pol) === 'open' ? { kind: 'new', email: e, invited } : { kind: 'denied', reason: 'not_invited' }
}

/**
 * Signs this e-mail in: the existing user, or a new account when the policy allows it (the invite is marked accepted
 * in the same batch). Returns the user, or the reason it is refused (nothing is written then).
 */
export async function enter(db: D1Database, email: string, now = Date.now()): Promise<{ user: User } | { denied: 'not_invited' | 'account_disabled' }> {
  const entry = await checkEntry(db, email)
  if (entry.kind === 'denied') return { denied: entry.reason }
  if (entry.kind === 'user') return { user: entry.user }
  const at = new Date(now).toISOString()
  const [, , row] = await db.batch([
    db.prepare('INSERT INTO users (email, created_at) VALUES (?, ?) ON CONFLICT (email) DO NOTHING').bind(entry.email, at),
    db.prepare('UPDATE invites SET accepted_at = coalesce(accepted_at, ?) WHERE email = ?').bind(at, entry.email),
    db.prepare('SELECT * FROM users WHERE email = ?').bind(entry.email),
    // The address is an account now: off the interest list.
    interestDeleteEmailStatement(db, entry.email),
  ])
  const user = toUser((row.results[0] ?? null) as UserRow | null)
  if (!user) throw new Error('user not created')
  return user.disabledAt ? { denied: 'account_disabled' } : { user }
}
