// The interest list (table interest_signups): the e-mails of visitors who asked for an account while sign-up is
// invite-only. Not accounts: only the e-mail and when it came. A row leaves when the admin invites or removes it, when
// the address gets an invite or an account another way, when that account is deleted, or after INTEREST_KEEP_DAYS
// (auth.scheduled). Apps with `interest: false` never add rows; the statements below are harmless then.

/** A row is kept at most this long (say it in the privacy page). */
export const INTEREST_KEEP_DAYS = 180
/** Rows the admin sees at once (newest first). */
export const INTEREST_SHOWN = 500

export interface InterestRow { id: number; email: string; created_at: string }

/**
 * Adds an address, unless it already has an account or an invite, or is on the list already (the first date stays).
 * One statement, so whether it was added says nothing to the caller, who never sees it.
 */
export const interestAddStatement = (db: D1Database, email: string, at: string) =>
  db.prepare(`INSERT INTO interest_signups (email, created_at)
      SELECT ?1, ?2 WHERE NOT EXISTS (SELECT 1 FROM users WHERE email = ?1) AND NOT EXISTS (SELECT 1 FROM invites WHERE email = ?1)
      ON CONFLICT (email) DO NOTHING`).bind(email, at)

export const interestDeleteEmailStatement = (db: D1Database, email: string) =>
  db.prepare('DELETE FROM interest_signups WHERE email = ?').bind(email)

/** Rows older than INTEREST_KEEP_DAYS, through idx_interest_signups_created. */
export const interestExpireStatement = (db: D1Database, now: number) =>
  db.prepare('DELETE FROM interest_signups WHERE created_at < ?').bind(new Date(now - INTEREST_KEEP_DAYS * 86_400_000).toISOString())
