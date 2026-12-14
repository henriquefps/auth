// The admin's user management (routes under /api/admin, admin-only: the role is read from D1 on every request):
// people (paged, disable / enable), invites (add, with or without the e-mail; remove; send the invite e-mail), the interest list (invite, remove),
// the sign-up policy and the daily e-mail cap, and the audit log of those actions (admin_actions).
//
// AUDIT: a change that is only D1 writes writes its audit row in the same batch. The invite e-mail (a send outside
// D1) writes its row first ('started') and completes it with the outcome.
import type { Ctx, Internals, Route, SignedCtx } from './auth.ts'
import { EmailRefusedError, inviteMessage } from './email.ts'
import { ApiError, json, readJson } from './http.ts'
import { INTEREST_SHOWN, interestDeleteEmailStatement, type InterestRow } from './interest.ts'
import { appOrigin } from './origin.ts'
import { DAY_MS, SENT_BUCKET, sendStats } from './rate-limit.ts'
import { deleteUserSessions } from './sessions.ts'
import { getSignupPolicy, MAX_DAILY_SEND_CAP, policyOf, policyStatement, putSettingStatement, SEND_CAP_KEY, SIGNUP_POLICIES, type SignupPolicy } from './settings.ts'
import type { User } from './types.ts'
import { normalizeEmail } from './users.ts'

export const PAGE_SIZE = 50
const INVITES_SHOWN = 500
/** An invite e-mail goes to one address at most this often. */
export const INVITE_EMAIL_EVERY_MS = DAY_MS
/** Longest string kept per field of an audit row's details. */
const AUDIT_FIELD_MAX = 500

export interface AdminInvite { id: number; email: string; invitedBy: string | null; createdAt: string; acceptedAt: string | null; emailedAt: string | null; emailCount: number }

const iso = (c: Ctx) => new Date(c.now).toISOString()
const notFound = (m = 'Not found.') => new ApiError(404, 'not_found', m)
const num = (v: unknown) => Number(v ?? 0) || 0

/** A positive integer id from a path parameter; 404 when it is not one (never a 400 that leaks). */
function idParam(v: string | undefined): number {
  if (!v || !/^\d{1,12}$/.test(v)) throw notFound()
  return Number(v)
}

const auditDetails = (d: Record<string, unknown>) =>
  JSON.stringify(Object.fromEntries(Object.entries(d).map(([k, v]) => [k, typeof v === 'string' ? v.slice(0, AUDIT_FIELD_MAX) : v])))

/** One audit row, to go in the same batch as the change it records. */
export const auditStatement = (db: D1Database, admin: User, action: string, target: string | null, details: Record<string, unknown>, at: string) =>
  db.prepare('INSERT INTO admin_actions (admin_user_id, action, target, details, at) VALUES (?, ?, ?, ?, ?)').bind(admin.id, action, target, auditDetails(details), at)
const finishAudit = (db: D1Database, id: number, details: Record<string, unknown>) =>
  db.prepare('UPDATE admin_actions SET details = ? WHERE id = ?').bind(auditDetails(details), id)

export function adminRoutes(x: Internals): Route[] {
  const { config } = x

  async function addInvite(c: SignedCtx, rawEmail: unknown, details: Record<string, unknown> = {}): Promise<AdminInvite> {
    const email = normalizeEmail(rawEmail)
    if (!email) throw new ApiError(400, 'invalid_email', 'A valid e-mail is required.')
    const { db } = c
    const at = iso(c)
    const [user, inv] = await db.batch([
      db.prepare('SELECT id FROM users WHERE email = ?').bind(email),
      db.prepare('SELECT id FROM invites WHERE email = ?').bind(email),
    ])
    if (user.results.length) throw new ApiError(409, 'already_member', 'This e-mail already has an account.')
    if (inv.results.length) throw new ApiError(409, 'already_invited', 'This e-mail is already invited.')
    const [ins] = await db.batch([
      db.prepare('INSERT INTO invites (email, invited_by, created_at) VALUES (?, ?, ?) ON CONFLICT (email) DO NOTHING RETURNING id').bind(email, c.user.id, at),
      auditStatement(db, c.user, 'invite_add', `invite:${email}`, details, at),
      // Invited: off the interest list, if it was there.
      interestDeleteEmailStatement(db, email),
    ])
    const id = (ins.results[0] as { id?: number } | undefined)?.id
    if (!id) throw new ApiError(409, 'already_invited', 'This e-mail is already invited.')
    return { id, email, invitedBy: c.user.email, createdAt: at, acceptedAt: null, emailedAt: null, emailCount: 0 }
  }

  /**
   * Sends the invite e-mail (the app's invite template, a button to <signInPath>?email=<the invitee's address>: a
   * prefill, never a token). Counts against the daily e-mail cap like a sign-in link (`429 daily_limit`). At most one
   * every 24 hours per invite (`429 too_soon`); an accepted invite: `409 already_member`. The send is claimed by one
   * UPDATE of emailed_at, so two clicks send one e-mail; a send the provider refuses gives the claim back (audit
   * 'failed'); a timeout keeps it (the e-mail may have gone out; audit 'unknown', `502 send_failed`).
   */
  async function sendInviteEmail(c: SignedCtx, id: number) {
    const { db, now } = c
    const row = await db.prepare('SELECT id, email, accepted_at, emailed_at, email_count FROM invites WHERE id = ?').bind(id)
      .first<{ id: number; email: string; accepted_at: string | null; emailed_at: string | null; email_count: number }>()
    if (!row) throw notFound('Invite not found.')
    if (row.accepted_at) throw new ApiError(409, 'already_member', 'This e-mail already has an account.')
    if (row.emailed_at && now - Date.parse(row.emailed_at) < INVITE_EMAIL_EVERY_MS) throw new ApiError(429, 'too_soon', 'An invite e-mail went to this address less than 24 hours ago.')
    const sender = x.sender(c)
    if (!sender) throw new ApiError(503, 'unavailable', 'No e-mail provider is configured (RESEND_API_KEY).')
    const origin = appOrigin(c.request, c.env)
    if (!origin) throw new ApiError(503, 'unavailable', 'APP_ORIGIN is not configured.')
    const stats = await sendStats(db, now)
    if (stats.sent >= stats.cap) throw new ApiError(429, 'daily_limit', 'The daily e-mail limit is reached: try again later or raise it.')
    const at = new Date(now).toISOString()
    const since = new Date(now - INVITE_EMAIL_EVERY_MS).toISOString()
    // Only the request whose UPDATE returned a row counts against the cap and gets an audit row.
    const claim = await db.prepare(`UPDATE invites SET emailed_at = ?, email_count = email_count + 1
        WHERE id = ? AND accepted_at IS NULL AND (emailed_at IS NULL OR emailed_at <= ?) RETURNING email_count`).bind(at, id, since).run()
    const count = (claim.results[0] as { email_count?: number } | undefined)?.email_count
    if (count === undefined) throw new ApiError(429, 'too_soon', 'An invite e-mail went to this address less than 24 hours ago.')
    const [, audit] = await db.batch([
      db.prepare('INSERT INTO auth_rate_events (bucket, created_at) VALUES (?, ?)').bind(SENT_BUCKET, at),
      db.prepare(`INSERT INTO admin_actions (admin_user_id, action, target, details, at) VALUES (?, 'invite_email', ?, ?, ?) RETURNING id`)
        .bind(c.user.id, `invite:${row.email}`, auditDetails({ outcome: 'started' }), at),
    ])
    const auditId = (audit.results[0] as { id?: number } | undefined)?.id
    if (auditId === undefined) throw new Error('invite e-mail: audit row missing')
    try {
      await sender.send(inviteMessage(config.appName, config.email ?? {}, row.email, `${origin}${config.signInPath}?email=${encodeURIComponent(row.email)}`))
    } catch (e) {
      console.error('invite e-mail: send failed:', (e as Error).message)
      if (!(e instanceof EmailRefusedError)) {
        await finishAudit(db, auditId, { outcome: 'unknown' }).run().catch(() => {})
        throw new ApiError(502, 'send_failed', 'The e-mail provider did not answer: the message may or may not have been sent.')
      }
      // A definite refusal: this attempt sent nothing, so give the claim back (it neither blocks the next one nor counts).
      await db.batch([
        db.prepare('UPDATE invites SET emailed_at = ?, email_count = MAX(email_count - 1, 0) WHERE id = ? AND emailed_at = ?').bind(row.emailed_at, id, at),
        db.prepare('DELETE FROM auth_rate_events WHERE rowid IN (SELECT rowid FROM auth_rate_events WHERE bucket = ? AND created_at = ? LIMIT 1)').bind(SENT_BUCKET, at),
        finishAudit(db, auditId, { outcome: 'failed' }),
      ]).catch(() => {})
      throw new ApiError(502, 'send_failed', 'The e-mail provider did not accept the message.')
    }
    await finishAudit(db, auditId, { outcome: 'sent', count }).run()
    return { emailedAt: at, emailCount: count, nextAt: new Date(now + INVITE_EMAIL_EVERY_MS).toISOString() }
  }

  /** The invite e-mail for an invite just made; one that cannot go now keeps the invite and says why (emailError). */
  async function emailNewInvite(c: SignedCtx, invite: AdminInvite) {
    try {
      const sent = await sendInviteEmail(c, invite.id)
      return { invite: { ...invite, emailedAt: sent.emailedAt, emailCount: sent.emailCount }, emailed: true, emailError: null }
    } catch (e) {
      if (e instanceof ApiError) return { invite, emailed: false, emailError: e.code }
      throw e
    }
  }

  const interestRow = (db: D1Database, id: number) => db.prepare('SELECT id, email, created_at FROM interest_signups WHERE id = ?').bind(id).first<InterestRow>()
  const needInterest = () => { if (!config.interest) throw notFound('No such route.') }

  const r = (method: string, path: string, handler: (c: SignedCtx) => Promise<Response>): Route =>
    ({ method, path, access: 'admin', handler: handler as Route['handler'] })

  return [
    // People, paged, with their live sessions (never anything of the app's own data).
    r('GET', '/api/admin/users', async (c) => {
      const page = Math.max(1, Math.min(10_000, Number(c.url.searchParams.get('page')) || 1))
      const [rows, total] = await c.db.batch([
        c.db.prepare(`SELECT u.id, u.email, u.role, u.created_at, u.last_seen_at, u.disabled_at,
            (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?) sessions
            FROM users u ORDER BY u.id LIMIT ? OFFSET ?`).bind(iso(c), PAGE_SIZE, (page - 1) * PAGE_SIZE),
        c.db.prepare('SELECT COUNT(*) n FROM users'),
      ])
      const users = (rows.results as { id: number; email: string; role: string; created_at: string; last_seen_at: string | null; disabled_at: string | null; sessions: number }[])
        .map((u) => ({ id: u.id, email: u.email, role: u.role === 'admin' ? 'admin' : 'user', createdAt: u.created_at, lastSeenAt: u.last_seen_at, disabledAt: u.disabled_at ?? null, sessions: num(u.sessions) }))
      return json(200, { users, total: num((total.results[0] as { n?: number } | undefined)?.n), page, pageSize: PAGE_SIZE })
    }),

    // Switches a person off (their sessions, and what the app adds, go in the same batch) or back on. Not oneself;
    // not another admin.
    r('POST', '/api/admin/users/:id/disable', async (c) => {
      const id = idParam(c.params.id)
      const { disabled } = await readJson(c.request, 'invalid_body')
      if (typeof disabled !== 'boolean') throw new ApiError(400, 'invalid_body', 'disabled must be true or false.')
      const target = await c.db.prepare('SELECT id, email, role, disabled_at FROM users WHERE id = ?').bind(id).first<{ id: number; email: string; role: string; disabled_at: string | null }>()
      if (!target) throw notFound('User not found.')
      if (target.id === c.user.id) throw new ApiError(409, 'self', 'An admin cannot disable their own account.')
      if (target.role === 'admin' && disabled) throw new ApiError(409, 'is_admin', 'An admin cannot be disabled.')
      const at = iso(c)
      const disabledAt = disabled ? (target.disabled_at ?? at) : null
      await c.db.batch([
        c.db.prepare('UPDATE users SET disabled_at = ? WHERE id = ?').bind(disabledAt, target.id),
        ...(disabled ? [deleteUserSessions(c.db, target.id), ...(config.hooks?.signedOutEverywhere?.(c.db, target.id) ?? [])] : []),
        auditStatement(c.db, c.user, disabled ? 'user_disable' : 'user_enable', `user:${target.id}`, { email: target.email }, at),
      ])
      return json(200, { id: target.id, disabledAt })
    }),

    // Every invite (pending first, newest first), the sign-up policy and today's e-mails against the cap.
    r('GET', '/api/admin/invites', async (c) => {
      const [rows, pol] = await c.db.batch([
        c.db.prepare(`SELECT i.id, i.email, u.email invited_by, i.created_at, i.accepted_at, i.emailed_at, i.email_count FROM invites i LEFT JOIN users u ON u.id = i.invited_by
            ORDER BY i.accepted_at IS NOT NULL, i.created_at DESC, i.id DESC LIMIT ?`).bind(INVITES_SHOWN),
        policyStatement(c.db),
      ])
      const links = await sendStats(c.db, c.now)
      const invites: AdminInvite[] = (rows.results as { id: number; email: string; invited_by: string | null; created_at: string; accepted_at: string | null; emailed_at: string | null; email_count: number | null }[])
        .map((i) => ({ id: i.id, email: i.email, invitedBy: i.invited_by, createdAt: i.created_at, acceptedAt: i.accepted_at, emailedAt: i.emailed_at ?? null, emailCount: num(i.email_count) }))
      return json(200, { invites, policy: policyOf(pol), magicLinkDailyCap: links.cap, magicLinksSentToday: links.sent })
    }),
    // The invite, and with sendEmail: true also its e-mail: the answer is the invite plus emailed and emailError (the
    // code of an e-mail that cannot go now; the invite stays).
    r('POST', '/api/admin/invites', async (c) => {
      const { email, sendEmail = false } = await readJson(c.request, 'invalid_email')
      if (typeof sendEmail !== 'boolean') throw new ApiError(400, 'invalid_body', 'sendEmail must be true or false.')
      const invite = await addInvite(c, email)
      if (!sendEmail) return json(200, invite)
      const r = await emailNewInvite(c, invite)
      return json(200, { ...r.invite, emailed: r.emailed, emailError: r.emailError })
    }),
    r('DELETE', '/api/admin/invites/:id', async (c) => {
      const id = idParam(c.params.id)
      const row = await c.db.prepare('SELECT email, accepted_at FROM invites WHERE id = ?').bind(id).first<{ email: string; accepted_at: string | null }>()
      if (!row) throw notFound('Invite not found.')
      const [del] = await c.db.batch([
        c.db.prepare('DELETE FROM invites WHERE id = ?').bind(id),
        auditStatement(c.db, c.user, 'invite_remove', `invite:${row.email}`, { accepted: row.accepted_at !== null }, iso(c)),
      ])
      return json(200, { removed: del.meta?.changes ?? 0 })
    }),
    r('POST', '/api/admin/invites/:id/email', async (c) => json(200, await sendInviteEmail(c, idParam(c.params.id)))),

    // The sign-up policy (invite_only | open) and the daily cap of e-mails sent (0 = no links, Google only). Each change is one audit row.
    r('PUT', '/api/admin/settings', async (c) => {
      const body = await readJson(c.request, 'invalid_settings')
      const policy = body.signupPolicy as SignupPolicy | undefined
      const cap = body.magicLinkDailyCap as number | undefined
      if (policy !== undefined && !SIGNUP_POLICIES.includes(policy)) throw new ApiError(400, 'invalid_policy', 'signupPolicy must be "invite_only" or "open".')
      if (cap !== undefined && !(Number.isInteger(cap) && cap >= 0 && cap <= MAX_DAILY_SEND_CAP)) throw new ApiError(400, 'invalid_cap', `magicLinkDailyCap must be an integer from 0 to ${MAX_DAILY_SEND_CAP}.`)
      if (policy === undefined && cap === undefined) throw new ApiError(400, 'invalid_settings', 'Send signupPolicy and/or magicLinkDailyCap.')
      const beforePolicy = await getSignupPolicy(c.db)
      const beforeCap = (await sendStats(c.db, c.now)).cap
      const at = iso(c)
      const writes: D1PreparedStatement[] = []
      if (policy !== undefined) writes.push(putSettingStatement(c.db, 'signup_policy', policy, at), auditStatement(c.db, c.user, 'signup_policy', 'settings:signup_policy', { from: beforePolicy, to: policy }, at))
      if (cap !== undefined) writes.push(putSettingStatement(c.db, SEND_CAP_KEY, String(cap), at), auditStatement(c.db, c.user, 'magic_link_cap', `settings:${SEND_CAP_KEY}`, { from: beforeCap, to: cap }, at))
      await c.db.batch(writes)
      return json(200, { policy: policy ?? beforePolicy, magicLinkDailyCap: cap ?? beforeCap })
    }),

    // The interest list: the newest addresses, the total and the last 7 days.
    r('GET', '/api/admin/interest', async (c) => {
      needInterest()
      const [rows, total, week] = await c.db.batch([
        c.db.prepare('SELECT id, email, created_at FROM interest_signups ORDER BY created_at DESC, id DESC LIMIT ?').bind(INTEREST_SHOWN),
        c.db.prepare('SELECT COUNT(*) n FROM interest_signups'),
        c.db.prepare('SELECT COUNT(*) n FROM interest_signups WHERE created_at > ?').bind(new Date(c.now - 7 * DAY_MS).toISOString()),
      ])
      const n = (x: D1Result) => num((x.results[0] as { n?: number } | undefined)?.n)
      return json(200, { signups: (rows.results as unknown as InterestRow[]).map((i) => ({ id: i.id, email: i.email, createdAt: i.created_at })), total: n(total), last7Days: n(week) })
    }),
    // The address becomes an invite (off the list in the same batch) and, unless sendEmail is false, the invite
    // e-mail goes. An e-mail that cannot go now keeps the invite and says why (emailError). Already invited: the row
    // goes and the existing invite is answered. Already an account: the row goes, 409 already_member.
    r('POST', '/api/admin/interest/:id/invite', async (c) => {
      needInterest()
      const id = idParam(c.params.id)
      const { sendEmail = true } = await readJson(c.request, 'invalid_body')
      if (typeof sendEmail !== 'boolean') throw new ApiError(400, 'invalid_body', 'sendEmail must be true or false.')
      const row = await interestRow(c.db, id)
      if (!row) throw notFound('Not on the interest list.')
      let invite: AdminInvite
      try {
        invite = await addInvite(c, row.email, { from: 'interest' })
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 409) throw e
        await c.db.prepare('DELETE FROM interest_signups WHERE id = ?').bind(id).run()
        if (e.code !== 'already_invited') throw e
        const i = await c.db.prepare('SELECT id, created_at, accepted_at, emailed_at, email_count FROM invites WHERE email = ?').bind(row.email)
          .first<{ id: number; created_at: string; accepted_at: string | null; emailed_at: string | null; email_count: number }>()
        if (!i) throw e
        invite = { id: i.id, email: row.email, invitedBy: null, createdAt: i.created_at, acceptedAt: i.accepted_at, emailedAt: i.emailed_at, emailCount: num(i.email_count) }
      }
      return json(200, sendEmail ? await emailNewInvite(c, invite) : { invite, emailed: false, emailError: null })
    }),
    // Removes an address from the list (the audit row has the id, never the address).
    r('DELETE', '/api/admin/interest/:id', async (c) => {
      needInterest()
      const id = idParam(c.params.id)
      if (!(await interestRow(c.db, id))) throw notFound('Not on the interest list.')
      const [del] = await c.db.batch([
        c.db.prepare('DELETE FROM interest_signups WHERE id = ?').bind(id),
        auditStatement(c.db, c.user, 'interest_remove', `interest:${id}`, {}, iso(c)),
      ])
      return json(200, { removed: del.meta?.changes ?? 0 })
    }),

    // The audit log, newest first, paged.
    r('GET', '/api/admin/actions', async (c) => {
      const page = Math.max(1, Math.min(10_000, Number(c.url.searchParams.get('page')) || 1))
      const { results } = await c.db.prepare(`SELECT a.id, u.email admin, a.action, a.target, a.details, a.at FROM admin_actions a LEFT JOIN users u ON u.id = a.admin_user_id
          ORDER BY a.at DESC, a.id DESC LIMIT ? OFFSET ?`).bind(PAGE_SIZE, (page - 1) * PAGE_SIZE).all<{ id: number; admin: string | null; action: string; target: string | null; details: string; at: string }>()
      const parse = (d: string) => { try { return JSON.parse(d) } catch { return {} } }
      return json(200, { actions: results.map((a) => ({ ...a, details: parse(a.details) })), page, pageSize: PAGE_SIZE })
    }),
  ]
}
