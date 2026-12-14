// The admin's user management, as sections the app puts in its own admin page: people (paged, disable / enable) and
// access (the sign-up policy, the daily e-mail cap, invites with their e-mail, the interest list). Every change says
// whether it worked; opening sign-up to everyone asks first.
import { CheckCircleIcon, EnvelopeSimpleIcon, TrashIcon, UserPlusIcon } from '@phosphor-icons/react'
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { api, type Answer } from './client.ts'
import { adminCopy, type AdminCopy, type Lang } from './copy.ts'
import { button, Confirm, cx, input, Problem, spinner } from './ui.tsx'

export interface AdminProps {
  lang?: Lang
  copy?: Partial<AdminCopy>
  /** Change it (a counter, a timestamp) to make the component fetch its data again, e.g. after the app changed an invite or a person. */
  refreshKey?: unknown
}

interface AdminUser { id: number; email: string; role: 'admin' | 'user'; createdAt: string; lastSeenAt: string | null; disabledAt: string | null; sessions: number }
interface Invite { id: number; email: string; invitedBy: string | null; createdAt: string; acceptedAt: string | null; emailedAt: string | null; emailCount: number }
interface InvitesData { invites: Invite[]; policy: 'invite_only' | 'open'; magicLinkDailyCap: number; magicLinksSentToday: number }
interface InterestData { signups: { id: number; email: string; createdAt: string }[]; total: number; last7Days: number }

/** The Worker sends an invite e-mail to the same invite at most once a day. */
const INVITE_EMAIL_EVERY_MS = 24 * 60 * 60 * 1000
const when = (ms: number, lang: Lang) => new Date(ms).toLocaleString(lang, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
const day = (iso: string | null, lang: Lang) => (iso ? new Date(iso).toLocaleDateString(lang, { day: 'numeric', month: 'short', year: 'numeric' }) : '—')
const useAdminCopy = (p: AdminProps) => ({ ...adminCopy(p.lang ?? 'en'), ...p.copy })
const errorOf = (C: AdminCopy, r: Answer<unknown>) => (r.code && C.errors[r.code]) || C.error

function Section({ title, hint, children }: { title: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2">
      <h2 className="eyebrow px-1">{title}</h2>
      <div className="flex flex-col gap-4 rounded-xl border bg-card p-4 md:p-5">
        {hint && <p className="text-sm text-muted-foreground">{hint}</p>}
        {children}
      </div>
    </section>
  )
}

/** People, 50 a page, with disable / enable (an admin and oneself cannot be disabled). `me`: the signed-in admin's id. */
export function AdminUsers(props: AdminProps & { me?: number }) {
  const C = useAdminCopy(props)
  const lang = props.lang ?? 'en'
  const [page, setPage] = useState(1)
  const [data, setData] = useState<{ users: AdminUser[]; total: number; pageSize: number } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<number | null>(null)
  /** A disable / enable that failed: the row and why. */
  const [rowError, setRowError] = useState<{ id: number; text: string } | null>(null)
  const load = useCallback(async () => {
    const r = await api<{ users: AdminUser[]; total: number; pageSize: number }>('GET', `/api/admin/users?page=${page}`)
    setError(r.data ? null : errorOf(C, r))
    if (r.data) setData(r.data)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, props.refreshKey])
  useEffect(() => { void load() }, [load])

  async function toggle(u: AdminUser) {
    setBusy(u.id)
    setRowError(null)
    const r = await api('POST', `/api/admin/users/${u.id}/disable`, { disabled: !u.disabledAt })
    setBusy(null)
    if (r.status !== 200) return setRowError({ id: u.id, text: errorOf(C, r) })
    void load()
  }

  const pages = data ? Math.max(1, Math.ceil(data.total / data.pageSize)) : 1
  return (
    <Section title={C.users}>
      {error && <Problem>{error}</Problem>}
      {!data ? spinner : (
        <ul className="flex flex-col divide-y">
          {data.users.map((u) => (
            <li key={u.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-3">
              <div className="flex min-w-0 grow basis-56 flex-col">
                <span className="font-medium break-all">{u.email}{u.id === props.me && <span className="text-muted-foreground"> ({C.you})</span>}</span>
                <span className="text-sm text-muted-foreground">
                  {u.role === 'admin' ? C.admin : C.user} · {C.created} {day(u.createdAt, lang)} · {C.lastSeen} {day(u.lastSeenAt, lang)} · {C.sessions} {u.sessions}
                  {u.disabledAt && <span className="text-destructive"> · {C.disabled}</span>}
                </span>
              </div>
              {u.role !== 'admin' && u.id !== props.me && (
                <button type="button" className={button.small} onClick={() => toggle(u)} disabled={busy === u.id}>
                  {busy === u.id ? spinner : u.disabledAt ? C.enable : C.disable}
                </button>
              )}
              {rowError?.id === u.id && <div className="w-full"><Problem>{rowError.text}</Problem></div>}
            </li>
          ))}
        </ul>
      )}
      {pages > 1 && (
        <div className="flex items-center justify-between text-sm">
          <button type="button" className={button.small} disabled={page <= 1} onClick={() => setPage(page - 1)}>{C.prev}</button>
          <span className="text-muted-foreground">{C.page(page, pages)}</span>
          <button type="button" className={button.small} disabled={page >= pages} onClick={() => setPage(page + 1)}>{C.next}</button>
        </div>
      )}
    </Section>
  )
}

/** Who may create an account, the daily e-mail cap, the invites and (unless `interest` is false) the interest list. */
export function AdminAccess(props: AdminProps & { interest?: boolean }) {
  const C = useAdminCopy(props)
  const lang = props.lang ?? 'en'
  const [data, setData] = useState<InvitesData | null>(null)
  const [interest, setInterest] = useState<InterestData | null>(null)
  const [error, setError] = useState<string | null>(null)
  /** The last action's outcome, shown where it happened (`at`: the form or row that caused it). */
  const [note, setNote] = useState<{ at: string; done?: string; error?: string } | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [email, setEmail] = useState('')
  const [sendWithInvite, setSendWithInvite] = useState(true)
  const [cap, setCap] = useState('')
  /** The button pressed, waiting for its confirmation (`rm-<id>`, `intrm-<id>` or `open`). */
  const [confirming, setConfirming] = useState<string | null>(null)
  const showInterest = props.interest !== false

  const load = useCallback(async () => {
    const [inv, int] = await Promise.all([api<InvitesData>('GET', '/api/admin/invites'), showInterest ? api<InterestData>('GET', '/api/admin/interest') : null])
    if (inv.data) {
      setData(inv.data)
      setCap(String(inv.data.magicLinkDailyCap))
      setError(null)
    } else setError(errorOf(C, inv))
    if (int?.data) setInterest(int.data)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showInterest, props.refreshKey])
  useEffect(() => { void load() }, [load])

  /** One action: busy while it runs, its error or its success line shown at `at`, the lists reloaded. */
  async function act(key: string, at: string, run: () => Promise<Answer<any>>, success: (r: Answer<any>) => string) {
    setBusy(key)
    setNote(null)
    const r = await run()
    setBusy(null)
    const ok = r.status === 200
    if (!ok) setNote({ at, error: errorOf(C, r) })
    else setNote({ at, done: success(r), error: r.data?.emailError ? (C.errors[r.data.emailError] ?? C.error) : undefined })
    await load()
    return ok
  }
  const feedback = (at: string) => note?.at === at && (
    <div className="flex w-full flex-col gap-2">
      {note.done && (
        <p role="status" className="flex items-start gap-2 rounded-md bg-primary/10 px-3 py-2 text-sm text-primary">
          <CheckCircleIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
          {note.done}
        </p>
      )}
      {note.error && <Problem>{note.error}</Problem>}
    </div>
  )
  const invited = (r: Answer<any>, to: string) => (r.data?.emailed ? C.addedSent(to) : C.added(to))
  const setPolicy = (p: 'invite_only' | 'open') => act('policy', 'policy', () => api('PUT', '/api/admin/settings', { signupPolicy: p }), () => C.saved).then(() => setConfirming(null))

  async function invite(e: FormEvent) {
    e.preventDefault()
    const to = email.trim()
    if (await act('invite', 'invite', () => api('POST', '/api/admin/invites', { email: to, sendEmail: sendWithInvite }), (r) => invited(r, r.data?.email ?? to))) setEmail('')
  }

  if (!data) return <Section title={C.signup}>{error ? <Problem>{error}</Problem> : spinner}</Section>

  const inviteRow = (i: Invite) => {
    const nextAt = i.emailedAt ? Date.parse(i.emailedAt) + INVITE_EMAIL_EVERY_MS : 0
    const held = nextAt > Date.now()
    const by = i.invitedBy ? ` ${C.by(i.invitedBy)}` : ''
    return (
      <li key={i.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3">
        <div className="flex min-w-0 grow basis-56 flex-col">
          <span className="font-medium break-all">{i.email}</span>
          <span className="text-sm text-muted-foreground">
            {i.acceptedAt ? `${C.acceptedOn(day(i.acceptedAt, lang))} · ${C.invitedOn(day(i.createdAt, lang))}${by}` : `${C.invitedOn(day(i.createdAt, lang))}${by}`}
            {i.emailCount > 0 && ` · ${C.emailed(i.emailCount)}`}
          </span>
          {!i.acceptedAt && held && <span className="text-sm text-muted-foreground">{C.sendAgainAt(when(nextAt, lang))}</span>}
        </div>
        <div className="flex gap-2">
          {!i.acceptedAt && (
            <button type="button" className={button.small} disabled={held || busy === `mail-${i.id}`} onClick={() => act(`mail-${i.id}`, `inv-${i.id}`, () => api('POST', `/api/admin/invites/${i.id}/email`), () => C.sent(i.email))}>
              {busy === `mail-${i.id}` ? spinner : <EnvelopeSimpleIcon />}{i.emailCount ? C.resend : C.sendEmail}
            </button>
          )}
          <button type="button" className={button.small} aria-label={`${C.remove} ${i.email}`} disabled={busy === `rm-${i.id}`} onClick={() => setConfirming(`rm-${i.id}`)}>
            <TrashIcon />
          </button>
        </div>
        {feedback(`inv-${i.id}`)}
        {/* Once removed the row is gone: its feedback shows under the invite form. */}
        {confirming === `rm-${i.id}` && (
          <Confirm text={C.removeInvite(i.email)} confirm={C.remove} cancel={C.cancel} busy={busy === `rm-${i.id}`} onCancel={() => setConfirming(null)}
            onConfirm={() => act(`rm-${i.id}`, 'invite', () => api('DELETE', `/api/admin/invites/${i.id}`), () => C.removed).then(() => setConfirming(null))} />
        )}
      </li>
    )
  }
  const groups = [
    { title: C.pending, list: data.invites.filter((i) => !i.acceptedAt) },
    { title: C.accepted, list: data.invites.filter((i) => i.acceptedAt) },
  ].filter((g) => g.list.length)

  return (
    <div className="flex flex-col gap-6">
      {error && <Problem>{error}</Problem>}
      <Section title={C.signup}>
        <div className="flex flex-col gap-2">
          <fieldset className="flex flex-col gap-2" disabled={busy === 'policy'}>
            {(['invite_only', 'open'] as const).map((p) => (
              <label key={p} className="flex items-center gap-3 text-sm">
                <input type="radio" name="auth-policy" checked={data.policy === p} onChange={() => (p === 'open' ? setConfirming('open') : setPolicy(p))} className="size-4 accent-primary" />
                {p === 'open' ? C.open : C.inviteOnly}
              </label>
            ))}
          </fieldset>
          <p className="text-sm text-pretty text-muted-foreground">{C.policyHint}</p>
          {confirming === 'open' && (
            <Confirm text={C.openConfirm} confirm={C.openButton} cancel={C.cancel} busy={busy === 'policy'} onCancel={() => setConfirming(null)} onConfirm={() => setPolicy('open')} />
          )}
          {feedback('policy')}
        </div>
        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); void act('cap', 'cap', () => api('PUT', '/api/admin/settings', { magicLinkDailyCap: Number(cap) }), () => C.saved) }}>
          <label className="flex flex-col gap-1 text-sm font-medium">
            {C.cap}
            <input type="number" min={0} max={10000} step={1} value={cap} onChange={(e) => setCap(e.target.value)} className={cx(input, 'w-32')} />
          </label>
          <button type="submit" className={button.outline} disabled={busy === 'cap'}>{busy === 'cap' ? spinner : C.save}</button>
          <span className="w-full text-sm text-muted-foreground">{C.capHint(data.magicLinksSentToday)}</span>
          <span className="w-full text-sm text-pretty text-muted-foreground">{C.capExplain}</span>
          {feedback('cap')}
        </form>
      </Section>

      <Section title={C.invites}>
        <form className="flex flex-col gap-2" onSubmit={invite}>
          <div className="flex gap-2">
            <input type="email" autoCapitalize="none" spellCheck={false} value={email} onChange={(e) => setEmail(e.target.value)} placeholder={C.invitePlaceholder} className={input} aria-label={C.invitePlaceholder} />
            <button type="submit" className={button.primary} disabled={busy === 'invite' || !email.trim()}>{busy === 'invite' ? spinner : <UserPlusIcon className="size-5" />}{C.invite}</button>
          </div>
          <label className="flex items-center gap-3 text-sm">
            <input type="checkbox" checked={sendWithInvite} onChange={(e) => setSendWithInvite(e.target.checked)} className="size-4 accent-primary" />
            {C.sendWithInvite}
          </label>
          {feedback('invite')}
        </form>
        {groups.length === 0 ? <p className="text-sm text-muted-foreground">{C.none}</p> : groups.map((g) => (
          <div key={g.title} className="flex flex-col">
            <h3 className="text-sm font-medium text-muted-foreground">{g.title} ({g.list.length})</h3>
            <ul className="flex flex-col divide-y">{g.list.map(inviteRow)}</ul>
          </div>
        ))}
      </Section>

      {showInterest && interest && (
        <Section title={C.interest} hint={C.interestCount(interest.total, interest.last7Days)}>
          {feedback('interest')}
          {interest.signups.length === 0 ? <p className="text-sm text-muted-foreground">{C.none}</p> : (
            <ul className="flex flex-col divide-y">
              {interest.signups.map((s) => (
                <li key={s.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3">
                  <div className="flex min-w-0 grow basis-56 flex-col">
                    <span className="font-medium break-all">{s.email}</span>
                    <span className="text-sm text-muted-foreground">{day(s.createdAt, lang)}</span>
                  </div>
                  <div className="flex gap-2">
                    {/* Invited or removed, the row leaves the list: the feedback shows at the top of the section. */}
                    <button type="button" className={button.small} disabled={busy === `int-${s.id}`} onClick={() => act(`int-${s.id}`, 'interest', () => api('POST', `/api/admin/interest/${s.id}/invite`, { sendEmail: true }), (r) => invited(r, s.email))}>
                      {busy === `int-${s.id}` ? spinner : <UserPlusIcon />}{C.invite}
                    </button>
                    <button type="button" className={button.small} aria-label={`${C.remove} ${s.email}`} disabled={busy === `intrm-${s.id}`} onClick={() => setConfirming(`intrm-${s.id}`)}>
                      <TrashIcon />
                    </button>
                  </div>
                  {confirming === `intrm-${s.id}` && (
                    <Confirm text={C.removeInterest(s.email)} confirm={C.remove} cancel={C.cancel} busy={busy === `intrm-${s.id}`} onCancel={() => setConfirming(null)}
                      onConfirm={() => act(`intrm-${s.id}`, 'interest', () => api('DELETE', `/api/admin/interest/${s.id}`), () => C.removed).then(() => setConfirming(null))} />
                  )}
                </li>
              ))}
            </ul>
          )}
        </Section>
      )}
    </div>
  )
}
