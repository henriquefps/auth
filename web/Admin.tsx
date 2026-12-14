// The admin's user management, as sections the app puts in its own admin page: people (paged, disable / enable) and
// access (the sign-up policy, the daily e-mail cap, invites with their e-mail, the interest list).
import { EnvelopeSimpleIcon, TrashIcon, UserPlusIcon } from '@phosphor-icons/react'
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { api, type Answer } from './client.ts'
import { adminCopy, type AdminCopy, type Lang } from './copy.ts'
import { button, Confirm, cx, input, Problem, spinner } from './ui.tsx'

export interface AdminProps { lang?: Lang; copy?: Partial<AdminCopy> }

interface AdminUser { id: number; email: string; role: 'admin' | 'user'; createdAt: string; lastSeenAt: string | null; disabledAt: string | null; sessions: number }
interface Invite { id: number; email: string; invitedBy: string | null; createdAt: string; acceptedAt: string | null; emailedAt: string | null; emailCount: number }
interface InvitesData { invites: Invite[]; policy: 'invite_only' | 'open'; magicLinkDailyCap: number; magicLinksSentToday: number }
interface InterestData { signups: { id: number; email: string; createdAt: string }[]; total: number; last7Days: number }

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
  const load = useCallback(async () => {
    const r = await api<{ users: AdminUser[]; total: number; pageSize: number }>('GET', `/api/admin/users?page=${page}`)
    r.data ? setData(r.data) : setError(errorOf(C, r))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page])
  useEffect(() => { void load() }, [load])

  async function toggle(u: AdminUser) {
    setBusy(u.id)
    setError(null)
    const r = await api('POST', `/api/admin/users/${u.id}/disable`, { disabled: !u.disabledAt })
    setBusy(null)
    if (r.status !== 200) return setError(errorOf(C, r))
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
              <div className="flex min-w-0 flex-1 flex-col">
                <span className="truncate font-medium">{u.email}{u.id === props.me && <span className="text-muted-foreground"> ({C.you})</span>}</span>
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
  const [busy, setBusy] = useState<string | null>(null)
  const [email, setEmail] = useState('')
  const [cap, setCap] = useState('')
  /** The remove button pressed, waiting for its confirmation (`rm-<id>` or `intrm-<id>`). */
  const [confirming, setConfirming] = useState<string | null>(null)
  const showInterest = props.interest !== false

  const load = useCallback(async () => {
    const [inv, int] = await Promise.all([api<InvitesData>('GET', '/api/admin/invites'), showInterest ? api<InterestData>('GET', '/api/admin/interest') : null])
    if (inv.data) {
      setData(inv.data)
      setCap(String(inv.data.magicLinkDailyCap))
    } else setError(errorOf(C, inv))
    if (int?.data) setInterest(int.data)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showInterest])
  useEffect(() => { void load() }, [load])

  /** One action: busy while it runs, its error shown, the lists reloaded. */
  async function act(key: string, run: () => Promise<Answer<any>>, ok = (r: Answer<any>) => r.status === 200) {
    setBusy(key)
    setError(null)
    const r = await run()
    setBusy(null)
    if (!ok(r)) setError(errorOf(C, r))
    else if (r.data?.emailError) setError(C.errors[r.data.emailError] ?? C.error)
    await load()
    return ok(r)
  }

  async function invite(e: FormEvent) {
    e.preventDefault()
    if (await act('invite', () => api('POST', '/api/admin/invites', { email: email.trim() }))) setEmail('')
  }

  if (!data) return <Section title={C.signup}>{error ? <Problem>{error}</Problem> : spinner}</Section>
  return (
    <div className="flex flex-col gap-6">
      {error && <Problem>{error}</Problem>}
      <Section title={C.signup}>
        <fieldset className="flex flex-col gap-2" disabled={busy === 'policy'}>
          {(['invite_only', 'open'] as const).map((p) => (
            <label key={p} className="flex items-center gap-3 text-sm">
              <input type="radio" name="auth-policy" checked={data.policy === p} onChange={() => act('policy', () => api('PUT', '/api/admin/settings', { signupPolicy: p }))} className="size-4 accent-primary" />
              {p === 'open' ? C.open : C.inviteOnly}
            </label>
          ))}
        </fieldset>
        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); void act('cap', () => api('PUT', '/api/admin/settings', { magicLinkDailyCap: Number(cap) })) }}>
          <label className="flex flex-col gap-1 text-sm font-medium">
            {C.cap}
            <input type="number" min={0} max={10000} step={1} value={cap} onChange={(e) => setCap(e.target.value)} className={cx(input, 'w-32')} />
          </label>
          <button type="submit" className={button.outline} disabled={busy === 'cap'}>{busy === 'cap' ? spinner : C.save}</button>
          <span className="w-full text-sm text-muted-foreground">{C.capHint(data.magicLinksSentToday)}</span>
        </form>
      </Section>

      <Section title={C.invites}>
        <form className="flex gap-2" onSubmit={invite}>
          <input type="email" autoCapitalize="none" spellCheck={false} value={email} onChange={(e) => setEmail(e.target.value)} placeholder={C.invitePlaceholder} className={input} aria-label={C.invitePlaceholder} />
          <button type="submit" className={button.primary} disabled={busy === 'invite' || !email.trim()}>{busy === 'invite' ? spinner : <UserPlusIcon className="size-5" />}{C.invite}</button>
        </form>
        {data.invites.length === 0 ? <p className="text-sm text-muted-foreground">{C.none}</p> : (
          <ul className="flex flex-col divide-y">
            {data.invites.map((i) => (
              <li key={i.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3">
                <div className="flex min-w-0 flex-1 flex-col">
                  <span className="truncate font-medium">{i.email}</span>
                  <span className="text-sm text-muted-foreground">
                    {i.acceptedAt ? C.accepted : C.pending} · {day(i.createdAt, lang)}{i.emailCount > 0 && ` · ${C.emailed(i.emailCount)}`}
                  </span>
                </div>
                {!i.acceptedAt && (
                  <button type="button" className={button.small} disabled={busy === `mail-${i.id}`} onClick={() => act(`mail-${i.id}`, () => api('POST', `/api/admin/invites/${i.id}/email`))}>
                    {busy === `mail-${i.id}` ? spinner : <EnvelopeSimpleIcon />}{i.emailCount ? C.resend : C.sendEmail}
                  </button>
                )}
                <button type="button" className={button.small} aria-label={`${C.remove} ${i.email}`} disabled={busy === `rm-${i.id}`} onClick={() => setConfirming(`rm-${i.id}`)}>
                  <TrashIcon />
                </button>
                {confirming === `rm-${i.id}` && (
                  <Confirm text={C.removeInvite(i.email)} confirm={C.remove} cancel={C.cancel} busy={busy === `rm-${i.id}`} onCancel={() => setConfirming(null)}
                    onConfirm={() => act(`rm-${i.id}`, () => api('DELETE', `/api/admin/invites/${i.id}`)).then(() => setConfirming(null))} />
                )}
              </li>
            ))}
          </ul>
        )}
      </Section>

      {showInterest && interest && (
        <Section title={C.interest} hint={C.interestCount(interest.total, interest.last7Days)}>
          {interest.signups.length === 0 ? <p className="text-sm text-muted-foreground">{C.none}</p> : (
            <ul className="flex flex-col divide-y">
              {interest.signups.map((s) => (
                <li key={s.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3">
                  <div className="flex min-w-0 flex-1 flex-col">
                    <span className="truncate font-medium">{s.email}</span>
                    <span className="text-sm text-muted-foreground">{day(s.createdAt, lang)}</span>
                  </div>
                  <button type="button" className={button.small} disabled={busy === `int-${s.id}`} onClick={() => act(`int-${s.id}`, () => api('POST', `/api/admin/interest/${s.id}/invite`, { sendEmail: true }))}>
                    {busy === `int-${s.id}` ? spinner : <UserPlusIcon />}{C.invite}
                  </button>
                  <button type="button" className={button.small} aria-label={`${C.remove} ${s.email}`} disabled={busy === `intrm-${s.id}`} onClick={() => setConfirming(`intrm-${s.id}`)}>
                    <TrashIcon />
                  </button>
                  {confirming === `intrm-${s.id}` && (
                    <Confirm text={C.removeInterest(s.email)} confirm={C.remove} cancel={C.cancel} busy={busy === `intrm-${s.id}`} onCancel={() => setConfirming(null)}
                      onConfirm={() => act(`intrm-${s.id}`, () => api('DELETE', `/api/admin/interest/${s.id}`)).then(() => setConfirming(null))} />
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
