// The person's own account actions, for the app's profile page: sign out everywhere, and delete my account (the
// e-mail typed again).
import { SignOutIcon, TrashIcon } from '@phosphor-icons/react'
import { useState } from 'react'
import { api } from './client.ts'
import { accountCopy, type AccountCopy, type Lang } from './copy.ts'
import { button, Confirm, cx, input, Problem, spinner } from './ui.tsx'

export interface AccountActionsProps {
  lang?: Lang
  copy?: Partial<AccountCopy>
  /** The app's own steps, run before signing out everywhere or deleting (forget the push device, clear its caches). If it rejects, nothing is done. */
  before?: () => Promise<unknown>
  /** Where to go once signed out or deleted (default "/"). */
  to?: string
}

export function AccountActions(props: AccountActionsProps) {
  const C = { ...accountCopy(props.lang ?? 'en'), ...props.copy }
  const [busy, setBusy] = useState<'all' | 'delete' | null>(null)
  const [asking, setAsking] = useState(false)
  const [confirmAll, setConfirmAll] = useState(false)
  const [typed, setTyped] = useState('')
  const [error, setError] = useState<string | null>(null)
  /** The app's `before`, then the action; false (and the error shown) when `before` rejects. */
  const ready = async () => {
    try {
      await props.before?.()
      return true
    } catch {
      setBusy(null)
      setError(C.error)
      return false
    }
  }
  const leave = () => location.replace(props.to ?? '/')

  async function signOutAll() {
    setBusy('all')
    setError(null)
    if (!(await ready())) return
    const r = await api('POST', '/api/auth/logout-all')
    if (r.status === 204) return leave()
    setBusy(null)
    setError(C.error)
  }

  async function remove() {
    setBusy('delete')
    setError(null)
    if (!(await ready())) return
    const r = await api('DELETE', '/api/me', { confirmEmail: typed })
    if (r.status === 204) return leave()
    setBusy(null)
    setError(r.code === 'confirm_required' ? C.mismatch : r.code === 'last_admin' ? C.lastAdmin : C.error)
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-2">
        {!confirmAll ? (
          <button type="button" className={cx(button.outline, 'w-full sm:w-fit')} onClick={() => setConfirmAll(true)} disabled={busy !== null}>
            <SignOutIcon className="size-5" />{C.signOutAll}
          </button>
        ) : (
          <Confirm text={C.signOutAllConfirm} confirm={C.signOutAll} cancel={C.cancel} onConfirm={signOutAll} onCancel={() => setConfirmAll(false)} busy={busy === 'all'} />
        )}
        <p className="text-sm text-muted-foreground">{C.signOutAllText}</p>
      </div>
      {!asking ? (
        <button type="button" className={cx(button.ghost, 'w-full text-destructive sm:w-fit')} onClick={() => setAsking(true)}>
          <TrashIcon className="size-5" />{C.deleteTitle}
        </button>
      ) : (
        <div className="flex flex-col gap-3 rounded-lg border border-destructive/40 p-4">
          <p className="font-medium">{C.deleteTitle}</p>
          <p className="text-sm text-pretty text-muted-foreground">{C.deleteText}</p>
          <label htmlFor="auth-confirm" className="text-sm font-medium">{C.confirmLabel}</label>
          <input id="auth-confirm" type="email" autoComplete="off" autoCapitalize="none" spellCheck={false} value={typed} onChange={(e) => setTyped(e.target.value)} className={input} />
          <div className="flex flex-col gap-2 sm:flex-row">
            <button type="button" className={button.danger} onClick={remove} disabled={busy !== null || !typed.trim()}>{busy === 'delete' ? spinner : null}{C.deleteButton}</button>
            <button type="button" className={button.ghost} onClick={() => { setAsking(false); setTyped('') }}>{C.cancel}</button>
          </div>
        </div>
      )}
      {error && <Problem>{error}</Problem>}
    </div>
  )
}
