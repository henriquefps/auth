// "I want an account": the interest form (Turnstile, the same neutral answer for every address) and its page.
import { CheckCircleIcon, EnvelopeSimpleIcon } from '@phosphor-icons/react'
import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { api, authConfig } from './client.ts'
import { DEFAULT_SIGN_IN_PATH } from '../src/next-path.ts'
import { interestCopy, type InterestCopy, type Lang } from './copy.ts'
import { AuthCard, button, cx, Heading, input, looksLikeEmail, Problem, spinner, useTurnstile, type TurnstileTheme } from './ui.tsx'

export interface InterestProps {
  appName: string
  lang?: Lang
  /** Any string; `privacy` may be a node (a link to the app's privacy page). */
  copy?: Partial<Omit<InterestCopy, 'privacy'>> & { privacy?: ReactNode }
  /** The Turnstile site key; read from /api/auth/config when omitted. */
  siteKey?: string
  /** The Turnstile widget's theme (default light). */
  turnstileTheme?: TurnstileTheme
}

/** The form alone (for an app's own sheet or page). */
export function InterestForm(props: InterestProps) {
  const lang = props.lang ?? 'en'
  const T = { ...interestCopy(props.appName, lang), ...props.copy }
  const [siteKey, setSiteKey] = useState(props.siteKey ?? null)
  const [email, setEmail] = useState('')
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const ts = useTurnstile(siteKey, 'interest', lang, props.turnstileTheme)
  useEffect(() => {
    if (!props.siteKey) void authConfig().then((c) => setSiteKey(c?.turnstileSiteKey ?? null))
  }, [props.siteKey])
  const shown = error ?? (ts.problem === 'failed' ? T.checkFailed : ts.problem === 'unavailable' ? T.checkUnavailable : null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    const value = email.trim()
    if (!looksLikeEmail(value)) return setError(T.invalidEmail)
    if (!ts.token) return setError(T.checking)
    setBusy(true)
    const r = await api('POST', '/api/interest', { email: value, turnstileToken: ts.token })
    setBusy(false)
    ts.reset()
    if (r.status === 200) return setDone(true)
    // Never depends on the address: one 200 for all.
    setError(r.code === 'invalid_email' ? T.invalidEmail : r.code === 'turnstile_failed' ? T.checkFailed : r.status === 429 ? T.tooMany : r.status === 503 ? T.unavailable : T.error)
  }

  if (done) {
    return (
      <div className="flex gap-3 rounded-lg bg-primary/10 p-4 text-sm" role="status">
        <CheckCircleIcon className="mt-0.5 size-5 shrink-0 text-primary" aria-hidden />
        <div><p className="font-medium">{T.doneTitle}</p><p className="text-muted-foreground">{T.doneText}</p></div>
      </div>
    )
  }
  return (
    <form className="flex flex-col gap-3" onSubmit={submit} noValidate>
      <label htmlFor="auth-interest" className="text-sm font-medium">{T.emailLabel}</label>
      <input id="auth-interest" type="email" inputMode="email" autoComplete="email" autoCapitalize="none" spellCheck={false}
        value={email} onChange={(e) => setEmail(e.target.value)} placeholder={T.emailPlaceholder} className={input} />
      {ts.el}
      {shown && <Problem>{shown}</Problem>}
      <button type="submit" className={cx(button.primary, 'w-full')} disabled={busy}>{busy ? spinner : null}{busy ? T.busy : T.submit}</button>
      <p className="text-xs text-pretty text-muted-foreground">{T.privacy}</p>
    </form>
  )
}

/** /sign-in/interest (or any path): the form on its own card. */
export function InterestPage(props: InterestProps & { signInPath?: string; children?: ReactNode }) {
  const T = { ...interestCopy(props.appName, props.lang ?? 'en'), ...props.copy }
  return (
    <AuthCard testId="interest-page">
      <Heading icon={<EnvelopeSimpleIcon className="size-6" />} eyebrow={T.eyebrow} title={T.title} text={T.text} />
      <InterestForm {...props} />
      {props.children}
      <a href={props.signInPath ?? DEFAULT_SIGN_IN_PATH} className={cx(button.ghost, 'w-full')}>{T.signIn}</a>
    </AuthCard>
  )
}
