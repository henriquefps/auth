// The sign-in pages: /sign-in (Google, or a magic link by e-mail with Turnstile), /sign-in/link (the POST confirmation:
// opening the link signs nobody in, mail scanners open links), and the refusals (not invited, account disabled).
import { ArrowRightIcon, CheckCircleIcon, EnvelopeSimpleIcon, GoogleLogoIcon, LinkBreakIcon, LockKeyIcon, ProhibitIcon } from '@phosphor-icons/react'
import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { api, authConfig, googleIdToken, googleRedirectResult, hasSession, nextPath, POPUP_CLOSED, preloadGoogle, type Answer, type GoogleSetup, type PublicConfig } from './client.ts'
import { blockedNextFor, DEFAULT_SIGN_IN_PATH } from '../src/next-path.ts'
import { signInCopy, type Lang, type SignInCopy } from './copy.ts'
import { AuthCard, button, cx, Heading, input, looksLikeEmail, Problem, spinner, useTurnstile, type TurnstileTheme } from './ui.tsx'

export interface SignInProps {
  appName: string
  lang?: Lang
  /** Any string of the page (copy.ts signInCopy). */
  copy?: Partial<SignInCopy>
  /** Google sign-in; omit to show the e-mail form only. */
  google?: GoogleSetup
  /** The sign-in path of the app (default /sign-in). */
  signInPath?: string
  /** The refusal pages (defaults <signInPath>/not-invited and <signInPath>/disabled): the same as the Worker's. */
  notInvitedPath?: string
  disabledPath?: string
  /** The Turnstile widget's theme (default light). */
  turnstileTheme?: TurnstileTheme
  /** Where "I want an account" goes while sign-up is invite-only (omit to hide it). */
  interestHref?: string
  /** A contact address for the refusal pages. */
  contactEmail?: string
  /** First path segments ?next= may not go to (default: the sign-in path's, the refusal paths', api, __, cdn-cgi). */
  blockedNext?: readonly string[]
  /** Below the form, inside the card: what the app keeps, terms, anything the app needs. */
  children?: ReactNode
}

const useCopy = (p: SignInProps) => ({ ...signInCopy(p.appName, p.lang ?? 'en'), ...p.copy })
const signInPathOf = (p: SignInProps) => p.signInPath ?? DEFAULT_SIGN_IN_PATH
const refusalPath = (p: SignInProps, code: string | null) =>
  code === 'account_disabled' ? p.disabledPath ?? `${signInPathOf(p)}/disabled` : p.notInvitedPath ?? `${signInPathOf(p)}/not-invited`

function emailError(r: Answer, S: SignInCopy): string {
  if (r.code === 'invalid_email') return S.invalidEmail
  if (r.code === 'turnstile_failed') return S.checkFailed
  if (r.code === 'daily_limit') return S.dailyLimit
  if (r.status === 429) return S.tooMany
  if (r.status === 503) return S.unavailable
  return S.error
}

/** /sign-in: Google, or a magic link by e-mail. */
export function SignInPage(props: SignInProps) {
  const S = useCopy(props)
  const [config, setConfig] = useState<PublicConfig | null>(null)
  const [sentTo, setSentTo] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const go = () => location.replace(nextPath(props.blockedNext ?? blockedNextFor(signInPathOf(props), props.notInvitedPath, props.disabledPath)))

  async function finishGoogle(idToken: string) {
    setBusy(true)
    const r = await api('POST', '/api/auth/google', { idToken })
    if (r.status === 200) return go()
    setBusy(false)
    if (r.status === 403) return location.assign(refusalPath(props, r.code))
    setError(r.status === 429 ? S.tooMany : S.googleError)
  }

  useEffect(() => {
    let live = true
    void hasSession().then((yes) => { if (yes && live) go() })
    void authConfig().then((c) => { if (live) setConfig(c) })
    if (props.google) {
      preloadGoogle(props.google)
      void googleRedirectResult(props.google)
        .then((token) => { if (token && live) void finishGoogle(token) })
        .catch(() => { if (live) setError(S.googleError) })
    }
    return () => { live = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function onGoogle() {
    setError(null)
    setBusy(true)
    try {
      const token = await googleIdToken(props.google!)
      if (token) await finishGoogle(token)
    } catch (e) {
      setBusy(false)
      setError(POPUP_CLOSED.has((e as { code?: string })?.code ?? '') ? S.googleClosed : S.googleError)
    }
  }

  if (sentTo) {
    return (
      <AuthCard testId="sign-in-sent">
        <Heading icon={<EnvelopeSimpleIcon className="size-6" />} title={S.sentTitle} text={S.sentText(sentTo)} />
        <p className="text-sm text-pretty text-muted-foreground">{S.sentHint}</p>
        <button type="button" className={cx(button.outline, 'w-full')} onClick={() => setSentTo(null)}>{S.again}</button>
      </AuthCard>
    )
  }

  return (
    <AuthCard testId="sign-in-card">
      <Heading eyebrow={S.eyebrow} title={S.title} text={S.text} />
      {error && <Problem>{error}</Problem>}
      {props.google && (
        <>
          <button type="button" className={cx(button.outline, 'w-full text-[0.9375rem]')} onClick={onGoogle} disabled={busy} data-testid="google">
            {busy ? spinner : <GoogleLogoIcon weight="bold" className="size-5" />}
            {busy ? S.googleBusy : S.google}
          </button>
          <div className="flex items-center gap-3 text-xs text-muted-foreground" aria-hidden>
            <span className="h-px flex-1 bg-border" />{S.or}<span className="h-px flex-1 bg-border" />
          </div>
        </>
      )}
      <EmailForm S={S} lang={props.lang ?? 'en'} theme={props.turnstileTheme} siteKey={config?.turnstileSiteKey ?? null} onSent={setSentTo} />
      {config?.devSignIn && (
        <div className="flex flex-col gap-2 rounded-lg border border-dashed p-3">
          <p className="eyebrow">{S.devTitle}</p>
          <button type="button" className={cx(button.outline, 'w-full')} onClick={async () => { if ((await api('POST', '/api/auth/dev', {})).status === 200) go() }}>{S.devButton}</button>
        </div>
      )}
      {props.interestHref && config && !config.signupOpen && config.interest && (
        <p className="text-center text-sm text-muted-foreground">
          {S.noAccount}{' '}
          <a href={props.interestHref} className="font-medium text-primary underline-offset-4 hover:underline">{S.interest}</a>
        </p>
      )}
      {props.children}
    </AuthCard>
  )
}

/** `?email=` (the invite e-mail's button) only fills the field: nothing is sent until the person asks. */
export function prefillEmail(search: string): string {
  const v = (new URLSearchParams(search).get('email') ?? '').trim()
  return v.length <= 254 && /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/.test(v) ? v : ''
}

function EmailForm({ S, lang, theme, siteKey, onSent }: { S: SignInCopy; lang: Lang; theme?: TurnstileTheme; siteKey: string | null; onSent: (email: string) => void }) {
  const [email, setEmail] = useState(() => prefillEmail(location.search))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const ts = useTurnstile(siteKey, 'login', lang, theme)
  const shown = error ?? (ts.problem === 'failed' ? S.checkFailed : ts.problem === 'unavailable' ? S.checkUnavailable : null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    const value = email.trim()
    if (!looksLikeEmail(value)) return setError(S.invalidEmail)
    if (!ts.token) return setError(S.checking)
    setBusy(true)
    const r = await api('POST', '/api/auth/email', { email: value, turnstileToken: ts.token })
    setBusy(false)
    ts.reset() // a Turnstile answer works once
    if (r.status === 200) return onSent(value)
    setError(emailError(r, S))
  }

  return (
    <form className="flex flex-col gap-3" onSubmit={submit} noValidate data-testid="email-form">
      <label htmlFor="auth-email" className="text-sm font-medium">{S.emailLabel}</label>
      <input id="auth-email" type="email" inputMode="email" autoComplete="email" autoCapitalize="none" spellCheck={false} required
        value={email} onChange={(e) => setEmail(e.target.value)} placeholder={S.emailPlaceholder} aria-invalid={error === S.invalidEmail || undefined} className={input} />
      {ts.el}
      {shown && <Problem>{shown}</Problem>}
      <button type="submit" className={cx(button.primary, 'w-full')} disabled={busy}>
        {busy ? spinner : <EnvelopeSimpleIcon className="size-5" />}
        {busy ? S.emailBusy : S.emailSubmit}
      </button>
    </form>
  )
}

/**
 * /sign-in/link?token=…: the button posts the token (opening the link signs nobody in). The token leaves the address
 * bar at once (history, screenshots, a shared screen). `next` says where to go after (default "/").
 */
export function LinkPage(props: SignInProps & { next?: () => string }) {
  const S = useCopy(props)
  const [token] = useState(() => new URLSearchParams(location.search).get('token'))
  const [state, setState] = useState<'ready' | 'busy' | 'invalid' | 'error'>(token ? 'ready' : 'invalid')
  useEffect(() => {
    if (location.search) history.replaceState(null, '', location.pathname)
  }, [])

  async function confirm() {
    setState('busy')
    const r = await api('POST', '/api/auth/email/verify', { token })
    if (r.status === 200) return location.replace(props.next?.() ?? '/')
    if (r.status === 403) return location.assign(refusalPath(props, r.code))
    setState(r.status === 400 ? 'invalid' : 'error')
  }

  if (state === 'invalid') {
    return (
      <AuthCard testId="link-invalid">
        <Heading icon={<LinkBreakIcon className="size-6" />} title={S.invalidTitle} text={token ? S.invalidText : S.missing} />
        <a href={signInPathOf(props)} className={cx(button.primary, 'w-full')}>{S.newLink}</a>
      </AuthCard>
    )
  }
  return (
    <AuthCard testId="link-confirm">
      <Heading icon={<CheckCircleIcon className="size-6" />} title={S.linkTitle} text={S.linkText} />
      {state === 'error' && <Problem>{S.error}</Problem>}
      <button type="button" className={cx(button.primary, 'w-full')} onClick={confirm} disabled={state === 'busy'}>
        {state === 'busy' ? spinner : <ArrowRightIcon className="size-5" />}
        {state === 'busy' ? S.linkBusy : S.linkButton}
      </button>
    </AuthCard>
  )
}

/** <notInvitedPath> and <disabledPath> (default /sign-in/not-invited and /sign-in/disabled): a refused sign-in (nothing was created). */
export function RefusedPage(props: SignInProps & { reason: 'not_invited' | 'account_disabled' }) {
  const S = useCopy(props)
  const signIn = signInPathOf(props)
  if (props.reason === 'account_disabled') {
    return (
      <AuthCard testId="account-disabled">
        <Heading icon={<ProhibitIcon className="size-6" />} title={S.disabledTitle} text={S.disabledText} />
        <div className="flex flex-col gap-2">
          {props.contactEmail && <a href={`mailto:${props.contactEmail}`} className={cx(button.primary, 'w-full')}>{S.contact}</a>}
          <a href={signIn} className={cx(button.ghost, 'w-full')}>{S.other}</a>
        </div>
      </AuthCard>
    )
  }
  return (
    <AuthCard testId="not-invited">
      <Heading icon={<LockKeyIcon className="size-6" />} eyebrow={S.notInvitedEyebrow} title={S.notInvitedTitle} text={S.notInvitedText} />
      <div className="flex flex-col gap-2">
        {props.interestHref && <a href={props.interestHref} className={cx(button.primary, 'w-full')}>{S.interest}</a>}
        {props.contactEmail && <a href={`mailto:${props.contactEmail}?subject=${encodeURIComponent(S.askSubject)}`} className={cx(button.ghost, 'w-full')}>{S.ask}</a>}
        <a href={signIn} className={cx(button.ghost, 'w-full')}>{S.other}</a>
      </div>
    </AuthCard>
  )
}
