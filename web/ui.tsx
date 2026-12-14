// The pieces every screen shares, styled with the app's Tailwind v4 theme tokens (the shadcn/ui names: bg-card,
// text-primary, text-muted-foreground, border-input, ...) and one `eyebrow` class the app defines (README "Styling"):
// one card on the tinted background, buttons, an error line, the Turnstile box. No shadcn import, so no aliases needed.
import { WarningCircleIcon } from '@phosphor-icons/react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { loadTurnstile } from './client.ts'

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ')

const base =
  "inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md border border-transparent font-medium whitespace-nowrap transition-all outline-none select-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 active:translate-y-px disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4"
export const button = {
  primary: `${base} h-11 px-5 text-base bg-primary text-primary-foreground hover:bg-primary/80`,
  outline: `${base} h-11 px-4 text-base border-border bg-background shadow-xs hover:bg-muted hover:text-foreground`,
  ghost: `${base} h-11 px-4 text-base hover:bg-muted hover:text-foreground`,
  small: `${base} h-8 px-3 text-sm border-border bg-background hover:bg-muted`,
  // text-background: themes keep destructive at 4.5:1 against the background in light and dark (white fails on dark's light
  // red). The hover is a ring, so the colours never mix to below 4.5:1.
  danger: `${base} h-11 px-5 text-base bg-destructive text-background hover:ring-3 hover:ring-destructive/30`,
}
export const input =
  'h-11 w-full min-w-0 rounded-md border border-input bg-transparent px-3 text-base shadow-xs outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 aria-invalid:border-destructive'

/**
 * The one card of a sign-in page, centred on the tinted background. It grows to fill a flex column (the app's public
 * layout with its header and footer, or a `min-h-dvh flex flex-col` wrapper).
 */
export function AuthCard({ children, testId }: { children: ReactNode; testId?: string }) {
  return (
    <div className="flex w-full flex-1 items-start justify-center px-4 py-8 md:items-center md:py-14">
      <div className="flex w-full max-w-md flex-col gap-6 rounded-xl border bg-card p-6 shadow-sm md:p-8" data-testid={testId}>
        {children}
      </div>
    </div>
  )
}

export function Heading({ eyebrow, title, text, icon }: { eyebrow?: string; title: string; text?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col gap-2">
      {icon && <span className="mb-1 flex size-11 items-center justify-center rounded-xl bg-primary/10 text-primary" aria-hidden>{icon}</span>}
      {eyebrow && <p className="eyebrow">{eyebrow}</p>}
      <h1 className="text-2xl font-semibold text-balance">{title}</h1>
      {text && <p className="text-[0.9375rem] text-pretty text-muted-foreground">{text}</p>}
    </div>
  )
}

export function Problem({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="flex items-start gap-2 rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
      <WarningCircleIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
      {children}
    </p>
  )
}

/** The second step of a destructive action: what will happen, the danger button and cancel. */
export function Confirm({ text, confirm, cancel, onConfirm, onCancel, busy }: { text: ReactNode; confirm: string; cancel: string; onConfirm: () => void; onCancel: () => void; busy?: boolean }) {
  return (
    <div role="alertdialog" className="flex w-full flex-col gap-3 rounded-lg border border-destructive/40 p-4">
      <p className="text-sm text-pretty">{text}</p>
      <div className="flex flex-col gap-2 sm:flex-row">
        <button type="button" className={button.danger} onClick={onConfirm} disabled={busy}>{busy ? spinner : null}{confirm}</button>
        <button type="button" className={button.ghost} onClick={onCancel} disabled={busy}>{cancel}</button>
      </div>
    </div>
  )
}

export const spinner = <span className="size-4 animate-spin rounded-full border-2 border-current border-r-transparent" aria-hidden />

/**
 * A Turnstile widget (managed: usually no click). `token` is the current answer (one use: call `reset` after each
 * submit); `failed` / `unavailable` say why there is none.
 */
export type TurnstileTheme = 'light' | 'dark' | 'auto'

export function useTurnstile(siteKey: string | null | undefined, action: string, lang: string, theme: TurnstileTheme = 'light') {
  const box = useRef<HTMLDivElement>(null)
  const widget = useRef<string | null>(null)
  const [token, setToken] = useState<string | null>(null)
  const [problem, setProblem] = useState<'failed' | 'unavailable' | null>(null)
  useEffect(() => {
    if (!siteKey || !box.current) return
    let live = true
    loadTurnstile()
      .then((ts) => {
        if (!live || !box.current || widget.current) return
        widget.current = ts.render(box.current, {
          sitekey: siteKey, action, theme, language: lang.toLowerCase(), size: 'flexible',
          callback: (t: string) => { setToken(t); setProblem(null) },
          'expired-callback': () => setToken(null),
          'error-callback': () => { setToken(null); setProblem('failed') },
        })
      })
      .catch(() => { if (live) setProblem('unavailable') })
    return () => {
      live = false
      if (widget.current) window.turnstile?.remove(widget.current)
      widget.current = null
    }
  }, [siteKey, action, lang, theme])
  const reset = () => {
    setToken(null)
    if (widget.current) window.turnstile?.reset(widget.current)
  }
  const el = <div ref={box} className="min-h-[65px]" data-testid="turnstile" />
  return { el, token, problem, reset }
}

/** Accepts what looks like an e-mail (the Worker checks it properly). */
export const looksLikeEmail = (v: string) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)
