// The magic-link and invite e-mails. The provider sits behind EmailSender (Resend by default, a fake in tests, a dev
// outbox on localhost). Plain text and HTML (one card on a tinted background, the app's brand colour), in English or
// pt-BR; every string, the colours, the font, the logo, or the whole template can be changed per app.
import type { AuthEnv as Env } from './types.ts'

export interface EmailMessage { to: string; subject: string; text: string; html: string }

/** The provider answered and refused the message (a definite "not sent"); other errors (timeout, network) leave it unknown. */
export class EmailRefusedError extends Error {
  readonly status: number
  constructor(status: number) {
    super(`Resend answered ${status}`)
    this.name = 'EmailRefusedError'
    this.status = status
  }
}

export interface EmailSender {
  /** Throws when the provider does not accept the message: EmailRefusedError for a refusal, anything else when the outcome is unknown. */
  send(message: EmailMessage): Promise<void>
}

export const RESEND_URL = 'https://api.resend.com/emails'

export class ResendEmailSender implements EmailSender {
  private readonly apiKey: string
  private readonly from: string
  private readonly fetchImpl: typeof fetch
  constructor(apiKey: string, from: string, fetchImpl: typeof fetch = globalThis.fetch) {
    this.apiKey = apiKey
    this.from = from
    this.fetchImpl = fetchImpl
  }

  async send(m: EmailMessage): Promise<void> {
    // Call fetch as a plain function: `this.fetchImpl(...)` would run the native fetch with `this` = this sender,
    // which workerd rejects with "Illegal invocation".
    const fetchFn = this.fetchImpl
    const res = await fetchFn(RESEND_URL, {
      method: 'POST',
      headers: { Authorization: `Bearer ${this.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: this.from, to: [m.to], subject: m.subject, text: m.text, html: m.html }),
      signal: AbortSignal.timeout(10_000),
      redirect: 'manual',
    })
    // The body may echo the message, which holds the sign-in link: only the status is ever logged.
    if (!res.ok) throw new EmailRefusedError(res.status)
  }
}

/**
 * Local development without a Resend key: the messages stay in this isolate's memory and GET /api/auth/dev/outbox
 * (localhost + DEV_SIGN_IN only) lists them. Never used in production (needs both).
 */
export const devOutbox: EmailMessage[] = []
export const devOutboxSender: EmailSender = {
  async send(m) {
    devOutbox.push(m)
    if (devOutbox.length > 20) devOutbox.shift()
  },
}

/** May the Worker send to this address? Always, unless EMAIL_ALLOWLIST is set (the dev Worker); then only to one on it. */
export function emailAllowed(env: Partial<Env>, to: string): boolean {
  const list = (env.EMAIL_ALLOWLIST ?? '').split(',').map((a) => a.trim().toLowerCase()).filter(Boolean)
  return list.length === 0 || list.includes(to.trim().toLowerCase())
}

/** A sender that refuses (EmailRefusedError 403, nothing sent) every address the allowlist does not hold. */
export function allowlistSender(env: Partial<Env>, inner: EmailSender): EmailSender {
  return {
    async send(m) {
      if (!emailAllowed(env, m.to)) throw new EmailRefusedError(403)
      await inner.send(m)
    },
  }
}

/** The configured sender, or null when none is (the request then fails closed, quietly). Honours EMAIL_ALLOWLIST. */
export function emailSender(env: Partial<Env>, from: string, { local = false, fetchImpl = globalThis.fetch as typeof fetch } = {}): EmailSender | null {
  const sender = env.RESEND_API_KEY ? new ResendEmailSender(env.RESEND_API_KEY, env.EMAIL_FROM?.trim() || from, fetchImpl)
    : local && env.DEV_SIGN_IN === '1' ? devOutboxSender : null
  return sender && env.EMAIL_ALLOWLIST ? allowlistSender(env, sender) : sender
}

export type EmailLang = 'pt-BR' | 'en'

/** The browser's language when it is one we write (Accept-Language order, quality values ignored), else `fallback`. */
export function emailLang(acceptLanguage: string | null, fallback: EmailLang = 'en'): EmailLang {
  for (const part of (acceptLanguage ?? '').split(',')) {
    const tag = part.split(';')[0].trim().toLowerCase()
    if (tag.startsWith('pt')) return 'pt-BR'
    if (tag.startsWith('en')) return 'en'
  }
  return fallback
}

export interface MagicLinkText { subject: string; preheader: string; title: string; intro: string; button: string; expiry: string; ignore: string; copy: string; footer: string }
export interface InviteText { subject: string; preheader: string; title: string; intro: string; points: string[]; button: string; how: string; ignore: string; copy: string; footer: string }

/** What a custom template gets. `url` is the link the button opens; `text` the strings after the app's overrides. */
export interface TemplateInput<T> { to: string; url: string; lang: EmailLang; appName: string; brand: Required<Brand>; text: T }
export type Template<T> = (input: TemplateInput<T>) => { subject: string; text: string; html: string }

export interface Brand {
  /** The brand colour of buttons and the eyebrow (hex). Default: a neutral dark grey. */
  color?: string
  /** An https image (square, shown 28px) next to the app name; default a rounded square in the brand colour. */
  logoUrl?: string
  /** The neutral palette (hex). Defaults: text #18181b, muted text #52525b, border #e4e4e7, page background #f4f4f5. */
  textColor?: string
  mutedColor?: string
  borderColor?: string
  backgroundColor?: string
  /** The CSS font-family (letters, digits, spaces, commas, hyphens, single quotes). Default: the system UI fonts. */
  fontFamily?: string
}

/** The per-app e-mail settings (createAuth's `email`). Everything is optional. */
export interface EmailConfig {
  /** "App <login@example.com>" (default: login@ the APP_ORIGIN host); the EMAIL_FROM var wins when set. */
  from?: string
  /** The language when the browser asks for neither pt nor en (default en). Invites always use it. */
  lang?: EmailLang
  brand?: Brand
  /** Any string, per language (e.g. { 'pt-BR': { subject: '…', footer: '…' } }). */
  magicLinkText?: Partial<Record<EmailLang, Partial<MagicLinkText>>>
  inviteText?: Partial<Record<EmailLang, Partial<InviteText>>>
  /** Full overrides of the templates (HTML and text). */
  magicLinkTemplate?: Template<MagicLinkText>
  inviteTemplate?: Template<InviteText>
}

const host = (url: string) => { try { return new URL(url).host } catch { return '' } }

const MAGIC = (app: string, site: string): Record<EmailLang, MagicLinkText> => ({
  'pt-BR': {
    subject: `Seu link para entrar no ${app}`,
    preheader: 'O link funciona uma vez e vale por 15 minutos.',
    title: `Entrar no ${app}`,
    intro: `Toque no botão abaixo para entrar no ${app} com este e-mail.`,
    button: `Entrar no ${app}`,
    expiry: 'O link funciona uma vez e vale por 15 minutos.',
    ignore: 'Se não foi você que pediu, pode ignorar este e-mail: ninguém entra sem este link.',
    copy: 'Se o botão não abrir, copie este endereço no navegador:',
    footer: site ? `${app} · ${site}` : app,
  },
  en: {
    subject: `Your link to sign in to ${app}`,
    preheader: 'The link works once and is valid for 15 minutes.',
    title: `Sign in to ${app}`,
    intro: `Tap the button below to sign in to ${app} with this e-mail.`,
    button: `Sign in to ${app}`,
    expiry: 'The link works once and is valid for 15 minutes.',
    ignore: 'If you did not ask for it, you can ignore this e-mail: nobody gets in without this link.',
    copy: 'If the button does not open, copy this address into your browser:',
    footer: site ? `${app} · ${site}` : app,
  },
})

const INVITE = (app: string, site: string): Record<EmailLang, InviteText> => ({
  'pt-BR': {
    subject: `Seu convite para o ${app}`,
    preheader: `A equipe do ${app} convidou você. Entre com este e-mail.`,
    title: 'Você tem um convite',
    intro: `A equipe do ${app} convidou você para usar o ${app}.`,
    points: [],
    button: `Entrar no ${app}`,
    how: 'Entre com a sua conta Google ou peça um link de acesso para este mesmo e-mail.',
    ignore: `Não conhece o ${app}? Pode ignorar este e-mail: nada acontece sem você entrar.`,
    copy: 'Se o botão não abrir, copie este endereço no navegador:',
    footer: site ? `${app} · ${site}` : app,
  },
  en: {
    subject: `Your invite to ${app}`,
    preheader: `The ${app} team invited you. Sign in with this e-mail.`,
    title: 'You have an invite',
    intro: `The ${app} team invited you to use ${app}.`,
    points: [],
    button: `Sign in to ${app}`,
    how: 'Sign in with your Google account or ask for a sign-in link for this same e-mail.',
    ignore: `Never heard of ${app}? You can ignore this e-mail: nothing happens unless you sign in.`,
    copy: 'If the button does not open, copy this address into your browser:',
    footer: site ? `${app} · ${site}` : app,
  },
})

export const escapeHtml = (s: string) =>
  s.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch] ?? ch)

/** The card is always white; the brand colour and the neutral palette are per app (Brand), these greys by default. */
const CARD = '#ffffff'
export const DEFAULT_BRAND_COLOR = '#27272a'
const DEFAULT_FONT_FAMILY = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
const hex = (v: string | undefined, fallback: string) => (/^#[0-9a-f]{3,8}$/i.test(v ?? '') ? v! : fallback)
const brandOf = (b: Brand = {}): Required<Brand> => ({
  color: hex(b.color, DEFAULT_BRAND_COLOR),
  logoUrl: /^https:\/\//.test(b.logoUrl ?? '') ? b.logoUrl! : '',
  textColor: hex(b.textColor, '#18181b'),
  mutedColor: hex(b.mutedColor, '#52525b'),
  borderColor: hex(b.borderColor, '#e4e4e7'),
  backgroundColor: hex(b.backgroundColor, '#f4f4f5'),
  // Only letters, digits, spaces, commas, hyphens and single quotes: it cannot leave the declaration or the attribute.
  fontFamily: /^[\w\s,'-]{1,200}$/.test(b.fontFamily ?? '') ? b.fontFamily! : DEFAULT_FONT_FAMILY,
})

/** The card around `body`: logo and app name above, footer below. Every string is escaped by the caller. */
function layout(i: { lang: EmailLang; subject: string; preheader: string; appName: string; brand: Required<Brand>; footer: string }, body: string): string {
  const b = i.brand
  const logo = i.brand.logoUrl
    ? `<img src="${escapeHtml(i.brand.logoUrl)}" width="28" height="28" alt="" style="border-radius:8px;vertical-align:middle">`
    : `<span style="display:inline-block;width:28px;height:28px;border-radius:8px;background:${i.brand.color};vertical-align:middle"></span>`
  return `<!doctype html>
<html lang="${i.lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light"><title>${escapeHtml(i.subject)}</title></head>
<body style="margin:0;padding:0;background:${b.backgroundColor};font-family:${b.fontFamily};color:${b.textColor};line-height:1.5">
<span style="display:none;max-height:0;overflow:hidden;opacity:0">${escapeHtml(i.preheader)}</span>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${b.backgroundColor};padding:32px 16px"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:480px">
<tr><td style="padding:0 4px 16px;font-size:18px;font-weight:600;color:${b.textColor}">${logo}&nbsp;&nbsp;${escapeHtml(i.appName)}</td></tr>
<tr><td style="background:${CARD};border:1px solid ${b.borderColor};border-radius:12px;padding:28px 24px">
${body}
</td></tr>
<tr><td style="padding:16px 4px 0;font-size:12px;color:${b.mutedColor}">${escapeHtml(i.footer)}</td></tr>
</table></td></tr></table></body></html>`
}

const button = (url: string, label: string, color: string) =>
  `<p style="margin:0 0 20px"><a href="${escapeHtml(url)}" style="display:inline-block;padding:12px 20px;border-radius:8px;background:${color};color:#ffffff;text-decoration:none;font-weight:600;font-size:15px">${escapeHtml(label)}</a></p>`
const eyebrow = (s: string, color: string) => `<p style="margin:0 0 8px;font-size:12px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:${color}">${escapeHtml(s)}</p>`
const small = (s: string, muted: string, mb = 6) => `<p style="margin:0 0 ${mb}px;font-size:13px;color:${muted}">${escapeHtml(s)}</p>`
const copyLine = (copy: string, url: string, muted: string) => `<p style="margin:0;font-size:12px;color:${muted}">${escapeHtml(copy)}<br><span style="word-break:break-all">${escapeHtml(url)}</span></p>`

const defaultMagicLink: Template<MagicLinkText> = ({ url, lang, appName, brand, text: t }) => ({
  subject: t.subject,
  text: `${t.title}\n\n${t.intro}\n\n${url}\n\n${t.expiry}\n${t.ignore}\n\n${t.footer}\n`,
  html: layout({ lang, subject: t.subject, preheader: t.preheader, appName, brand, footer: t.footer },
    `${eyebrow(t.title, brand.color)}
<p style="margin:0 0 20px;font-size:15px">${escapeHtml(t.intro)}</p>
${button(url, t.button, brand.color)}
${small(t.expiry, brand.mutedColor)}
${small(t.ignore, brand.mutedColor, 20)}
${copyLine(t.copy, url, brand.mutedColor)}`),
})

const defaultInvite: Template<InviteText> = ({ url, lang, appName, brand, text: t }) => {
  const items = t.points.map((p) => `<tr><td style="padding:0 10px 10px 0;vertical-align:top;color:${brand.color};font-weight:700">&#10003;</td><td style="padding:0 0 10px;font-size:15px">${escapeHtml(p)}</td></tr>`).join('')
  const points = t.points.length ? `${t.points.map((p) => `- ${p}`).join('\n')}\n\n` : ''
  return {
    subject: t.subject,
    text: `${t.title}\n\n${t.intro}\n\n${points}${t.button}: ${url}\n\n${t.how}\n${t.ignore}\n\n${t.footer}\n`,
    html: layout({ lang, subject: t.subject, preheader: t.preheader, appName, brand, footer: t.footer },
      `${eyebrow(t.title, brand.color)}
<p style="margin:0 0 16px;font-size:15px">${escapeHtml(t.intro)}</p>
${items ? `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 0 12px">${items}</table>` : ''}
${button(url, t.button, brand.color)}
${small(t.how, brand.mutedColor)}
${small(t.ignore, brand.mutedColor, 20)}
${copyLine(t.copy, url, brand.mutedColor)}`),
  }
}

/** The magic-link e-mail of an app: its strings and brand over the defaults, or its own template. */
export function magicLinkMessage(appName: string, cfg: EmailConfig, to: string, url: string, lang: EmailLang): EmailMessage {
  const text = { ...MAGIC(appName, host(url))[lang], ...cfg.magicLinkText?.[lang] }
  return { to, ...(cfg.magicLinkTemplate ?? defaultMagicLink)({ to, url, lang, appName, brand: brandOf(cfg.brand), text }) }
}

/**
 * The invite e-mail: who invited is "the <app> team" (never the admin's address), and a button to
 * <signInPath>?email=<the invitee's own address> (a prefill only: no token, no sign-in in the link).
 */
export function inviteMessage(appName: string, cfg: EmailConfig, to: string, url: string): EmailMessage {
  const lang = cfg.lang ?? 'en'
  const text = { ...INVITE(appName, host(url))[lang], ...cfg.inviteText?.[lang] }
  return { to, ...(cfg.inviteTemplate ?? defaultInvite)({ to, url, lang, appName, brand: brandOf(cfg.brand), text }) }
}
