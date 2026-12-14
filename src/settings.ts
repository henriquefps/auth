// The two admin settings of the sign-in (table settings, key / value TEXT; no row = the default): who may create an
// account, and how many sign-in e-mails the app sends in 24 hours, everyone together.
export type SignupPolicy = 'invite_only' | 'open'
export const SIGNUP_POLICIES: readonly SignupPolicy[] = ['invite_only', 'open']
export const DEFAULT_POLICY: SignupPolicy = 'invite_only'

/** Default of settings.magic_link_daily_cap: under Resend's free plan (100 a day). */
export const DEFAULT_DAILY_SEND_CAP = 90
export const MAX_DAILY_SEND_CAP = 10_000
export const SEND_CAP_KEY = 'magic_link_daily_cap'

export const readPolicy = (raw: unknown): SignupPolicy => (raw === 'open' ? 'open' : DEFAULT_POLICY)

/** A stored cap (text) as a number: an integer 0..MAX_DAILY_SEND_CAP, else the default. */
export function readCap(raw: unknown): number {
  const n = typeof raw === 'number' ? raw : typeof raw === 'string' && /^\d{1,6}$/.test(raw) ? Number(raw) : NaN
  return Number.isInteger(n) && n >= 0 && n <= MAX_DAILY_SEND_CAP ? n : DEFAULT_DAILY_SEND_CAP
}

export const policyStatement = (db: D1Database) => db.prepare("SELECT value FROM settings WHERE key = 'signup_policy'")
export const policyOf = (res: D1Result | undefined) => readPolicy((res?.results[0] as { value?: string } | undefined)?.value)
export const getSignupPolicy = async (db: D1Database) => readPolicy(await policyStatement(db).first<string>('value'))

export const putSettingStatement = (db: D1Database, key: 'signup_policy' | typeof SEND_CAP_KEY, value: string, at: string) =>
  db.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at')
    .bind(key, value, at)
