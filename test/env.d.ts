import type { D1Migration } from 'cloudflare:test'
import type { AuthEnv } from '../src/types.ts'

declare global {
  namespace Cloudflare {
    interface Env extends AuthEnv {
      TEST_MIGRATIONS: D1Migration[]
      APP_ORIGIN: string
      TURNSTILE_SITE_KEY: string
    }
  }
}
