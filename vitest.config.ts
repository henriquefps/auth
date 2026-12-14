// Tests run inside workerd (Miniflare) with a real local D1 and the package's migrations applied.
import { defineConfig } from 'vitest/config'
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin'

export default defineConfig(async () => ({
  plugins: [
    cloudflareTest({
      miniflare: {
        compatibilityDate: '2026-11-01',
        d1Databases: ['DB'],
        bindings: {
          TEST_MIGRATIONS: await readD1Migrations('./migrations'),
          APP_ORIGIN: 'https://example.com',
          TURNSTILE_SITE_KEY: '0x4AAAAAAGZ8fp-OtB9u6UAu',
        },
      },
    }),
  ],
  test: {
    include: ['test/**/*.test.ts'],
    setupFiles: ['./test/setup.ts'],
  },
}))
