import { applyD1Migrations, env } from 'cloudflare:test'
import { beforeEach } from 'vitest'

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS)

const TABLES = ['firebase_deletions', 'sessions', 'login_tokens', 'invites', 'auth_rate_events', 'admin_actions', 'settings', 'interest_signups', 'test_items']

// Every test starts with one account: the owner (users.id 1, admin), every setting at its default.
beforeEach(async () => {
  await env.DB.batch([
    env.DB.prepare('CREATE TABLE IF NOT EXISTS test_items (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE)'),
    ...TABLES.map((t) => env.DB.prepare(`DELETE FROM ${t}`)),
    env.DB.prepare('DELETE FROM users WHERE id <> 1'),
    env.DB.prepare(`INSERT INTO users (id, email, role, created_at) VALUES (1, 'dev@example.com', 'admin', '2026-11-30T00:00:00.000Z')
        ON CONFLICT (id) DO UPDATE SET email = excluded.email, role = 'admin', last_seen_at = NULL, disabled_at = NULL`),
  ])
})
