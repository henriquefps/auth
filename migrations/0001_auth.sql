-- @henriquefps/auth 0001: the sign-in tables, in the app's own D1. Copy this file into the app's migrations folder
-- (README "Migrations") and apply it like any other. Every statement is IF NOT EXISTS, so on a database that already
-- has these tables it changes nothing.
--
-- The app may add columns to users (ALTER TABLE users ADD COLUMN ...) and point its own tables at users (id) with ON
-- DELETE CASCADE: account deletion deletes the users row and relies on the cascade.

CREATE TABLE IF NOT EXISTS users (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  email        TEXT NOT NULL UNIQUE CHECK (email = lower(trim(email)) AND email LIKE '%_@_%'),
  role         TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  created_at   TEXT NOT NULL,
  last_seen_at TEXT NULL,                       -- the app's to write (the package never does)
  disabled_at  TEXT NULL                        -- an admin switched the person off: no session or sign-in works
);
CREATE INDEX IF NOT EXISTS idx_users_seen ON users (last_seen_at);

-- Server-side sessions: only the SHA-256 of the cookie's id.
CREATE TABLE IF NOT EXISTS sessions (
  id_hash      TEXT PRIMARY KEY CHECK (length(id_hash) = 64),
  user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  method       TEXT NOT NULL CHECK (method IN ('google', 'email', 'dev')),
  user_agent   TEXT NULL,                       -- a summary ("Chrome · Android"), never the raw string
  created_at   TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at);

-- Magic links: only the SHA-256 of the token; single use (used_at), 15 minutes.
CREATE TABLE IF NOT EXISTS login_tokens (
  token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
  email      TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at    TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_tokens_email ON login_tokens (email);
CREATE INDEX IF NOT EXISTS idx_login_tokens_expires ON login_tokens (expires_at);

CREATE TABLE IF NOT EXISTS invites (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  email       TEXT NOT NULL UNIQUE CHECK (email = lower(trim(email)) AND email LIKE '%_@_%'),
  invited_by  INTEGER NULL REFERENCES users (id) ON DELETE SET NULL,
  created_at  TEXT NOT NULL,
  accepted_at TEXT NULL,
  emailed_at  TEXT NULL,                        -- the invite e-mail, last sent
  email_count INTEGER NOT NULL DEFAULT 0 CHECK (email_count >= 0)
);

-- Rate-limit events: salted hashes of addresses / IPs, kept a day.
CREATE TABLE IF NOT EXISTS auth_rate_events (
  bucket     TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_rate_events ON auth_rate_events (bucket, created_at);
CREATE INDEX IF NOT EXISTS idx_auth_rate_events_created ON auth_rate_events (created_at);

-- Firebase user records still to delete (retried by auth.scheduled).
CREATE TABLE IF NOT EXISTS firebase_deletions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  uid        TEXT NULL,
  email      TEXT NULL,
  created_at TEXT NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NULL,
  CHECK (uid IS NOT NULL OR email IS NOT NULL)
);

-- App-wide settings (no row = the default). The package reads signup_policy and magic_link_daily_cap; the app may
-- keep its own keys here too.
CREATE TABLE IF NOT EXISTS settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK (key <> 'signup_policy' OR value IN ('invite_only', 'open')),
  CHECK (key <> 'magic_link_daily_cap' OR (value GLOB '[0-9]*' AND value NOT GLOB '*[^0-9]*' AND length(value) <= 6))
);

-- The admin's audit log (the package writes invites, policy, cap and disable actions; the app may write its own).
CREATE TABLE IF NOT EXISTS admin_actions (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_user_id INTEGER NULL REFERENCES users (id) ON DELETE SET NULL,
  action        TEXT NOT NULL,
  target        TEXT NULL,                      -- "user:7", "invite:a@b.c", "interest:3", "settings:signup_policy"
  details       TEXT NOT NULL DEFAULT '{}',
  at            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_actions_at ON admin_actions (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_admin_actions_target ON admin_actions (target);

-- The interest list: visitors who asked for an account while sign-up is invite-only. Only the e-mail and the date;
-- kept at most 180 days.
CREATE TABLE IF NOT EXISTS interest_signups (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  email      TEXT NOT NULL UNIQUE CHECK (email = lower(trim(email)) AND email LIKE '%_@_%'),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_interest_signups_created ON interest_signups (created_at DESC);
