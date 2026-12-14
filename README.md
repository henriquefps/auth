# @henriquefps/auth

Sign-in for apps that run on Cloudflare Workers. Drop it into a Worker and you get Google sign-in (through Firebase
Auth), a magic link by e-mail (through Resend), server-side sessions in D1, invites, an interest list for people waiting
for an account, an admin page to manage users, and the React pages for all of it.

It is code only: each app keeps its own D1 database, its own users and its own sessions. There is no central service
and nothing to host besides your Worker.

## Requirements

- **Cloudflare Workers + D1** (required): the Worker runs the routes, D1 stores users and sessions.
- **Cloudflare Turnstile** (for the e-mail and interest forms): one widget, its site key and secret.
- **Resend** (for magic links and invite e-mails): an API key and a verified sending domain.
- **A Firebase project** (optional): only for Google sign-in.
- **React 19 + Tailwind CSS v4** (optional): only for the ready-made pages in `@henriquefps/auth/web`.

Each feature stays off, and fails closed, until its secret is set.

## Install

Install it as a git dependency pinned to a tag:

```json
"dependencies": { "@henriquefps/auth": "github:henriquefps/auth#v0.5.0" }
```

`npm install` and `npm ci` need no token. The package ships its TypeScript source (no build step): the app's
`tsconfig.json` needs `"allowImportingTsExtensions": true` and `"moduleResolution": "bundler"`, and the Worker bundler
(Wrangler / esbuild) and Vite read `.ts` / `.tsx` from `node_modules` as they are.

To upgrade, install the new tag. npm 12 updates a locked git dependency only when git dependencies are allowed for
it, so pass `--allow-git=all` (or put `allow-git=all` in the app's `.npmrc`):

```sh
npm install github:henriquefps/auth#v0.5.0 --allow-git=all
```

This rewrites `package.json` and `package-lock.json`; commit both. `npm ci` installs the locked tag with
`allow-git=root`, so CI and deploys need nothing more. Then read the release notes for a new migration file.

Peer dependencies of the web part only: `react` 19, `@phosphor-icons/react` 2 and, for Google, `firebase` 12.

## Use it

### 1. Migrations

Copy the package's migration into the app's `migrations/` folder with the app's next number, and apply it like the
app's own (`wrangler d1 migrations apply <db>`, per environment):

```sh
cp node_modules/@henriquefps/auth/migrations/0001_auth.sql migrations/0001_auth.sql
```

Every statement is `IF NOT EXISTS`. A later package version that adds a migration says so in its release notes; copy
the new file the same way. The app may add columns to `users` and point its own tables at `users (id)` with
`ON DELETE CASCADE`: account deletion deletes the `users` row and relies on the cascade.

The first admin is a row the app seeds itself:
`INSERT INTO users (email, role, created_at) VALUES ('you@example.com', 'admin', datetime('now'))`.

### 2. The Worker

```ts
import { createAuth } from '@henriquefps/auth'

export const auth = createAuth({ app: 'example', appName: 'Example', firebaseProjectId: 'example-project' })

export default {
  async fetch(request, env, ctx) {
    const own = await auth.handle(request, env, ctx) // CSRF guard for all of /api, then the package's routes
    if (own) return own
    if (new URL(request.url).pathname.startsWith('/api/')) {
      const s = await auth.requireUser(request, env, ctx) // or requireAdmin
      if (s instanceof Response) return s                 // 401 (and a dead cookie cleared)
      return s.finish(await myRoutes(request, env, s.user)) // finish() re-sends the slid cookie
    }
    return env.ASSETS.fetch(request)
  },
  async scheduled(_event, env) {
    await auth.scheduled(env) // Firebase deletions retried and swept, old interest rows and links expired
  },
}
```

### 3. The web pages

Each page is a route of the app's own router, under the sign-in path (default `/sign-in`):

```tsx
import { SignInPage, LinkPage, RefusedPage, InterestPage, AccountActions, AdminUsers, AdminAccess } from '@henriquefps/auth/web'

const google = { config: firebaseConfig, proxiedHosts: ['example.com'] }

<SignInPage appName="Example" google={google} interestHref="/sign-in/interest" contactEmail="help@example.com">
  <p className="text-sm text-muted-foreground">What we keep, terms…</p>
</SignInPage>                                          {/* /sign-in */}
<LinkPage appName="Example" />                         {/* /sign-in/link */}
<RefusedPage appName="Example" reason="not_invited" /> {/* notInvitedPath; reason="account_disabled": disabledPath */}
<InterestPage appName="Example" />                     {/* /sign-in/interest */}
<AccountActions before={forgetPushDevice} />           {/* profile: sign out everywhere, delete my account */}
<AdminUsers me={user.id} />  <AdminAccess />           {/* the app's admin page */}
```

Test the Google sign-in on Safari on an iPhone before calling an app done.

## Configuration

### `createAuth(config)`

```ts
createAuth({
  app: 'example',                     // [a-z0-9-]{1,32}: cookie __Host-example_session, rate-limit prefix
  appName: 'Example',                 // the name people read in e-mails
  firebaseProjectId: 'example-project', // omit: no Google, no /__/auth proxy
  signInPath: '/sign-in',             // default; magic links go to <signInPath>/link, invites to <signInPath>?email=
  notInvitedPath: '/sign-in/not-invited', // default <signInPath>/not-invited: the `to` of a 403 not_invited
  disabledPath: '/sign-in/disabled',  // default <signInPath>/disabled: the `to` of a 403 account_disabled
  interest: true,                     // default; false turns off POST /api/interest and the admin's list
  devEmail: 'dev@example.com',        // the localhost-only dev sign-in's default account
  email: {
    from: 'Example <login@example.com>', // default: "<appName> <login@<APP_ORIGIN host>>"; EMAIL_FROM wins when set
    lang: 'en',                       // default; 'pt-BR' is built in. Invites always use it; magic links follow Accept-Language
    brand: {
      color: '#0f766e',               // buttons and eyebrow; default a neutral dark grey
      logoUrl: 'https://example.com/icon-192.png', // default: a rounded square in the brand colour
      textColor: '#18181b', mutedColor: '#52525b', borderColor: '#e4e4e7', backgroundColor: '#f4f4f5', // defaults (hex)
      fontFamily: "Inter, 'Helvetica Neue', sans-serif", // default: the system UI fonts
    },
    magicLinkText: { en: { footer: 'Example · example.com' } },
    inviteText: { en: { points: ['Keep your notes.', 'Find everything in one place.'] } },
    // magicLinkTemplate / inviteTemplate: ({ to, url, lang, appName, brand, text }) => ({ subject, text, html })
  },
  hooks: {
    signedOutEverywhere: (db, userId) => [db.prepare('DELETE FROM push_devices WHERE user_id = ?').bind(userId)],
    accountDeleted: (db, user) => [],
    me: async (db, user) => ({ plan: 'free' }),
    config: async (db, env) => ({}),
  },
})
```

### Bindings and secrets (per environment)

| Name | Kind | What |
|---|---|---|
| `DB` | D1 | the app's own database |
| `APP_ORIGIN` | var | `https://example.com`: links in e-mails, the allowed `Origin`, the default sender's domain |
| `APP_ENV` | var | `dev` on a dev Worker: previews one label under `APP_ORIGIN` get links to their own origin |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | var / secret | one Turnstile widget per app (action `login`, and `interest` for the form) |
| `RESEND_API_KEY` | secret | sends magic links and invites |
| `EMAIL_FROM` | var | optional, overrides `email.from` |
| `EMAIL_ALLOWLIST` | var | dev only: the only addresses the Worker may e-mail |
| `FIREBASE_SERVICE_ACCOUNT` | secret | JSON key with `roles/firebaseauth.admin`: deletes Firebase user records |
| `CF_VERSION_METADATA` | version metadata | salts the rate-limit buckets |
| `DEV_SIGN_IN` | `.dev.vars` only | `1`: the localhost dev sign-in and outbox |

Set secrets with `wrangler secret put`, never in a file in the repo. Firebase: add the app's domain to Authorized
domains, and `https://<domain>/__/auth/handler` as an OAuth redirect URI; route `/__/auth/*` to the Worker first
(`run_worker_first`).

### Web components

Every component takes `lang` (`en` default, or `pt-BR`) and `copy` (any of its strings, see `web/copy.ts`). The sign-in
pages take `signInPath` (default `/sign-in`), `notInvitedPath` and `disabledPath` (defaults `<signInPath>/not-invited`
and `<signInPath>/disabled`), all three the same as the Worker's, and `blockedNext` (first path segments `?next=` may
not go to; default `blockedNextFor(signInPath, notInvitedPath, disabledPath)`: those paths', `api`, `__`, `cdn-cgi`).
Google takes `languageCode` (default `en`).

`SignInPage`, `InterestForm` and `InterestPage` take `turnstileTheme`: `light` (default), `dark` or `auto` (follows the
browser). `InterestForm`'s `copy.privacy` may be a React node, e.g. a link to the app's privacy page.

Removing an invite or a waiting-list entry and opening sign-up to everyone (`AdminAccess`), and signing out everywhere
(`AccountActions`), ask for a confirmation first; deleting the account asks for the account's e-mail.

`AdminAccess` says whether an action worked (added, removed, sent, saved) next to the form or row that caused it,
sends the invite e-mail together with a new invite unless its checkbox is cleared, and keeps an invite's send button
disabled for 24 hours after its last e-mail, showing when it can go again (the Worker refuses earlier sends with
`429 too_soon`). Invites are grouped into pending and accepted, each with who sent it and when it was accepted; the
sign-up policy and the daily e-mail cap carry a short hint. Rows wrap on a narrow screen: the full e-mail stays
readable and the buttons move to their own line.

`AdminUsers` and `AdminAccess` take `refreshKey`: change it (a counter, a timestamp) and they fetch their data again,
e.g. after the app changed an invite or a person outside them.

`AccountActions` runs the app's `before` (forget the push device, clear caches) before signing out everywhere or
deleting the account; if `before` rejects, the action does not run and the error is shown. `before` runs ahead of the
action, so it must not navigate away (no `location.assign`, no router redirect): leave the page and the action never
runs. The component itself goes to `to` (default `/`) once the action is done.

The pages render one card that fills a flex column: put them in the app's public layout, or in a
`min-h-dvh flex flex-col` wrapper.

### Styling

The components use Tailwind utility classes on the shadcn/ui theme tokens, so they take the app's own look. Tailwind
must scan the package; add to the app's main CSS:

```css
@source "../node_modules/@henriquefps/auth/web";
```

The theme must define these colours (any shadcn/ui theme does): `background`, `foreground`, `card`, `border`, `input`,
`ring`, `muted`, `muted-foreground`, `primary`, `primary-foreground`, `destructive`, i.e. the CSS variables
`--color-background`, `--color-foreground`, … under `@theme`. And one class for the small label above titles:

```css
.eyebrow { font-size: 0.75rem; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--color-primary); }
```

## Reference

### What an app gets

Worker (`@henriquefps/auth`, no React):

- **Google** via Firebase Auth: the Worker verifies the ID token itself (RS256 against Google's JWKS, cached), proxies
  Firebase's auth helper on the app's own domain (`/__/auth/*`, for Safari), and deletes the Firebase user record after
  every sign-in, at account deletion and in a cron sweep.
- **Magic link** via Resend, behind Turnstile: the same neutral answer for every address, single-use tokens stored only
  as SHA-256, 15 minutes, a GET page that only shows a button which POSTs the token (mail scanners open links), limits
  per address, per IP (IPv6 per /64) and a global daily cap the admin edits.
- **Sessions** in D1: cookie `__Host-<app>_session` (HttpOnly, Secure, SameSite=Lax), only the id's hash stored,
  30 days sliding, a new id at every sign-in, sign out everywhere, the role read from D1 on every request.
- **Guards**: the CSRF guard (JSON only, same origin, never `Sec-Fetch-Site: cross-site`) on every `/api` write,
  `safeNextPath` for `?next=`, `requireUser` / `requireAdmin`.
- **Sign-up policy** as an admin setting: `invite_only` (default) or `open`. Never says whether an e-mail has an account.
- **Admin**: people (paged, disable / enable), invites (add, remove, send the invite e-mail), the interest list
  (invite, remove), the policy, the daily e-mail cap and an audit log.
- **Account**: `GET /api/me`, sign out everywhere, delete my account.
- **E-mails** per app: name, sender, language, brand colour, neutral palette, font, logo, any string, or the whole template (HTML and text).

Web (`@henriquefps/auth/web`, React 19 + Tailwind):
`SignInPage`, `LinkPage`, `RefusedPage`, `InterestForm`, `InterestPage`, `AccountActions`, `AdminUsers`,
`AdminAccess`, and the plain helpers `api`, `authConfig`, `hasSession`, `nextPath`, `signOut`, `safeNextPath`,
`blockedNextFor`.

### The API

| | |
|---|---|
| `createAuth(config)` | one app's sign-in |
| `auth.handle(request, env, ctx)` | the package's routes (below) and the `/__/auth` proxy, or `null`; refuses cross-site / non-JSON writes to any `/api` path first |
| `auth.requireUser(request, env, ctx)` | `{ user, session, finish(res) }` or the 401 `Response` |
| `auth.requireAdmin(request, env, ctx)` | the same, 403 unless `users.role` is `admin` |
| `auth.getSession(request, env)` | `{ user, session }` or `null`, no writes |
| `auth.signOut(request, env)` | deletes this browser's session, a 204 with the cookie cleared |
| `auth.signOutEverywhereStatements(db, userId)` | for the app's own batches |
| `auth.scheduled(env)` | the cron's part |
| `safeNextPath(raw, blocked?)` | `?next=` normalised |
| `blockedNextFor(signInPath?, ...paths)` | the default `blocked` list for a sign-in path and the refusal paths (`BLOCKED_NEXT` is the one for `/sign-in`) |

Routes it answers (mount the app's own route of the same path *before* `auth.handle` to replace one):

| Route | Who |
|---|---|
| `GET /api/auth/config` | public: Turnstile site key, `signupOpen`, `google`, `interest`, dev flag (+ `hooks.config`) |
| `POST /api/auth/email` · `POST /api/auth/email/verify` | public: the magic link |
| `POST /api/auth/google` | public: a Firebase ID token |
| `POST /api/auth/logout` | public: this browser |
| `POST /api/auth/dev` · `GET /api/auth/dev/outbox` | localhost + `DEV_SIGN_IN=1` only, 404 elsewhere |
| `POST /api/interest` | public: the interest form (`interest: false` turns it off) |
| `GET /api/me` · `DELETE /api/me` · `POST /api/auth/logout-all` | signed in |
| `GET /api/admin/users` · `POST /api/admin/users/:id/disable` | admin |
| `GET,POST /api/admin/invites` (`email`, `sendEmail`) · `DELETE /api/admin/invites/:id` · `POST /api/admin/invites/:id/email` | admin |
| `GET /api/admin/interest` · `POST /api/admin/interest/:id/invite` · `DELETE /api/admin/interest/:id` | admin |
| `PUT /api/admin/settings` (`signupPolicy`, `magicLinkDailyCap`) · `GET /api/admin/actions` | admin |

`POST /api/admin/invites` with `sendEmail: true` also sends the invite e-mail and adds `emailed` and `emailError` (the
code of an e-mail that cannot go now; the invite stays) to the invite it answers. The invite e-mail goes to the same
invite at most once every 24 hours (`invites.emailed_at`): an earlier send is `429 too_soon`.

Errors are `{ code, message }` with the HTTP status. A refused sign-in (403 `not_invited` or `account_disabled`) also
has `to`, the app's page for it (`notInvitedPath` / `disabledPath`).

## Develop

```sh
npm install
npm run typecheck
npm test          # inside workerd, with a local D1 and the migrations applied
```

Tag a release only after its pull request is merged: `git tag v0.5.0 && git push origin v0.5.0`.

## License

MIT, see [LICENSE](LICENSE).
