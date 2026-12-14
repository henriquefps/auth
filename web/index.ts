// @henriquefps/auth/web: the browser side (React components styled with the app's Tailwind theme, and the plain
// helpers). The Worker side ('@henriquefps/auth') never imports this.
export { SignInPage, LinkPage, RefusedPage, prefillEmail, type SignInProps } from './SignIn.tsx'
export { InterestForm, InterestPage, type InterestProps } from './Interest.tsx'
export { AccountActions, type AccountActionsProps } from './Account.tsx'
export { AdminUsers, AdminAccess, type AdminProps } from './Admin.tsx'
export { api, authConfig, hasSession, nextPath, signOut, type Answer, type GoogleSetup, type PublicConfig } from './client.ts'
export { signInCopy, interestCopy, accountCopy, adminCopy, type Lang } from './copy.ts'
export { safeNextPath, blockedNextFor, DEFAULT_SIGN_IN_PATH } from '../src/next-path.ts'
