# Passflow JavaScript SDK Documentation

## Changelog

### Version 0.64.0

Needs Passflow v0.215.0 or later for `destination_email`.

- Added: `requestInviteLink` takes `destination_email`, the address Passflow emails an open invitation to. Anyone who
  has the link can join, and the first person who uses it does. The address is not compared with the account. To
  invite one person, use `email`: only an account with that email can join.
  - Pass one of the two. With both, or with `send_to_email: false`, the server answers 400
    `error.api.invite.destination_email.invalid`.
- Changed: `send_to_email` is `true` by default with a `destination_email` too, not only with an `email`.
- Added: `destination_email` on the types `Invitation` and `PassflowInvitationItem`, `""` when there is none. An older
  server does not send it.

### Version 0.63.0

Account recovery, and a password reset that signs nobody in. Both need a Passflow server version that is not
released yet; its number will be added here. See [docs/account-recovery.md](docs/account-recovery.md).

- Changed: **a caller of `resetPassword` must be changed.** With a server that supports it, the answer is
  `{ status: "password_changed", redirect_url? }`. It holds no tokens, nothing is stored and `SignIn` does not
  fire. Check it with `isPasswordChanged(answer)` and show the login page. Keep the code for a sign-in too: a
  password sign-up finished from its emailed link ends on the same call and still signs in, also on a new server.
  An older server signs in with a reset as well.
- Added: `passflow.recovery` for a person who cannot log in: `start`, `verify`, `requestAdmin`, `sendSecondFactor`,
  `verifySecondFactor`, `addPasskey`, `setPassword` and `cancel`. It signs nobody in. The SDK
  does not touch the session it stores, but the server ends the sessions of the person whose login changed. So show
  the login page after a recovery or a reset, also when `isAuthenticated()` is still true.
- Added: `AppSettings.recovery`, the ways an app offers. Absent when it offers none.
- Added: `passflow.twoFactor.issueRecoveryCodes()`, recovery codes without sending a code first. It asks for a
  recent login.
- Added: the `AccountRecovery*` types, the `ACCOUNT_RECOVERY_*_ERROR_ID` constants,
  `PASSWORD_SAVED_SIGN_IN_AGAIN_ERROR_ID`, the anti-bot operations `recovery.start` and `recovery.request-admin`, and
  the error operations `recovery.*` and `2fa.recovery-codes.issue`.
- Fixed: a refused reset link (401) no longer marks a stored session invalid.
- Changed: a reset that answers `password_changed` and a finished recovery drop an older sign-in that waits for its
  second factor: `isTwoFactorVerificationRequired()` is false after them.
- Fixed: a 429 whose body is not from Passflow, such as a proxy's plain text, keeps `status` 429 on the
  `PassflowError`. It was 0. This changes the passwordless calls (start, complete, status poll, approval), the PKCE
  code exchange, the company-login check, completing a native provider sign-in, the anti-bot and device challenges,
  the hosted session info and the redirect check.

### Version 0.62.0

Breaking for TypeScript code that uses the `link` or the `token` of `requestInviteLink` as a `string`: it must now
handle a missing value.

- Changed: `requestInviteLink` answers with the new type `RequestInviteLinkResponse`, in which `id`, `link` and
  `token` are optional. From Passflow server v0.213.0 the answer holds only the `id` when Passflow sends the email
  (`send_to_email: true`, the default with an email), and `id`, `link` and `token` when it does not.
- To get a link to share, pass `send_to_email: false` and read `link`, or call `getInvitationLink(id)`. Its answer
  always has the `link`.
- The request is unchanged, and so is the default of `send_to_email`.

### Version 0.61.2

- Changed: `logOut()` also ends the session of the hosted login page that this tab opened when a hosted
  sign-in was followed by a sign-in with the app's own form in the same tab. The page then leaves for
  `/oidc/end_session`, as after any hosted sign-in. Cookie apps: unchanged.

### Version 0.61.1

- Fixed: `logOut()` finishes the server logout also in WebKit, the engine of Safari, when the page navigates or
  reloads right after it. A logout request that gets no answer is sent once more, in a way that outlives the page.
  - Tested in Playwright's WebKit 27.2, Firefox 162 and Chromium 153, not in Safari itself.
  - Known limit: when the user closes the tab in Firefox right after `logOut()`, the server session can stay. The
    tokens in the browser are deleted. Await `logOut()` before you tell the user that they are signed out.

### Version 0.61.0

Breaking. SSO is now a sign-in method of its own, for the connections of a service and of a company. It needs
the first Passflow server release with SSO per app, or a later one, with the server's public address set
(`general.host` or `PASSFLOW_HOST_NAME`). An older server sends no `AppSettings.sso` and answers
`ssoWithRedirect` and `ssoLoginPage` with 404. See [docs/sso.md](docs/sso.md).

- Removed, with no alias:

  | Gone | Use instead |
  | --- | --- |
  | `enterpriseResolve(email)` | `AppSettings.sso.connections` for the buttons, `ssoLoginPage(connectionId)` for a company's page, `ssoCompanyLogin(email)` for an email |
  | `enterpriseStart(payload)`, `createEnterpriseAuthUrl(payload)` | `ssoWithRedirect(payload)`, by `connection_id` |
  | `PassflowEndpointPaths.enterpriseResolve` and `PassflowEndpointPaths.enterpriseStart` | `PassflowEndpointPaths.ssoCompanyLogin`, `ssoLoginPage` and `ssoStart` |
  | The provider `conn_<id>` and `login_hint` on `federatedAuthWithRedirect` and `federatedAuthWithPopup` | `ssoWithRedirect({ connection_id, login_hint })` |
  | `login_hint` in the type `PassflowFederatedStartBody` | `login_hint` in the type `PassflowSsoStartBody` |
  | `AppSettings.connections`, type `AppSettingsConnection` | `AppSettings.sso.connections`, type `AppSettingsSsoConnection` |
  | The `PassflowEnterprise*` types | `PassflowSsoAuthPayload`, `PassflowSsoStartBody`, `PassflowSsoLoginPage`, `PassflowSsoCompanyLogin` |
  | The `ENTERPRISE_*_ERROR_ID` constants | The `SSO_*_ERROR_ID` constants |
  | The operations `enterprise.resolve` and `enterprise.start` | `sso.company-login`, `sso.login-page` and `sso.redirect` |
  | `restrict_min_password_length` in the password policy type | `min_password_length`: a length above 0 applies |
  | `enforce_password_strength`, `discoverable_key` and `attestation_metadata` in the settings types | Nothing: the server ignored them |
  | The app secret name `fcm_server_key` | Nothing: the server ignored it. `DELETE /admin/apps/{id}/secrets/fcm_server_key` clears a stored one |

- **Company sign-in has no popup any more.** It worked with `federatedAuthWithPopup` and the provider
  `conn_<id>`. `ssoWithRedirect` is a redirect only. The popup stays for the social providers.
- Added: `AppSettings.sso`, `{ enabled, only, connections }`. With `only: true` the server refuses every other
  sign-in, so show only the connection's button.
- Added: `ssoCompanyLogin(email)` answers whether an email belongs to a company with a login of its own: `none`,
  or `possible` or `required` with a `connection_id`. A failed call means `none`, except 503
  `error.rate_limit.unavailable`: ask the user to try again later. No error or event holds the email.
- Added: `PassflowError.connection_id`, the connection to offer when a sign-up or a password sign-in is refused with
  `COMPANY_LOGIN_REQUIRED_ERROR_ID` (`error.company.login_required`). It can be missing.
- Added: `PassflowError.retryAfter`, the seconds of a 429's `Retry-After` when the page can read it, on the calls
  that reject every 429 with a plain `PassflowError`, such as `ssoCompanyLogin`, `passwordlessSignIn` and the PKCE
  exchange.
- Added: `ssoLoginPage(connectionId)` answers the company's name and the connection for a company's login page.
- Added: `ssoWithRedirect(payload, options?)` starts the sign-in with a POST on every app and leaves the page. A
  failed start is an `Error` with operation `sso.redirect`. The `SignIn` of a PKCE landing has `provider: 'sso'`.
- Added: `authRedirect({ connection })` sends the hosted sign-in through one SSO connection.
- Added: `Token.pf_sso`, `{ connection_id, tenant_id? }`, the connection a login came through.
- Added: `SSO_LOGIN_PAGE_NOT_FOUND_ERROR_ID`, `SSO_CONNECTION_UNAVAILABLE_ERROR_ID`,
  `SSO_CONNECTION_REQUIRED_ERROR_ID`, `SSO_EMAIL_TAKEN_ERROR_ID`, and the anti-bot operation `sso.start`. Other ids can
  come too. Show the server's message only for a failed start; at `redirect_url` show your own text for the id.
- SAML single logout (`logOut({ followSamlLogout })`) is unchanged.

### Version 0.60.2

- `logOut()` finishes the server logout also when the page navigates right after it, reloads or closes, awaited
  or not. In an app that keeps its tokens in the browser they are deleted at once. The page needs no change.
  - `logOut()` refreshes an expired access token first.
  - After a hosted sign-in (`authRedirect()`), await `logOut()` and do not navigate yourself: only the visit to
    `/oidc/end_session` it makes ends the hosted login's own session.
  - Offline, or when the server does not answer, only this browser is signed out. For an app with a secret whose
    access token has expired when the page leaves, end the session from your server.
  - Finishing the request after the page is left needs `fetch` with `keepalive`. In an older browser, await
    `logOut()` before you navigate. In WebKit it needs version 0.61.1 of this package.
- Added: `PlatformAdapter.onPageHide`, optional. `WebAdapter` sets it.
- Fixed: a sign-in answered with only `redirect_url` no longer replaces the stored scopes of the session that is
  signed in.
- Changed: a read before sign-in, such as `getAppSettings()`, no longer creates the device ID. It sends the ID only
  when one is stored; the first sign-in call creates it.
- Added: `registration_requires_proven_email` to the type `AppSettings`: whether a passkey or security-key
  sign-up on the app needs an email.

### Version 0.60.1

- Fixed: a sign-in call with `{ agentTool: true }` sends `X-Passflow-Agent-Tool: 1` also on the PKCE code
  exchange it makes. A later step sends it only if its own call was given the option.
- Added: `approver_gone` to the type `BankLockResultReason`.

### Version 0.60.0

- Added: `confirmTwoFactorEnrollment(code, { completeLogin: true })` also finishes the sign-in, so the user
  enters one authenticator code, not two. The answer then has `login_completed: true` and what
  `verifyTwoFactor` answers. Older servers ignore the option: `login_completed` is absent, and
  `verifyTwoFactor` with the next code finishes the sign-in as before.
  - `beforeSignIn` runs with the recovery codes before `SignIn` is sent, so a page that leaves its sign-in
    screen on `SignIn` can show them. The session is stored after it. In a cookie-delivery app it is stored
    before it, so the app keeps its session state when the user leaves the recovery codes.
  - `trustDevice: true` asks the server to trust the device.
  - Without `completeLogin` nothing changes. `twoFactor.confirmEnrollment()` takes the same options.
  - See [Two-factor sign-in and first-time enrolment](#two-factor-sign-in-and-first-time-enrolment).
- Added: the types `TwoFactorEnrollmentConfirmOptions` and `TwoFactorEnrollmentConfirmResponse`.

### Version 0.59.6

- Fixed: a BFF tab whose session ended stays signed out until a sign-in or a reload, as in cookie mode:
  `isAuthenticated()` is false, `getTokens()` gives nothing, `restoreSession()` resolves `false` and SDK
  calls reject.
- Fixed: `logOut()` and `reset()` in a BFF tab without `refreshUrl` whose user is no longer the stored one end
  only that tab.
- Fixed: a tab where nobody signed in emits no `SignOut`.
- Fixed: BFF mode without `refreshUrl` and without an ID token: a missing token in storage does not end the
  session.

### Version 0.59.5

- Changed: the SDK checks the signed-in user before repeating a call after a 429 too.
- Fixed: in JSON mode, a 401 `error.device.is.detached` answer of an SDK call starts one refresh too. When the
  refresh is refused with the same id, the session ends with `SessionExpired` at once.
- Fixed: a BFF tab ends with `SessionExpired` when another user's ID token is stored.
- Fixed: BFF mode: `setTokens()` sets the delivery mode again.
- Fixed: BFF mode without `refreshUrl`: with an ID token stored, a missing refresh token in storage does not end
  the session.

### Version 0.59.4

- Fixed: BFF mode: a sign-in sets the delivery mode again and removes stored JSON-mode tokens.

### Version 0.59.3

- Fixed: in JSON mode, four more 401 answers of an SDK call start one refresh, as `error.token.blocked` does:
  `error.token.access_ended`, `error.grant.predates_credential_reset`, `error.api.user.blocked` and
  `error.user.not_found`. When the refresh succeeds, the call is sent once more. When the refresh is refused
  too, the session ends with `SessionExpired`: at once for `error.token.access_ended`, after `refreshStrikes`
  refusals for the other three (about 4 to 5 s by default). See [docs/token-refresh.md](docs/token-refresh.md).
- Changed: the SDK checks the signed-in user before repeating a call after a 401, in every mode.
- Fixed: `skip` of `tenant.getGroupInvitations()` and `tenant.getTenantInvitations()` also takes a string, so
  the `next_page_skip` of one page can be passed on for the next. Only the types changed.
- Fixed: `requestInviteLink()` without `send_to_email` sends `true` only when the payload has an `email`, and
  `false` without one. It no longer changes the object you pass in.

### Version 0.59.2

- Fixed: in JSON mode, a session that the server ended before its access token expired now ends in the app
  too. An SDK call answered 401 `error.token.blocked` starts one refresh. When the refresh succeeds, the call
  is sent once more. When it is refused with the same id, the session ends with `SessionExpired` and the call
  rejects with its 401. Before, the call rejected, no event followed and `isAuthenticated()` stayed true.
  - A session without a refresh token gets no refresh and no event, as before.
  - Without the refresh lock the session ends after a wait of up to 20 s.
  - See [docs/token-refresh.md](docs/token-refresh.md).

### Version 0.59.1

- Fixed: after a hosted sign-in, `logOut()` goes to the hosted sign-out page only for the user who signed in
  there. When another user signed in with the app's own form since, their sign-out no longer navigates, as
  documented, and its logout request carries no return address of the hosted sign-in.

### Version 0.59.0

Needs Passflow server v0.182.0 or later, as 0.56.0 does.

- Changed (default behaviour): a Google picker the user closed opens again on the next click. A form built
  on `passflow-react` used to redirect on that click. `federatedSignInMode: 'native-then-redirect'` keeps
  the old behaviour. `@passflow/core` itself had no such rule before: `googleNativeSignIn` and
  `federatedAuthWithRedirect` do what they did, in every mode.
- Added: `PassflowConfig.federatedSignInMode` (type `FederatedSignInMode`: `'native'`, the default,
  `'redirect'` or `'native-then-redirect'`), readable as `passflow.federatedSignInMode`. See
  [Google's account picker](#googles-account-picker).
- Added: `passflow.googleSignInMethod(trigger)`: whether a click opens the picker or redirects, and
  whether a page open opens the picker or nothing.
- Added: `passflow.googleSignInNeedsRedirect(error)`: whether a click whose picker failed must redirect
  at once.

### Version 0.58.0

- Added: `passkeyRegister` takes an optional `email`, the email of the new account. It needs Passflow server
  v0.183.0 or later: an older one ignores it and creates the account without an email.
  - An address that another account has verified (409), that is malformed, not allowed by the app or not the
    invited one is refused before the browser asks for the passkey. By default an address that another account
    holds unverified is not refused.
  - The answer can be the email code step on any app, so check the answer, not the app's settings:
    `email_verification_required`, finished with `verifyEmailCode`. That call rejects with
    `error.api.email.taken` when another account verified the address in the meantime.
  - On a `human_only` app the anti-bot challenge is asked for that email instead of `passkey_username`.

### Version 0.57.1

- Fixed: `createTenant`, `getTenantDetails`, `getTenantUserMembership` and `getUserTenantMembership` no
  longer warn that the session was not granted tenant membership. The server answers these calls from the
  user's memberships and does not need a tenant scope for them. `getMembership()`, which reads the tokens,
  is unchanged. The optional fourth constructor argument of `TenantService`, used only for that warning, is
  gone.

### Version 0.57.0

- Added: `account` on `HostedSessionInfo`, who is signed in: the email, else the username, the phone number
  or the display name, not masked. It needs Passflow server v0.182.2 or later and is absent on an older one.
  See [docs/hosted-session.md](docs/hosted-session.md).

### Version 0.56.0

Needs Passflow server v0.182.0 or later, the first with the OIDC token format (standard claim names, the
`tenants` claim).
Breaking: every user signs in again once the server is upgraded, because the server refuses refresh
tokens issued before it with `error.token.blocked`. The session ends at that first answer: one `Error`
event, then `SessionExpired` with reason `refresh_failed` in every tab (no `SignOut`), and the stored
tokens are deleted. Send the user to sign in from your `SessionExpired` handler, as in the sample under
"Token refresh across tabs".

- Changed: `error.token.blocked` ends the session at once, in every tab. Before, the tab waited 20 s for
  another tab's new tokens and then ended alone with reason `successor_timeout`. That wait remains only
  without the refresh lock: with `refreshCoordination: 'none'`, or on a page with no Web Locks (plain http).
  A server that answers 5xx or 429, or not at all, still signs nobody out.
- Changed: `DEFAULT_SCOPES` is `['openid', 'offline', 'email', 'profile', 'tenant:all']` and
  `MINIMAL_DEFAULT_SCOPES` is `['openid', 'offline']`. The server refuses `id`, `access:*`, `claim:*`
  and `2fa_setup` (400 `error.api.scope.removed`, OIDC `invalid_scope`); `tenant`, `oidc` and `basic`
  release nothing. Replace them in your own scope lists.
- Changed: `authRedirect()` always asks for `openid`, also when your own scope list lacks it, so the hosted
  sign-in always returns an ID token. The other scopes are sent as given.
- Changed: `Token` uses the standard claim names: `phone_number` (was `phonenumber`), and adds
  `given_name`, `family_name`, `preferred_username`, `email_verified`, `phone_number_verified`,
  `scope`, `client_id`, `acr`, `amr`, `auth_time`. `jti` and `type` are optional (an ID token has
  neither). Profile claims are in the ID token, not the access token.
- Changed: tenant membership comes from the `tenants` claim. `Token.passflow_tm` is gone (an
  `InvitationToken` keeps it); `RawUserMembership` is replaced by `TenantClaim`
  (`{ id, name, roles, groups: [{ id, name, roles }] }`); `TenantMembership` is
  `{ tenant, roles, groups }`, `roles` being the root group's roles, `groups` leaving the root group
  out; `tenantRoles` is gone.
- Added: `passflow.getMembership()`, the session's membership: the ID token's, else the access
  token's. The access token carries `tenants` only when an app or resource claim list names it, so
  `getParsedTokens()?.access_token?.membership` is usually empty now.
- Changed: `joinInvitation` keeps the session. The join issues an access token (and an ID token with
  `openid`) and no refresh token; the stored refresh token and scope list are kept, and a refresh
  after the join issues from the new membership. A join finished with an emailed code is a sign-in,
  as before. In BFF mode the `callbackUrl` body of a join has no `refresh_token`: keep the refresh
  cookie only when the new access token's `sid` equals the session you hold.
- Changed: the tenant warning checks the stored access token: it warns when the token carries no
  `tenants` claim and its granted scopes (the `scope` claim) lack `openid` or a tenant scope, and
  says to ask for `openid` and `tenant:all` and sign in again. A user with no tenant and those scopes
  is not warned. Cookie and BFF modes store no access token and do not warn, as before.
- Changed: `M2MTokenClaims.scope` (space-separated string, optional) replaces `scopes: string[]`;
  `M2MClient.parseToken` returns the claims as issued.
- Changed: passkey and security-key registration (`passkeyRegister`, `securityKeyRegister`,
  `addUserPasskey`, `addUserSecurityKey`) pass the server's `publicKey.user.id` to the authenticator
  unchanged; the server sends it as base64url. The user handle bytes are the same as before, so
  passkeys registered with an earlier SDK keep signing in. Don't use an earlier SDK against this
  server: it encodes `user.id` a second time and registers a passkey that never signs in.
- Fixed: in cookie and BFF mode a new sign-in whose answer has no ID token (no `openid`) removes the
  stored ID token of the previous session, so `getMembership()` and the user's claims no longer show
  the previous user after a reload.
- Breaking: every hosted sign-in starts at `/oidc/authorize` with a PKCE challenge, whatever the app's
  `pkce_enabled` says. That setting now decides only the mode of the app's own sign-in form.
  `authRedirectUrl()` and the operation `auth-redirect.url` are gone: they built the `/web` address, from which
  the server no longer signs a user in to an app. Use `authRedirect()`. The code `STEP_UP_NEEDS_PKCE` is gone:
  `acrValues` and `maxAge` work in every app. New code `APP_ID_MISSING`. **If your app has PKCE off and uses
  the hosted sign-in, check these points:**
  1. **The return page** gets `?code=&state=` instead of tokens in the URL. `parseQueryParams: true`,
     `handleTokensRedirect()` or `completeFederatedLanding()` takes it, and `SignIn` has
     `source: 'oidc-landing'`, not `'tokens-in-url'`. Code of your own that reads tokens from the URL finds none.
  2. **The page must be on https or localhost.** A page on plain http could start a hosted sign-in before; now it
     gets `SECURE_CONTEXT_REQUIRED`. The same tab must finish the sign-in within 10 minutes, with sessionStorage.
  3. **The page must be able to call `/oidc/token`** on the Passflow server: allow it in your CSP's `connect-src`.
  4. **The redirect URL** defaults to the page's origin and path, with no query or fragment. Register it exactly,
     or pass a registered `redirectUrl`. It must be on the same origin as the page that calls `authRedirect()`:
     on another origin (`www.example.com` to `app.example.com`) nothing signs in and no `Error` comes.
  5. **The app must be a public client.** An app with a secret gets `CONFIDENTIAL_CLIENT`: an admin sets its
     `token_endpoint_auth_method` to `none`, or its type to SPA with PKCE on and no other
     `token_endpoint_auth_method`.
  6. **The scopes** are your list plus `openid`. A refresh token needs `offline` in the list; the default list has it.
  7. **The instance needs its app id** before `authRedirect()`; without one it rejects with `APP_ID_MISSING`.

  The `state` you pass to `authRedirect()` still comes back as `state` on `SignIn`, now in every app.
- Fixed: a request that the browser itself cancelled, as Firefox does when the page is left, no longer emits an
  `Error` event. This covers calls such as the settings, passkeys and invitations, but not sign-in, 2FA or a
  token refresh. The call still rejects. Timeouts, a missing network and server errors are reported as
  before. WebKit reports such a request as a missing network, so there the event can still come.
- Added: `authRedirect({ prompt: 'create' })` opens the hosted login on its sign-up page. It replaces a link to
  `/web/signup` with a return address, which no longer leads back to the app: link to a page of your app that
  calls it.
- Added: `hostedSession: true`, only for the login page that the Passflow server itself serves. The
  session is an HttpOnly cookie and the SDK holds no app tokens. `passflow.hostedSession` has the
  `state`, `refresh()` and `fetch()`; `PassflowEvent.HostedSessionChanged` reports each change, and
  `isAuthenticated()` follows the state. The page calls `hostedSession.refresh()` and
  `completeFederatedLanding()` itself. New types `HostedSession`, `HostedSessionInfo` and
  `HostedSessionState`. See [docs/hosted-session.md](docs/hosted-session.md).
- Breaking (types): `PassflowAuthorizationResponse.sign_in_method` is `string` instead of
  `'google' | 'other'`.
- Changed: `UpgradeSessionChangedError` has an optional `cause`, set only with `hostedSession: true`.
- Fixed: `TokenCacheExpired` also fires for a user who signs in after `subscribe()`. The expiry check
  started only when somebody was signed in at that moment.
- Fixed: in cookie and BFF mode a session check that finds no session (a 401, or a 2xx that does not
  confirm one) emits `SessionExpired` with reason `token_invalid` and clears the cached claims. Before,
  only `isAuthenticated()` changed. A network failure, a 429 or a 5xx emits nothing and keeps the claims.
  After a reload during an outage `getParsedTokens()` is empty until a check or a refresh succeeds.
  A BFF check that brings the claims back emits `SessionRestored` with the `id` from the stored ID
  token. A BFF should return the user's id as `sub` from `statusUrl` (optional): another user than
  the stored ID token's ends the session. See [docs/token-refresh.md](docs/token-refresh.md).
- Fixed: `waitForPasswordlessSignIn` keeps the PKCE verifier when a second factor is owed, and ends on a
  `form_post` answer under an OIDC parent. Before, the first failed with `PKCE_VERIFIER_MISSING` and the
  second polled until the challenge expired.
- Added: the number of digits in an emailed or texted code, 4 to 8, so a UI can size its code input;
  absent means six. `code_digits` on `TwoFactorChallengeResponse` and
  `TwoFactorRecoveryCodesByCodeStartResponse`, `codeDigits` on `UpgradeCodeSent` at step-up. The SDK
  passes `code_digits` on unchecked: accept only a whole number from 4 to 8 and treat anything else as
  six. `codeDigits` is already checked. See [docs/two-factor-codes.md](docs/two-factor-codes.md).
- Fixed: a refresh refused with `error.token.access_ended` ends the session on the first answer, in every
  mode. Before, it counted as one of the `refreshStrikes`.
- Added: cookie delivery, for an app whose tokens the server keeps in HttpOnly cookies. See
  [docs/cookie-delivery.md](docs/cookie-delivery.md) for the setup, your backend's duties and the limits.
  JSON and BFF apps send the same requests as before, except that the password-reset completion now goes
  with credentials. New types: `AppSettings.token_delivery`, `PassflowAuthorizationResponse.expires_in` and
  the `OidcErrorCode` `COOKIE_DELIVERY_NOT_SUPPORTED`. What changes for a cookie app:
  - Session calls send `X-Passflow-CSRF: 1` instead of `X-CSRF-Token`.
  - `logOut()` calls `POST /auth/logout` and rejects when that fails: no `SignOut`, nothing local cleared,
    and a repeat is safe. Before, it signed out locally whatever the server answered. Call `logOut()`, not
    `reset()`, which leaves the cookies.
  - A refresh answered `error.api.request.token.invalid` ends the session at once.
  - `error.api.origin.not.allowed` at refresh is no strike and is not retried. Its `Error` has the new
    `refresh.classification` `'setup'`; an exhaustive `switch` over it needs the new case.
  - `authRedirect()` is refused with `COOKIE_DELIVERY_NOT_SUPPORTED` on a server that sends `token_delivery`
    in the app settings. Use the app's own sign-in form, or deliver the tokens in JSON.
  - When another user signs in in another tab, the first user's tabs end with `SessionExpired` and reason
    `identity_changed`. `logOut()` in such a tab ends only that tab.
  - A tab whose session has ended sends no signed-in call: it rejects with 401 `error.api.request.token.invalid`
    until a new sign-in there. `withAuth`, `attachAuth` and `createClient` requests do the same. A plain `fetch`
    of your own still goes out, with the cookies of whoever is signed in.
  - Social and company sign-in work as before: PKCE must be on. The `url` you give the SDK can be the app's own
    host.
  - `withAuth`, `attachAuth` and `createClient` send credentials and `X-Passflow-CSRF: 1` to the page's own
    origin and the listed ones, so a backend on another origin must allow both in its CORS answers.
  - `passkeyAuthenticate` and `securityKeyAuthenticate` complete the sign-in: one `SignIn`, and
    `isAuthenticated()` is true.
- Changed: `withAuth`, `attachAuth` and `createClient` resolve a relative address against `<base href>`, as the
  browser does.
- Changed: the publish workflow puts `X.Y.Z-rc.N` on the npm dist-tag `rc` and marks its release page
  as a prerelease; `X.Y.Z` goes to `latest`.

### Version 0.55.0

Works with every Passflow server; a server that sends no `challenge_id` with a refused send gets the
same errors as before.

- Added: `PassflowSendRefusedError` (a `PassflowError` with `challenge`, `TwoFactorSendRefusalChallenge`).
  A refused code send on `requestChallenge`, `switchToAlternative` or a resend whose body carries a
  `challenge_id` now rejects typed at any status, so the sign-in can go on with another method: for
  example 400 `error.sms.number.invalid`, 402 `error.sms.credit.empty`, 403
  `error.sms.country.not_allowed`, 429 `error.sms.project.spend_cap` and `error.sms.project.daily_cap`,
  503 `error.rate_limit.unavailable`.
- Changed: with a `challenge_id`, `PassflowSmsQuotaExceededError` and `PassflowSendLimitError` keep
  their class at any status, not only 429. Before, such a refusal was a plain `PassflowError` (or, for
  another 429, the raw axios error) and its challenge was lost.

### Version 0.54.0

Works with every Passflow server; a server that does not send `totp_digits` leaves the new field unset.

- Added: `UpgradeChallenge.totpDigits`, the number of digits in a TOTP code, from `totp_digits` in the
  step-up 403 body of `/auth/session/exchange`. The server sends it when `available_factors` includes
  `totp`. A UI can use it to show one box per digit. It is unset when the body has no positive whole
  number there, and when the challenge came only from the `WWW-Authenticate` header.

### Version 0.53.0

Works with every Passflow server; a server without Castle sends no `castle` block and nothing changes.

- Added: Castle as a browser risk provider. With `attack_protection.castle` in the app settings, `signIn`
  and `signUp` call the `setRiskIdProvider` function with `{ provider: 'castle', publishableKey, operation }`
  and send its token in `X-Passflow-Castle-Token` (`CASTLE_REQUEST_TOKEN_HEADER_KEY`). Type
  `AttackProtectionSettings.castle`. See `docs/risk-provider-ids.md`.
- Check your risk id function: one that treats every provider other than `fingerprint` as Stytch (as the
  earlier docs example did) now gets the Castle call too and sends a Stytch id as the Castle token. Switch
  on `context.provider` for all three: `fingerprint`, `stytch` and `castle`.

### Version 0.52.0

Works with every Passflow server. A server that holds a tenant write answers 202 with the request;
any other server sends the usual answer.

- Added: held tenant writes are typed. The 17 writes the bank lock can hold (`passflow.tenant`'s tenant,
  group, role, member and invite-invalidation writes, `requestInviteLink` and `deleteInvitation`) resolve
  with `BankLockHoldable<their usual answer>`, and `isBankLockHeld(answer)` tells a held answer
  (`{ bank_lock_request }`, 202) from the usual one. Types `BankLockHeld` and `BankLockHoldable`. Nothing
  changes at run time: a held write already resolved with that body. See "Held writes" in
  `docs/bank-lock.md`.
- Added: `acrValues` and `maxAge` on `authRedirect()`, sent as `acr_values` and `max_age` to
  `/oidc/authorize` on apps in SDK mode, for a step-up through the hosted sign-in. New `OidcErrorCode`s:
  `STEP_UP_NEEDS_PKCE` (an app in Simple mode cannot send them) and `INVALID_MAX_AGE`.
- Documented: step-up in BFF mode, as a redirect sign-in whose landing forwards the new token pair to
  `tokenExchange.callbackUrl`; what the app's server must relay. See `docs/pkce-sign-in.md`.
- Fixed: the SDK-mode landing forwards `expires_in` to the BFF `callbackUrl`, as every other sign-in does.
- Fixed: `deleteInvitation` is typed with the answer the server sends, `{ status: 'ok' }`
  (`InvitationDeleteResponse`). The old `result` field stays, optional and deprecated: the server never
  sends it.
- Changed (types only): `invalidateInviteById` and `invalidateInviteByEmail` resolve with
  `BankLockHoldable<PassflowStatusResponse>` instead of `Record<string, never>`; the server answers
  `{ status: 'ok' }`. Only code that annotates the result as `Record<string, never>`, or assigns
  `deleteInvitation`'s result to a `PassflowSuccessResponse`, needs a change.
- Changed: the `TokenExchangeConfig` comments say that core forwards the new token pair to `callbackUrl`,
  not an authorization code.

### Version 0.51.1

Works with every Passflow server.

- Fixed: `passkeyAuthenticate` and `securityKeyAuthenticate` on an app that requires a proven email return
  the email code step (`EmailVerificationRequired` with `operation: 'sign-in'`) and keep the PKCE verifier,
  so `verifyEmailCode` finishes the sign-in. Before, `verifyEmailCode` threw on a PKCE app because the
  verifier was gone.

### Version 0.51.0

The security-key calls need Passflow server v0.159.1 or later; an older server answers them 404. The rest
works with every Passflow server.

- Added: security keys, the WebAuthn credentials a user picks after typing an email, phone or username.
  `securityKeyRegister` and `securityKeyAuthenticate` sign up and sign in with one on an app whose
  `security_keys` is `sign_in`; `getUserSecurityKeys`, `renameUserSecurityKey`, `deleteUserSecurityKey`
  and `addUserSecurityKey` manage the signed-in user's keys. Types `PassflowSecurityKeyIdentifier`,
  `PassflowSecurityKeySignInIdentifier` and the start and complete payloads. See `docs/security-keys.md`.
- Added: `AppSettings.security_keys` (`'off' | 'second_factor' | 'sign_in'`).
- Added: `AntiBotOperation` and `PassflowOperation` members `security-key.register` and
  `security-key.authenticate`; `PassflowOperation` members `security-key.list`, `security-key.rename`,
  `security-key.delete` and `security-key.add`. A `switch` that lists every member needs the new ones.
- Fixed: `addUserPasskey` sends the device id as `device`, the key the server reads, so the added passkey
  records this device.
- Fixed: `passkeyRegister` on an app that requires a proven email returns the email code step
  (`EmailVerificationRequired` with `operation: 'sign-up'`, finished with `verifyEmailCode`) instead of
  going on as if the answer held tokens.

### Version 0.50.2

Works with every Passflow server.

- Fixed: `BankLockEntry` names the values the server sends in a held request's `entry`: `app`,
  `management` or `admin`. It listed `admin_panel` and `emergency`, which the server never sends there;
  an emergency login comes in through the admin panel, so its entry is `admin`. `BankLockActorKind`
  (`requested_by.kind`) still has `admin_panel`.

### Version 0.50.1

Works with every Passflow server. Passflow server v0.161.0 or later reads `relying_party_id` on the
two-factor challenge and the alternative switch; an older server ignores it.

- Added: `relying_party_id` on `TwoFactorChallengeRequest` and `TwoFactorAlternativeRequest`.
  `passflow.twoFactor.requestChallenge` and `switchToAlternative` send it when it is set, for a passkey
  second factor on an app whose relying party is not the page's origin. Pass the value you pass to
  `passkeyAuthenticate`. Without it the server uses the request's Origin and the requests are unchanged.
  A relying party the app does not have is refused with 400: the call rejects with a `PassflowError`
  whose `id` is `error.passkey.rp.not.allowed.for.app`.
- Changed: errors the SDK passes on no longer carry the request body.

### Version 0.50.0

The bank-lock calls need Passflow server v0.159.0 or later; an older server answers them 404. The rest
works with every Passflow server.

- Added: `passflow.bankLock` for a tenant's bank lock: `listRequests`, `getRequest`, `cancelRequest`,
  `startSign` / `finishSign` / `sign` (a security-key signature of a held request), `veto`, and the user's
  own bank-lock keys: `listKeys`, `addKey`, `deleteKey`. Types `BankLockRequest`, `BankLockKey` and the list
  and start answers. See `docs/bank-lock.md`.
- Added: `PassflowBankLockStepUpRequiredError` with `challenge` (`acrValues` '2'; `maxAge` 600 on a key
  add), for the veto's 401 and the key add's 403 `error.banklock.key.step_up_required`.
- Fixed: an error answer whose body is not a Passflow error rejects with `PassflowError`
  `error.http.<status>` instead of a `TypeError`.

### Version 0.49.4

Works with every Passflow server.

- Types: `signUp` takes a user with a username and a password alone. `PassflowUserPayload` now needs at
  least one of `email`, `phone_number` or `username`; before, it needed an email or a phone number.

### Version 0.49.3

Works with every Passflow server. On a PKCE app the join's tokens come from the code exchange; from
Passflow server v0.156.0 that exchange continues the session, and on an older server it starts a new
one (new `sid`).

- Fixed: `joinInvitation` works on apps with PKCE on. It sends `code_challenge`, exchanges the code the
  join answers with, and saves the tokens like a sign-in. Apps with PKCE off send the same request as
  before.
- Fixed: when a join answers with an emailed code, the proof key is kept, so `verifyEmailCode` finishes
  the join on a PKCE app.
- Types: `PassflowEmailVerificationOperation` gains `'join-invitation'`, the operation of an
  `EmailVerificationRequired` event from `joinInvitation`. An exhaustive `switch` over that type stops
  compiling until it handles the new member.

### Version 0.49.2

Works with every Passflow server.

- Types: `PassflowGroup.default` is now optional (`default?: boolean`). The server leaves it out when the
  group is not the tenant's default group. Code that reads it should treat a missing value as `false`;
  `TenantUserMembership` already does.

### Version 0.49.1

Works with every Passflow server.

- Fixed: `passflow.tenant.getTenantUserMembership()` threw `users_in_groups?.forEach is not a function`
  for every tenant with members. The server sends `users_in_groups` as an object that maps a group id to
  that group's members, and the SDK read it as an array.
- Types: `PassflowTenantResponse.users_in_groups` is now `Record<string, PassflowUserWithRoles[]>`.
  `PassflowUserWithRoles` now describes what the server sends for one member: the user's profile fields
  (`id`, `username`, `email`, `phone`, names, `picture`, `email_verified`, `phone_verified`), `roles`
  (role id → role name) and `joined_via`. Its old fields (`user_id`, `phone_number`, `group_id`,
  `role_id`, `tenant_id`) never came from the server. `PassflowUserInGroup` is deprecated: the server
  never sends that shape.
- Breaking for types only: `PassflowUserWithRoles` and `PassflowTenantResponse.users_in_groups` change
  shape, so code typed against the old fields (`users_in_groups[i].user`, `.group_id`, `user_id`,
  `phone_number`) stops compiling. Such code never matched a server response; read the group-id map
  instead, e.g. `Object.entries(details.users_in_groups ?? {})`.
- Changed: in `TenantUserMembership`, `User.name` is the display name: the preferred username, else the
  given and family name, else the nickname, else the username, else `null`. The server sends no `name`
  field. An empty email or phone is `null`. The rest of the return shape is unchanged.

### Version 0.49.0

Emailed and texted codes at step-up need Passflow server src/v0.114.0 or later, which sends them
from `POST /auth/upgrade/start` (and `POST /auth/session/upgrade/start` for the hosted session). An
older server refuses the send; the SDK then drops that factor for the step-up and offers the others.
From src/v0.115.0 up to src/v0.153.2, a start while the code is live answers with that code again
and sends nothing, so `resend` reports `resent: false` until that code is spent or expired. From
src/v0.154.0 on, the server honours `resend: true` for codes and sends a new code.

- Added: step-up offers emailed and texted codes (`email_otp`, `sms_otp`). `DEFAULT_UPGRADE_FACTORS`
  is now TOTP, passkey, emailed code, texted code, recovery codes; the server's `available_factors`
  order still wins. New exports `emailOtpFactor` and `smsOtpFactor`.
- Added: the code is asked for when the user picks the factor (`onFactorSelected`), not after the
  answer. `UpgradePromptRequest` gains `resend(factor)` (asks with `resend: true`, resolves with
  `UpgradeCodeSent`), an `onCodeSent` slot (called on every answer) and `codeSent` (set on a
  re-opened prompt). New type `UpgradeCodeSent`: `{ factor, codeSentTo?, expiresAt, resent }`;
  `resent` is false when the server answered with the live code again. A prompt left open after its
  step-up ended sends nothing.
- Added: `UpgradeStartPayload.resend` and a second `options` argument to `UpgradeTransport.prepare`.
- A wrong code re-opens the prompt on the same challenge, with no new code. A spent or expired code
  (`error.upgrade.challenge_invalid`) gets one new code before the prompt re-opens; a refused new
  code ends the step-up with its own error. A refused resend keeps the code held before. A prompt
  that ignores the new fields still works: its first answer asks for the code. See
  [docs/two-factor-codes.md](docs/two-factor-codes.md#codes-at-step-up).
- Docs: `PassflowSessionDevice.last_seen` is the device's last request, shared by every session of
  that device, not the session's own.

### Version 0.48.1

Works with every Passflow server.

- Fixed: `googleNativeAvailable()` answered `false`, and `googleNativeSignIn` failed with
  `'unsupported'`, in a Chrome where an extension (a password manager, for example) wraps
  `navigator.credentials.get`. The SDK no longer calls `get` to find out whether FedCM is there.
  It now reads `IdentityCredential`, whether `navigator.credentials.get` exists, and the Chromium
  version (132 or later, from `navigator.userAgentData` or the user agent string). Other browsers
  stay unsupported. A browser that passes the check but refuses the request still fails at
  sign-in with `NativeSignInError`.

### Version 0.48.0

Works with every Passflow server. The server sends `attack_protection.challenge` from
https://github.com/usepassflow/passflow/pull/693 on; a server that does not send it keeps the
previous behaviour.

- Changed: when `GET /app/settings` carries `"attack_protection": { "challenge": true }`,
  `federatedAuthWithPopup` and `federatedAuthWithRedirect` start with a POST, as on a `human_only`
  app, instead of navigating to the GET start. A forced challenge on that start now reaches
  `setAntiBotTokenProvider` (or the built-in check) and the start is sent once more. Enterprise
  sign-in through these flows (`conn_<connection_id>`) and `enterpriseStart()` behave the same.
  A missing field, or any value but `true`, keeps the navigation on a bot-friendly app.
- Added: `AttackProtectionSettings.challenge?: boolean`. The provider id code ignores it: a block
  with only `challenge` sends no `X-Passflow-Fingerprint-Event` / `X-Passflow-Stytch-Telemetry`
  and logs no warning.

### Version 0.47.0

Needs a Passflow server that serves `POST /auth/federated/native/start/{provider}`,
`POST /auth/federated/native/complete/{provider}` and the `google` block of `GET /app/settings`.
Against an older server `googleNativeAvailable()` answers `false` and nothing else changes.

- Added: `passflow.googleNativeSignIn(payload, options?)` signs in with Google through the
  browser's own account picker (FedCM, `navigator.credentials.get`), without leaving the page.
  `payload.mode` is `'active'` (a click) or `'passive'` (offered when the page opens); the picker
  is always shown (`mediation: 'required'`). It returns the shapes every sign-in returns: tokens,
  a pending second factor (`tfa_token`), the email-code step, or under an OIDC parent the
  `redirect_url` / `form_post` answer with `sign_in_method`. It rejects with `NativeSignInError`
  (`reason`: `'unsupported'`, `'provider'` or `'dismissed'`) when Google returned no token, and
  emits no `Error` event for it. `payload.signal` cancels the call until Google returns the ID
  token (it then rejects with the signal's reason and sends nothing more); `payload.onToken` is
  called once when the token is in hand, after which the call runs to the server's answer.
  A passive call must never fall back to `federatedAuthWithRedirect`: during the browser's
  cool-down after a dismissed prompt it fails with `'unsupported'`, and a fallback would redirect
  the page as it loads. Fall back only after a click (`'active'`).
- Added: `passflow.googleNativeAvailable()`: whether this browser has FedCM with `mode` and
  `params`, the app's settings carry a `google` block, and the app does not deliver tokens as
  cookies to a page on another origin than the Passflow server.
- Added: `PlatformAdapter.identityCredentials?` (types `IdentityCredentialSupport`,
  `IdentityCredentialRequest`); `WebAdapter` sets it after a one-time capability check on first
  read. `AppSettings.google` (`AppSettingsGoogle`), `PassflowAuthorizationResponse.form_post` and
  `sign_in_method`, operation id `'federated.native'`.
- Added: the `SignIn` event of a federated redirect landing carries `provider`, the provider the
  redirect was started with. `enterpriseStart` emits `SignInStart` before its request.
- The native start is anti-bot covered as `federated.start` (see [docs/anti-bot.md](docs/anti-bot.md)).

### Version 0.46.0

- Added: `passflow.removeTrustedDevicePush(deviceId)` (`DELETE /v2/user/2fa/trusted-devices/{id}/push`)
  turns off sign-in approvals (push) on one of the user's trusted devices. The device stays trusted
  and keeps its device key; only its push approval goes. Rejects with `PassflowError` 404
  (`error.not.found`) when the user has no such device. Errors report operation
  `'2fa.trusted-devices.push.remove'`. Also on `passflow.twoFactor` as `removeTrustedDevicePush`.
  Needs Passflow server v0.138.0 or later.

### Version 0.45.0

- Added: support for the server's attack protection.
  - Forced challenge: when a covered sign-in call is answered 403 `error.api.anti_bot.required` or
    `error.api.anti_bot.failed` with an `anti_bot` body, the SDK produces a value for the check the body
    names (the built-in proof of work, or a token from `setAntiBotTokenProvider`) and sends the call once
    more. This happens on any bot mode, a `bot_friendly` app included. A second refusal rejects with the new
    `PassflowAntiBotChallengeError` (a `PassflowError`; `.antiBot` holds the body's `anti_bot`). The token
    provider's context now also carries `provider` and `siteKey`, so the right widget can be rendered.
  - Provider ids: `passflow.setRiskIdProvider(fn)` gives the Fingerprint `event_id` and the Stytch
    telemetry id for the providers an app has on (`attack_protection` in `GET /app/settings`, typed as
    `AppSettings.attack_protection`). They are sent fresh on every `signIn` and `signUp` request as
    `X-Passflow-Fingerprint-Event` and `X-Passflow-Stytch-Telemetry`. Without a function, or when it fails,
    no header is sent, a warning is logged and the sign-in goes on. The SDK loads no vendor script. See
    `docs/risk-provider-ids.md`.
  - A federated PKCE sign-in that lands with `#tfa_token` instead of a code (redirect or popup) keeps its
    verifier for the second factor, so the code the second factor answers with is exchanged and tokens are
    issued.
  - `SIGN_IN_REFUSED_ERROR_ID` (`error.api.sign_in.refused`) is exported; that answer is a plain
    `PassflowError`.

### Version 0.44.0

- Added: warns once in the console when a tenant call runs on a token without tenant membership
  (no `passflow_tm` claim). `passflow.tenant.createTenant`, `getTenantDetails`,
  `getTenantUserMembership` and `getUserTenantMembership` (and `passflow.createTenant`) check the
  stored access token; without the claim, the sign-in did not ask for the tenant scope. The
  warning says to add `'access:tenant:all'` to the app's scopes (for example `PassflowProvider`
  `scopes`) and sign in again, because a refresh keeps the old scopes. Once per `Passflow`
  instance; return values, errors and default scopes are unchanged. Token parsing, sign-in,
  refresh and other tenant-service calls stay silent, and BFF and cookie modes, which keep no
  access token in storage, never warn. `TenantService` takes an optional fourth constructor
  argument, `readStoredAccessToken`.

### Version 0.43.1

- Fixed: `TwoFactorTrustedDevice` now describes every field of `GET /v2/user/2fa/trusted-devices`:
  `trusted` (the device holds a grant that stands in for the second factor), `device_key`
  (`TwoFactorTrustedDeviceKey`: `key_storage`, `enrolled_at`, `last_proof_at`) and `push_approval`
  (`TwoFactorTrustedDevicePush`: `registered_at`). `expires_at` is now optional: the server leaves
  it out on a device without a grant, one that only holds a device key or a push approval.
- Fixed: `TwoFactorSetupMagicLinkSession.reset` is `boolean`, not `boolean | undefined`; the SDK
  always sets it.

### Version 0.43.0

- Added: `passflow.devicePushProof(use, jti)` signs a push-approval device proof (`push_enrol`,
  `push_info`, `push_approve`, `push_deny`) with the browser's enrolled device key and the next
  counter value, the one key and counter that sign-in and refresh proofs use. It resolves
  `undefined` with `deviceKey` off, in BFF mode, without IndexedDB or WebCrypto, or without an
  enrolled key. `pushChallengeOf(challengeId, number?)` computes the `jti` the server expects for
  `push_info`, `push_deny` and `push_approve`. New type `DevicePushProofUse`; `DeviceProofUse` now
  includes the four push uses. See [docs/device-key.md](docs/device-key.md).
- Added: `passflow.twoFactor.pushStatus(challengeId)` (`POST /v2/auth/2fa/push/status`) reads the
  state of a sign-in's push approval: `{ status: 'pending', expires_in_seconds }` or
  `{ status: 'approved' }`. A denied, expired or unconfigured push rejects with `PassflowError`
  (`error.2fa.push.denied`, `error.2fa.push.expired`, `error.2fa.push.not_configured`) and one
  `Error` with operation `2fa.push.status`.
- Added: `TwoFactorChallengeResponse` carries `number_match` and `expires_in_seconds` on push
  challenges.
- Added: `twoFactor.verifyV2({ challenge_id, method: 'push_webpush' })` finishes an approved push
  sign-in. It sends no `response` key.
- Changed: `TwoFactorVerifyRequestV2` is now a union type, so a push completion needs no
  `response` while every other method still must send one. Existing calls compile unchanged, but
  `interface X extends TwoFactorVerifyRequestV2` no longer compiles; use an intersection
  (`type X = TwoFactorVerifyRequestV2 & { … }`) instead.

### Version 0.42.1

- Fixed: after a hosted sign-in through a SAML connection with SP-initiated logout,
  `logOut({ followSamlLogout: true })` now goes to the identity provider's logout address instead
  of `/oidc/end_session`, so the identity provider ends its session too. Before, `POST /user/logout`
  had already ended the session, so `/oidc/end_session` sent no LogoutRequest and the identity
  provider's session stayed alive. Without the option, or when the answer has no
  `saml_logout_url`, a hosted sign-in still goes to `/oidc/end_session`.
- Fixed: after a hosted sign-in the `POST /user/logout` body carries `post_logout_redirect_uri`
  even without the option: `postLogoutRedirectUri`, else the address the hosted sign-in landed on.
  It is the same address the `/oidc/end_session` visit uses, so the identity provider's logout
  returns the browser to the app instead of Passflow's signed-out page. A sign-in made in the app
  itself sends the same body as before.

### Version 0.42.0

- Added: `deviceKey: true` in the `Passflow` config binds sessions to this browser. The SDK keeps a
  non-extractable ES256 key in IndexedDB (declared `software`), enrols it with
  `POST /user/device/key` after a sign-in that completed a second factor (or when the app calls
  `enrolDeviceKey()` after a step-up), and then sends `X-Passflow-Device-Proof` on password and
  passkey sign-in and on every `/auth/refresh` attempt, with a counter that only rises. With the
  option, `/auth/refresh` also goes with credentials, so a browser that registered DBSC sends its
  cookie. Any `error.device.*` answer at refresh (for example `error.device.key.reused`) deletes the
  key and tokens and ends the session: `SessionExpired` plus one `Error` carrying the id (after a
  step-up commit, at the next refresh). Token
  answers carry `refresh_challenge`. Off by default, and ignored in BFF mode; without it the SDK
  sends exactly what it sent before. Needs Passflow server v0.137.0 or later. See
  [docs/device-key.md](docs/device-key.md).

### Version 0.41.0

- Added: `logOut({ postLogoutRedirectUri })` also sends the address as `post_logout_redirect_uri`
  in the `POST /user/logout` body; without the option the body is unchanged. When the answer
  carries `saml_logout_url`, the server sends the browser back there after the identity provider's
  single logout instead of Passflow's signed-out page. The server checks it as `/oidc/end_session`
  does and ignores an address that is not a registered redirect URL. Its use for the hosted
  `/oidc/end_session` visit is unchanged. Needs Passflow server v0.137.1 or later; older servers
  ignore it.

### Version 0.40.0

- Added: `login_hint` on `PassflowFederatedAuthPayload`, the email the user typed. The federated
  start sends it, in the GET query or the POST body, for a `conn_<connection_id>` provider only;
  PKCE and the landing are unchanged. It needs Passflow server v0.136.9 or later; an older server
  ignores it.
- Added: `logOut()` resolves with `{ samlLogoutUrl }` when the logout answer carries
  `saml_logout_url` (a SAML connection with SP-initiated logout), after the local session is
  cleared; `{}` otherwise. `logOut({ followSamlLogout: true })` also navigates there. Without the
  option nothing new navigates. `PassflowLogoutResponse.saml_logout_url` and `LogOutResult` are
  new types. See [docs/sso.md](docs/sso.md#single-logout-saml).

### Version 0.39.4

- Changed: a sign-in that lands with `#tfa_token=` also removes `user_state` from the address bar,
  as the token and federated landings do. Nothing reads it after that landing: `verifyTwoFactor`
  uses the adopted token. The landing now re-serialises the query through `URLSearchParams`, as the
  other landings do: a bare `flag` becomes `flag=`, and `%20` becomes `+`.

### Version 0.39.3

- Changed: a sign-in that lands with tokens in the URL also removes `user_state` from the address
  bar, as the federated landing already did. An app that read `user_state` from the URL after
  `handleTokensRedirect()` no longer finds it there.
- Docs: after `confirmTwoFactorEnrollment`, `verifyTwoFactor` takes the next authenticator code; the
  server accepts each code only once.

### Version 0.39.2

- Added: `challenge` on `PassflowSmsQuotaExceededError` and `PassflowSendLimitError`
  (`TwoFactorSendRefusalChallenge`: `challenge_id`, `suggested_method`, `alternative_methods`) when
  the refused send's 429 body carries a `challenge_id`, so the sign-in can go on with another
  method. Undefined otherwise.

### Version 0.39.1

- Changed: errors the SDK passes on carry no request data. A rejected `AxiosError` that reaches the
  caller, or the `Error` event as `originalError`, keeps its url, method, status and answer; its
  `config` has no `data` and no headers, and `request` is `undefined`. A credential in the request
  path is replaced by a placeholder in the error's url and in `PassflowError.location`
  (`/auth/2fa-setup/:token`, `/cli/auth/status/:sessionId`).
- Docs: `PassflowSendLimitError` on `updateProfile` can also come from the proof check.

### Version 0.39.0

- Added: emailed and texted second-factor codes (`email_otp`, `sms_otp`). `resend` on
  `TwoFactorChallengeRequest` and `TwoFactorAlternativeRequest` sends a new code (new
  `challenge_id`, the previous code stops working); without it a live code is answered again and
  nothing is sent. `expires_in_minutes` on `TwoFactorChallengeResponse`, next to `code_sent_to`.
  `verify_address` on `TwoFactorEnrollmentResponse`. See
  [docs/two-factor-codes.md](docs/two-factor-codes.md).
- Added: `PassflowSmsQuotaExceededError` (429 `error.2fa.sms.quota.exceeded`) and
  `PassflowSendLimitError` (429 `error.2fa.rate_limit_exceeded`, with `retryAfter` in seconds) on
  the calls that send a code, with the ids exported as `TWO_FACTOR_SMS_QUOTA_EXCEEDED_ERROR_ID` and
  `TWO_FACTOR_SEND_LIMIT_ERROR_ID`.
- Added: recovery codes for a user whose factor is an emailed or texted code:
  `passflow.twoFactor.startRecoveryCodesByCode(via)` and
  `passflow.twoFactor.completeRecoveryCodesByCode(setupId, code)`. Below level 2 they reject with
  `PassflowRecoveryCodesStepUpRequiredError` (403 `error.2fa.recovery_codes.step_up_required`,
  `RECOVERY_CODES_STEP_UP_REQUIRED_ERROR_ID`), whose `challenge` holds the level to step up to.
- Added: `requestAddressChangeProof(method)` and `updateProfile(patch, proof?)` (`PATCH
  /user/profile`), the `AddressChangeProof` and `PassflowProfileUpdate` types, and
  `PassflowAddressChangeProofRequiredError` (403 `error.user.address.change.proof.required`,
  `ADDRESS_CHANGE_PROOF_REQUIRED_ERROR_ID`).
- Added: `getRegisteredMethods(query?)` takes an optional `{ purpose, required_acr, max_age }`
  query, and `RegisteredTwoFactorMethod` carries `reaches_acr_max`, `requires_prepare`,
  `code_sent_to_hint` and `recommended`.
- Added: the `Error` operations `2fa.recovery-codes.start`, `2fa.recovery-codes.complete`,
  `profile.update` and `profile.address-proof`.
- Changed: `requestChallenge` and `switchToAlternative` reject a 429 `error.2fa.sms.quota.exceeded`
  or `error.2fa.rate_limit_exceeded` with the typed errors above instead of the raw axios error.
  Other 429s on them, and every 429 on any other call, are unchanged. Code that caught these two
  429s as an `AxiosError` (`error.response.status === 429`) now gets a `PassflowError` subclass:
  read `error.status` and `error.id` instead. This holds for TOTP challenges too.
- These need Passflow server v0.114.0 or later.

### Version 0.38.0

- Added: `getDeviceId()` returns the id that identifies this browser or device to Passflow, the
  same value the SDK sends with every request. It is read from storage, and minted and stored on
  first use.

### Version 0.37.1

- Changed: a step-up commit answered 401 with `error.grant.predates_credential_reset`,
  `error.token.access_ended` or `error.user.not_found` marks the session invalid, as
  `error.api.request.token.invalid` already did. In cookie mode `isAuthenticated()` then answers
  `false`. In JSON mode the mark is not read: the tokens stay and no `SignOut` is raised until the
  next refresh fails.
- Changed: `setPreferredTwoFactorMethod(method)` and `passflow.twoFactor.setPreferredMethod(method)`
  are typed to answer the method, without `null`. The server always answers the method it stored.
- Docs: `suggested_method` from `switchToAlternative` is worked out again at the switch and can
  differ from the first challenge's.

### Version 0.37.0

- Added: the preferred second factor. `getPreferredTwoFactorMethod()` answers the method the
  signed-in user prefers on this app, or `null`; `setPreferredTwoFactorMethod(method)` stores one
  and answers it; `clearPreferredTwoFactorMethod()` removes it. The same calls are on
  `passflow.twoFactor` as `getPreferredMethod()`, `setPreferredMethod(method)` and
  `clearPreferredMethod()`. Their `Error` reports carry the operations
  `2fa.preferred-method.read`, `2fa.preferred-method.set` and `2fa.preferred-method.clear`.
- Added: `suggested_method` and `account_hint` on `TwoFactorChallengeResponse`, and `account_hint`
  on `TwoFactorEnrollmentResponse`.
- Added: `preferred` on `RegisteredTwoFactorMethod`, so `getRegisteredMethods()` marks the
  preferred method.
- Added: `reset` on the answer of `validateTwoFactorSetupMagicLink`, on the session from
  `getMagicLinkSession()` and on the `TwoFactorSetupMagicLinkValidated` payload. It is `true` for a
  link an administrator sent to replace an enrolled authenticator, otherwise `false`.
- Changed on the server: a code check for a user with no second factor answers 400
  `error.2fa.not_enabled` (it was 401). `verifyTwoFactor` and `useTwoFactorRecoveryCode` reject
  with it, and the session and the pending sign-in are kept.
- These fields and calls need Passflow server v0.84.1 or later. An older server leaves the fields
  out, and the preferred-method calls reject with its 404.

### Version 0.36.1

- Added: `AppSettings.connections` (type `AppSettingsConnection`, `{ id, name, provider }`), the
  enabled, verified enterprise connections a sign-in button may offer, as `GET /app/settings`
  answers them; absent when the server has no connection storage. Pass `` `conn_${id}` `` as the
  provider to `federatedAuthWithRedirect` / `federatedAuthWithPopup`.

### Version 0.36.0

- Added: enterprise SSO. `enterpriseResolve(email)` answers which enterprise (OIDC or SAML)
  connections the app offers for the email's domain, as `{ available, connections }`, each
  connection with `connection_id`, `display_name` and `protocol`. `enterpriseStart(payload)` starts
  a sign-in through a connection, given its `connection_id` or an email, with a POST that answers
  `{ auth_url }` and carries the anti-bot header on a `human_only` app.
  `createEnterpriseAuthUrl(payload)` builds the same start as a GET address for a plain link.
  Needs Passflow server v0.79.0 or later. See [docs/sso.md](docs/sso.md).
- Added: `federatedAuthWithRedirect` and `federatedAuthWithPopup` take `conn_<connection_id>` as
  the provider, so a "Sign in with SSO" button keeps PKCE and the landing exchange.
- Added: the refusal ids `ENTERPRISE_CONNECTION_AMBIGUOUS_ERROR_ID`,
  `ENTERPRISE_NO_CONNECTION_ERROR_ID`, `ENTERPRISE_EMAIL_INVALID_ERROR_ID` and
  `ENTERPRISE_START_INPUT_ERROR_ID`, matched on `PassflowError.id`. A 429 rejects with the raw HTTP
  error, as for every other POST.

### Version 0.35.3

- Fixed: in cookie and BFF mode a call answered 401 refreshes the session once and is sent once
  more, so an expired access cookie with a good refresh cookie no longer fails the call or marks
  the session invalid. Calls answered 401 together share one refresh. When the refresh fails, the
  session has ended, or the second send is also answered 401, the call rejects with the 401 and
  the session is marked invalid, as before. `/auth/refresh`, logout, the sign-in calls, the hosted
  session's calls, calls made with their own bearer and step-up 401s are not sent again. This
  needs a Passflow server that answers 401 for a missing or expired access token.
- Fixed: after the first cookie-mode sign-in on a page, API calls carry `withCredentials` and the
  `X-CSRF-Token` header at once. Each API client kept the delivery mode it read when it was built,
  so those calls went out without them until the next page load.
- Fixed: `setAppId()` reloads the in-memory token cache, so `getCachedTokens()` returns what is
  stored for the new app and no longer the previous app's tokens.
- Fixed: a token refresh, step-up commit or page-load session check still unanswered when
  `setAppId()` switches from one app id to another no longer applies its answer to the new app,
  and `setAppId()` then checks the new app's cookie or BFF session itself. A step-up commit
  answered after the switch rejects with `UpgradeCommitInterruptedError` (`superseded`).
  `setAppId()` with the app id the instance already has changes nothing, and the first app id
  given to an instance built without one keeps what is on its way.
- Fixed: a sign-in answer whose tokens were issued for another app than the current app id is
  refused with an error and stores nothing.

### Version 0.35.2

- Fixed: the cookie and BFF session is stored per app. The session state, delivery mode, CSRF token
  and cookie-mode ID token are kept under `passflow_session_state:<appId>`,
  `passflow_delivery_mode:<appId>`, `passflow_csrf_token:<appId>` and `passflow_id_token:<appId>`,
  so two apps on one origin no longer change each other's session: one app's sign-in, sign-out or
  delivery mode leaves the other's alone. With no app id the keys are unchanged. Values stored by
  an earlier version under the plain keys are not read once an app id is set. After updating, users
  of an app that sets an app id and uses cookie or BFF delivery sign in once again. `setAppId()`
  reads the delivery mode and session state of the new app.
- Fixed: in cookie mode the session check on load (`GET /user/me`) takes a 2xx answer that holds the
  user (an object with an `id`) as a valid session and passes that user to `SessionRestored`. It
  looked for a `valid` field the server does not send, so every load marked a good session invalid
  and `isAuthenticated()` returned false. A 2xx with any other body, a 401, any other error or a
  network failure marks the session invalid. `PassflowSessionValidationResponse` is replaced by
  `PassflowSessionUser`, the user object.

### Version 0.35.1

- Fixed: a federated start that answers with an `auth_url` (a `human_only` app, or the `agentTool`
  option) is followed only when the address is `http` or `https`. Any other address fails the start
  with an `Error` whose operation is `federated.redirect` or `federated.popup`, and a pending popup
  is closed.

### Version 0.35.0

- Fixed: a session with an access token and no refresh token stays signed in when the page becomes
  visible again and when another tab signs the same user in. It ends when its access token is gone
  from storage, when the user signs out, or when another user signs in.
- Changed: a new session (a sign-in, tokens in the URL, `setTokens()`) replaces the stored one. A
  call to `setTokens()` with only a new access token drops the stored refresh token, ID token and
  scopes. Pass every token you want to keep; read the current ones with `getTokens()` or
  `getCachedTokens()`.
- A tab that holds a refresh token gets `SignOut` with origin `other-tab` after 2 s when another tab
  replaces the session with one that has no refresh token.
- `getTokens(true)` and `session({ doRefresh: true })` resolve `undefined` for an expired access
  token with no refresh token, so `expiredSession` is called.

### Version 0.34.0

- App settings carry `bot_mode` and `anti_bot`. On a `human_only` app the SDK adds
  `X-Passflow-Anti-Bot` to the covered sign-in calls: login, register, passwordless start, passkey
  register and authenticate start, password reset send and federated start. The value is a built-in
  proof of work, solved in `dist/anti-bot-worker.js` (`antiBotWorkerUrl`) or on the main thread, or
  a token from `setAntiBotTokenProvider()`. A `bot_friendly` app, or an unknown bot mode, sends the
  same requests as before. See [docs/anti-bot.md](docs/anti-bot.md).
- `antiBotToken()` gives the header value for calls the SDK does not make itself. The per-call
  `agentTool` option sends `X-Passflow-Agent-Tool: 1`. New events: `anti-bot:solving` and
  `anti-bot:solved`.
- A challenge whose `max` is above 5,000,000 is refused, and a solve still running after 60 s is
  stopped. Both reject with `error.anti_bot.solve_failed`.
- Fixed: `federatedAuthWithPopup` opens the popup inside the click, before any request, and fills in
  the address afterwards, so a slow settings read no longer gets the popup blocked.

### Version 0.33.0

- `listSessions()` lists the signed-in user's sessions; the caller's own has `current: true`.
  `revokeSession(sessionId)` ends one; ending the session this instance is signed in with signs out
  like `logOut()`. `signOutOtherSessions()` ends every other session and resolves to `{ revoked }`.
- New types: `PassflowUserSession`, `PassflowSessionDevice`, `PassflowUserSessionList` and
  `PassflowRevokeOtherSessionsResponse`. Errors carry the operation `session.list`,
  `session.revoke` or `session.revoke-others`.

### Version 0.32.1

- Fixed: `new Passflow()` no longer reads or creates the device id in constructors; the first
  request does. Constructing the SDK during a server render no longer calls `crypto.randomUUID()`.
- Fixed: the device id, scopes, invitation token and previous redirect URL keys honour
  `keyStoragePrefix`. A value stored under the old unprefixed key is still used, and moved to the
  prefixed key on first read. With no prefix nothing changes.
- Fixed: with storage that keeps nothing, one `Passflow` instance sends one device id instead of a
  new one per request. An empty stored scope list is kept as empty.

### Version 0.32.0

- `passflow.withAuth(fetch, { origins })`, `passflow.attachAuth(axios, { origins })` and
  `passflow.createClient(config, { origins })` add `Authorization: Bearer <access token>` to a request
  for the page's own origin or a listed origin when the request has no `Authorization` header,
  refreshing an expired token first. Other origins get no token. Before, they only handled step-up,
  so a request without the header now carries one. See
  [Calling your API with the access token](#calling-your-api-with-the-access-token).
- `WithAuthOptions` is exported.

### Version 0.31.0

Matches the SDK to the server's real two-factor, step-up and sign-out answers.

**Breaking:**
- `getTwoFactorEnrollment()` returns `{ enrollment, totp_digits?, totp_period? }`, not the bare string.
- 2FA types follow the server: status has no `policy`; confirm is `{ enabled, recovery_codes? }`,
  disable `{ disabled }`, regenerate `{ recovery_codes }`; `remaining_recovery_codes` is optional;
  `requires_2fa` and `device_trusted` are gone (a `tfa_token` marks a pending second factor).
  `getAvailableMethods()` and `getRegisteredMethods()` return the arrays, not the server's wrapper.
- `TwoFactorDeviceTrusted` is no longer emitted (`@deprecated`): device trust is a server cookie.
- A sign-up that signs the user in emits `Register` and then `SignIn`; `verifyV2` emits `SignIn`
  after `TwoFactorVerified` when it completes a sign-in.
- After a hosted sign-in (`authRedirect()`), `logOut()` also ends the hosted login's session: after
  the local sign-out it navigates to `/oidc/end_session` with `id_token_hint` and
  `post_logout_redirect_uri` (default: where the sign-in landed; `logOut({ postLogoutRedirectUri })`
  overrides it, and it must match a registered redirect URL). Code after `await logOut()` may not run.
- Stored tokens whose `aud` does not name this instance's app id no longer count as a session, and
  this app's sign-out leaves another app's stored session in place.
- `session({ createSession, expiredSession })` now runs for every completed sign-in, including
  `signIn`, `signUp`, `passkeyRegister` and v2 verify.
- Step-up offers exactly the factors in the server's `available_factors`, in its order
  (`UpgradeChallenge.availableFactors?`); without the field it suggests TOTP before passkey.
- A 429 on a step-up round is `UpgradeTransportError` kind `rate_limited` (it was `fatal`), with the
  server's message and `retryAfter` from `Retry-After`; the surfaces settle it as exhausted.
- Response types that strict TypeScript code reads now say what the server may leave out. Handle
  `undefined` for these, and stop checking `success` where it is gone:
  - `AppSettings`: `secret`, `active`, `redirect_urls`, `origins`, `defaults`,
    `custom_sms_messages`, `invite_only_registration`, `create_tenant_on_registration` and
    `debug_otp_code_allowed` are optional.
  - `TwoFactorVerifyResponseV2.success` is removed (a v2 verify that returns tokens succeeded).
  - `success` on `TwoFactorVerifyResponse` and `TwoFactorRecoveryResponse` is optional.
  - `RegisteredTwoFactorMethod.id`, `.name` and `.created_at`, and
    `TwoFactorChallengeResponse.alternative_methods`, are optional.
  - The `TwoFactorRecoveryUsed` event payload's `remainingCodes` is optional.

**New:**
- `UpgradeSignInRequiredError` (`upgrade_sign_in_required`) and `isUpgradeSignInRequired(res)`: the
  step-up 403's `sign_in_required: true` (`prompt=login`, `max_age=0`, an expired `max_age` with no
  factor to meet it; from older servers, an empty `available_factors`) means no step-up can meet it
  and the user must sign in again. No prompt opens; an open prompt is
  closed through the new optional `onClosed`. An empty list with `sign_in_required: false` is
  `UpgradeUnsatisfiableError`: no factor of this account reaches the level.
- `passflow.hostedUpgrade` refuses to re-prove a requirement it proved in the last 10 seconds (or
  within its `max_age`, if shorter) with `UpgradeInsufficientError`, so a refused proof cannot loop.
  A sign-in or sign-out clears it. Keep every elevation window at 10 seconds or more (see Known
  limits).
- `PassflowPasswordChangeRequiredError` and `PASSWORD_CHANGE_REQUIRED_ERROR_ID` for a 403
  `error.api.password.change.required`.
- `device_trust_available?` on the v2 challenge and the enrolment answer; `redirect_url?` and
  `form_post?` on the v1 and v2 verify answers for a sign-in with an OIDC parent.

**Fixed:**
- The TOTP digit count is read from enrolment and the v2 challenge too, so an 8-digit enrolment works
  on a fresh sign-in; the count resets with each new second-factor step.
- `verifyV2` completes the sign-in (it waited for a `success` field the server never sends).
- Recovery codes are checked only for their form; the server decides.
- `PassflowError.name` is `'PassflowError'`.

**Known limits:**
- The `hostedUpgrade` memory assumes the app's elevation window (`auth_assurance.elevation_max_age`)
  is at least 10 seconds. Servers before src/v0.50.0 accept any window, so the 10 s minimum does not
  apply on them. src/v0.50.0 (not yet released) refuses new windows under 10 seconds but keeps a
  shorter one already stored. With a window under
  10 seconds, a re-challenge for the same requirement within 10 seconds of the proof is refused with
  `UpgradeInsufficientError`, costing the user one extra sign-in. Keep every window at 10 seconds or
  more, and re-save any shorter one.
- A stale session (`max_age` expired) asked for a level none of the account's factors reaches gets
  `sign_in_required: true` first. After the fresh sign-in, the level refusal follows as
  `UpgradeUnsatisfiableError`, so that sign-in cannot help.
- A cookie or BFF session that stores no ID token makes another app's session undetectable, so this
  app's `logOut()` clears the shared delivery mode. It fails safe: the other app is
  signed out, never wrongly signed in.

### Version 0.30.1

- Fixed: `setAppId()` on an instance built with an `appId` now changes the `X-Passflow-ClientID`
  header that later requests send. Before, they kept sending the app id from construction.

### Version 0.30.0

- `passflow.hostedUpgrade`: step-up for the hosted login page's cookie session. It has the same
  surface as `passflow.upgrade`, but sends `POST /auth/session/upgrade/start` and
  `POST /auth/session/upgrade` with the session cookie, and the server issues nothing, so no tokens
  are stored. Call `enable({ prompt })` once, then `elevate(challenge, { kind: 'imperative' })`.
  Never wire interception (`interceptFetch`, `withAuth`, `attachAuth`) to it.
- `UpgradeAPI.startHostedUpgrade()` and `UpgradeAPI.commitHostedUpgrade()`, and the endpoint
  paths `PassflowEndpointPaths.hostedUpgradeStart` and `.hostedUpgrade`.
- Requests to `/auth/session/*` never carry the stored `Authorization` header and never trigger
  a token refresh. A 401 from them never ends the stored token session, and the
  `passflow.upgrade` step-up never acts on them.

### Version 0.29.0

- **Breaking:** `authRedirect()` is now `async` and returns `Promise<void>`. It reads the app
  settings and follows the app's mode: Simple mode (`pkce_enabled: false`) goes to the hosted `/web`
  page as before; SDK mode (`pkce_enabled: true`) starts an authorization-code request with PKCE at
  `/oidc/authorize`, and hosted sign-in returns an authorization code that the SDK redeems on the
  landing page. Every failure emits one `Error` with operation `auth-redirect` and rejects, so
  `await` it or add `.catch()`. A `url` or `appId` option that differs from the instance's rejects
  with code `OVERRIDE_NOT_SUPPORTED`. See [Hosted Sign-In](#hosted-sign-in).
- **Breaking:** core accepts URL tokens only for apps in Simple mode. Tokens in the URL of an app
  in SDK mode, with no app id, or whose settings cannot be read are refused with an `Error` with
  operation `tokens.from-url` and code `TOKENS_IN_URL_NOT_ALLOWED`, and nothing is saved. A federated
  popup follows the same rule.
- New `SignIn` source `'oidc-landing'` and `Error` operation `oidc.redirect` for the SDK-mode landing;
  `completeFederatedLanding()` also takes that landing. New `PassflowOidcError` with its `code`.
- `SignIn` with `source: 'tokens-in-url'` carries `state` when the URL had one. Removing the tokens
  from the URL now keeps the other fragment params.
- `authRedirect({ state })` (Simple mode) and `PassflowFederatedAuthPayload.state` and
  `parent_challenge_id` are sent to the server. A federated popup reads tokens from the fragment too.
- `AppSettings.public_client` and `PasswordlessApprovalInfo.one_click` are typed. The app settings
  are read once per app id and shared by sign-in, `authRedirect()`, the URL-token reader and
  `getAppSettings()`.
- `waitForPasswordlessSignIn` ends on an answer with `redirect_url` (`signed-in`) or `tfa_token`
  (`second-factor-required`), as a sign-in under an OIDC parent answers.

### Version 0.1.45

- Fixed bug related to null/undefined checks in the codebase

## Table of Contents

- [Passflow JavaScript SDK Documentation](#passflow-javascript-sdk-documentation)
  - [Changelog](#changelog)
    - [Version 0.64.0](#version-0640)
    - [Version 0.1.45](#version-0145)
  - [Table of Contents](#table-of-contents)
  - [Quick Start Examples](#quick-start-examples)
    - [Basic Initialization](#basic-initialization)
    - [Simple Authentication](#simple-authentication)
    - [Quick Passwordless Authentication](#quick-passwordless-authentication)
    - [Basic Passkey Usage](#basic-passkey-usage)
    - [Quick Password Reset](#quick-password-reset)
    - [Basic Tenant Creation](#basic-tenant-creation)
    - [Simple Event Subscription](#simple-event-subscription)
  - [Introduction](#introduction)
  - [Installation](#installation)
  - [Getting Started](#getting-started)
    - [Initialization](#initialization)
    - [Session Management](#session-management)
  - [Hosted Sign-In](#hosted-sign-in)
  - [Authentication](#authentication)
    - [Sign In](#sign-in)
    - [Sign Up](#sign-up)
    - [Sign Out](#sign-out)
    - [Passwordless Authentication](#passwordless-authentication)
    - [Federated Authentication](#federated-authentication)
    - [SSO](#sso)
    - [Passkey Authentication](#passkey-authentication)
    - [Password Reset](#password-reset)
    - [Account Recovery](#account-recovery)
    - [Email verification](#email-verification)
    - [Two-factor sign-in and first-time enrolment](#two-factor-sign-in-and-first-time-enrolment)
  - [Token Management](#token-management)
  - [Tenant Management](#tenant-management)
  - [Invitation Management](#invitation-management)
  - [Events and Subscriptions](#events-and-subscriptions)
  - [Error Handling](#error-handling)
  - [API Reference](#api-reference)
    - [Passflow Class](#passflow-class)
      - [Constructor](#constructor)
      - [Methods](#methods)
    - [Services](#services)
    - [Types](#types)
      - [PassflowConfig](#passflowconfig)
      - [Tokens](#tokens)
      - [Token](#token)
      - [PassflowSignInPayload](#passflowsigninpayload)
      - [PassflowSignUpPayload](#passflowsignuppayload)
      - [UserMembership](#usermembership)
      - [PassflowEvent](#passflowevent)
      - [Admin settings secrets](#admin-settings-secrets)
  - [Detailed Examples](#detailed-examples)
    - [Complete Sign In Flow](#complete-sign-in-flow)
    - [Authentication with Passkeys](#authentication-with-passkeys)
    - [Multi-tenant Application](#multi-tenant-application)

## Quick Start Examples

### Basic Initialization

```javascript
import { Passflow } from "@passflow/core";

// Minimal initialization with just the required appId
const passflow = new Passflow({
  appId: "your-app-id",
});

// Simple session setup
passflow.session({
  createSession: async () => console.log("User is authenticated"),
  expiredSession: async () => console.log("User session expired"),
});
```

### Simple Authentication

```javascript
// Basic sign in with just email and password
const simpleSignIn = async () => {
  try {
    await passflow.signIn({
      email: "user@example.com",
      password: "password123",
    });
    console.log("Signed in successfully");
  } catch (error) {
    console.error("Sign in failed", error);
  }
};

// Basic sign up with minimal user info
const simpleSignUp = async () => {
  try {
    await passflow.signUp({
      user: {
        email: "user@example.com",
        password: "password123",
      },
    });
    console.log("Registered successfully");
  } catch (error) {
    console.error("Registration failed", error);
  }
};

// Simple logout
const simpleSignOut = async () => {
  await passflow.logOut();
};
```

After a hosted sign-in (`authRedirect()`), `logOut()` also ends the hosted login's own session.
Otherwise the next hosted sign-in would go through with no password. Once the local sign-out and
its `SignOut` event have run, the page leaves for the server's `/oidc/end_session`, which returns
the browser to `postLogoutRedirectUri`. By default that is the address the hosted sign-in landed
on, and it must match one of the app's registered redirect URLs. Code after `await logOut()` may
not run then. `logOut()` also ends the session of the hosted login page that this tab opened when a
hosted sign-in was followed by a sign-in with the app's own form in the same tab. With no hosted
sign-in before, the page does not navigate. Cookie apps: unchanged.

```javascript
await passflow.logOut({ postLogoutRedirectUri: "https://app.example.com/signed-out" });
```

A session from a SAML connection can also end at the identity provider: `logOut()` resolves with
`{ samlLogoutUrl }` when the server returns one, and `logOut({ followSamlLogout: true })` goes there.
With `followSamlLogout` the page goes to the identity provider's logout and not to the hosted sign-out
(`/oidc/end_session`), so the identity provider ends its session too. The logout request carries
`postLogoutRedirectUri` when set; after a hosted sign-in it carries the address the hosted sign-in landed on by default. The identity provider's
logout then returns the browser there instead of Passflow's signed-out page (Passflow server
v0.137.1 or later; older servers ignore it). See [docs/sso.md](docs/sso.md#single-logout-saml).

### Quick Passwordless Authentication

```javascript
// Start passwordless flow with just email
const simplePasswordless = async () => {
  try {
    const response = await passflow.passwordlessSignIn({
      email: "user@example.com",
      challenge_type: "otp",
      redirect_url: window.location.origin,
    });
    console.log("Check your email for the code");
    return response.challenge_id;
  } catch (error) {
    console.error("Failed to start passwordless flow", error);
  }
};

// Complete with just the challenge ID and OTP
const completeSimplePasswordless = async (challengeId, otp) => {
  try {
    await passflow.passwordlessSignInComplete({
      challenge_id: challengeId,
      otp: otp,
    });
    console.log("Authentication successful");
  } catch (error) {
    console.error("Failed to complete passwordless flow", error);
  }
};
```

### Basic Passkey Usage

```javascript
// Register a passkey with minimal options
const simplePasskeyRegister = async () => {
  try {
    await passflow.passkeyRegister({
      relying_party_id: window.location.hostname,
      redirect_url: window.location.origin,
      scopes: ["openid", "offline"],
    });
    console.log("Passkey registered");
  } catch (error) {
    console.error("Passkey registration failed", error);
  }
};

// Authenticate with minimal options
const simplePasskeyAuthenticate = async () => {
  try {
    await passflow.passkeyAuthenticate({
      relying_party_id: window.location.hostname,
    });
    console.log("Authenticated with passkey");
  } catch (error) {
    console.error("Passkey authentication failed", error);
  }
};
```

### Quick Password Reset

```javascript
// Send reset email with just the email address
const simplePasswordReset = async () => {
  try {
    await passflow.sendPasswordResetEmail({
      email: "user@example.com",
    });
    console.log("Password reset email sent");
  } catch (error) {
    console.error("Failed to send reset email", error);
  }
};
```

### Basic Tenant Creation

```javascript
// Create a tenant with just a name
const simpleCreateTenant = async () => {
  try {
    await passflow.createTenant("My Organization");
    console.log("Tenant created");
  } catch (error) {
    console.error("Failed to create tenant", error);
  }
};
```

### Simple Event Subscription

```javascript
// Subscribe to authentication events with minimal setup
passflow.subscribe({
  onAuthChange: (eventType) => {
    console.log(`Auth event occurred: ${eventType}`);
  },
});
```

## Introduction

Passflow JavaScript SDK is a client library for interacting with the Passflow authentication service. It provides a comprehensive set of features for user authentication, token management, tenant management, and more. The SDK supports various authentication methods including email/password, passwordless, passkeys (WebAuthn), and federated identity providers.

## Installation

```bash
npm install @passflow/core
# or
yarn add @passflow/core
```

## Getting Started

### Initialization

Import and initialize the Passflow client with your configuration:

```javascript
import { Passflow } from "@passflow/core";

const passflow = new Passflow({
  url: "https://auth.passflow.cloud", // or your custom URL
  appId: "your-app-id",
  scopes: ["openid", "offline", "email", "profile", "tenant:all"], // optional, these are the defaults
  createTenantForNewUser: false, // optional
  parseQueryParams: true, // optional, will parse tokens from URL query params
  keyStoragePrefix: "myapp", // optional, prefix for localStorage keys
});
```

### Session Management

Setup session management to handle authentication state:

```javascript
passflow.session({
  createSession: async (tokens) => {
    console.log("Session created", tokens);
    // Set your app's authenticated state
  },
  expiredSession: async () => {
    console.log("Session expired");
    // Clear your app's authenticated state
  },
  doRefresh: true, // automatically refresh tokens when expired
});
```

## Hosted Sign-In

`authRedirect()` sends the user to Passflow's hosted sign-in page. It is `async`: it reads the app
settings (once per app id) and prepares a PKCE proof key. It works the same whatever the app's
`pkce_enabled` says: that setting is about the app's own sign-in form.

```javascript
const passflow = new Passflow({ url: "https://auth.example.com", appId: "your-app-id", parseQueryParams: true });

passflow.subscribe(
  {
    onAuthChange: (event, payload) => {
      if (event === PassflowEvent.Error && payload.operation === "auth-redirect") showError(payload.message);
      if (event === PassflowEvent.Error && payload.operation === "oidc.redirect") showError(payload.message);
    },
  },
  [PassflowEvent.SignIn, PassflowEvent.Error],
);

// The app starts sign-in itself whenever there is no session: nothing redirects on its own.
if (!passflow.isAuthenticated()) {
  passflow.authRedirect().catch(() => {}); // the Error event above reports the failure
}
```

The browser goes to `{url}/oidc/authorize` with a PKCE (S256) challenge, a `state` and a `nonce`; the proof
key stays in this tab's sessionStorage. Hosted sign-in returns an authorization code (`?code=&state=`), which the SDK redeems at `{url}/oidc/token` on the landing page, as a
public client with no secret. The outcome is `SignIn` with `source: 'oidc-landing'`, or one `Error` with
operation `oidc.redirect` (codes `STATE_MISMATCH`, `VERIFIER_MISSING`, `ID_TOKEN_INVALID`,
`TOKEN_EXCHANGE_FAILED`, `invalid_client`, `invalid_grant`, or the OAuth `error` the server returned).
Nothing is retried: the user signs in again.

- `options.state` is your own value. It is kept in this tab, not sent, and comes back on the `SignIn` event as
  `payload.state`. The SDK generates the OAuth `state` itself.
- The default `redirectUrl` is the page's origin and pathname, because the redirect URI must match a
  registered one exactly. A deep link passes an explicit, registered `redirectUrl`. It must be on the origin of
  the page that calls `authRedirect()`, whose sessionStorage holds the proof key.
- `authRedirect({ prompt: 'create' })` opens the sign-up page. The new user lands signed in, as after a sign-in.
  When the app's registration is closed or by invitation only, the landing is one `Error` with operation
  `oidc.redirect`, code `invalid_request` and the server's message.
- The scopes are your list plus `openid`, which is always added, so an ID token is always issued. It carries the
  profile claims the scopes release (`email`, `profile`) and, with `tenant:all`, the `tenants` claim.
  The access token carries neither unless an app or resource claim list names them. After a refresh
  the tokens have the same shape as ones from `/auth/login`.
- The app must be a public client. An app whose settings report `public_client: false` is refused before any
  redirect with code `CONFIDENTIAL_CLIENT` and a message naming the fix: an admin sets the app's
  `token_endpoint_auth_method` to `none`, or its type to SPA with PKCE on and no other `token_endpoint_auth_method`.
- The page must be a secure context (https or localhost) and sessionStorage must be writable;
  otherwise `authRedirect()` rejects with `SECURE_CONTEXT_REQUIRED` or `STORAGE_UNAVAILABLE`.
- The instance needs an app id; without one `authRedirect()` rejects with `APP_ID_MISSING`.

An app that delivers its tokens in cookies cannot use the hosted sign-in in this version: `authRedirect()` rejects
with `COOKIE_DELIVERY_NOT_SUPPORTED` before any redirect. See
[docs/cookie-delivery.md](docs/cookie-delivery.md#hosted-sign-in-is-refused).

`options.url` and `options.appId` may only repeat the instance's own values (compared without case,
default port or trailing slash); a different value rejects with `OVERRIDE_NOT_SUPPORTED`. Create a
second `Passflow` instance for another server or app. Every failure, including a failed settings read,
emits one `Error` with operation `auth-redirect`, rejects with that error, and does not navigate.

## Authentication

### Sign In

```javascript
// Sign in with email and password
const signIn = async () => {
  try {
    const response = await passflow.signIn({
      email: "user@example.com",
      password: "password123",
      scopes: ["openid", "offline", "email"], // optional
    });
    console.log("Signed in successfully", response);
  } catch (error) {
    console.error("Sign in failed", error);
  }
};
```

### Sign Up

```javascript
// Register a new user
const signUp = async () => {
  try {
    const response = await passflow.signUp({
      user: {
        email: "user@example.com",
        password: "password123",
        given_name: "John",
        family_name: "Doe",
        // Additional optional user fields
      },
      scopes: ["openid", "offline", "email"], // optional
      create_tenant: true, // optional
    });
    console.log("Registered successfully", response);
  } catch (error) {
    console.error("Registration failed", error);
  }
};
```

### Sign Out

```javascript
// Log out the current user
const signOut = async () => {
  try {
    await passflow.logOut();
    console.log("Signed out successfully");
  } catch (error) {
    console.error("Sign out failed", error);
  }
};
```

In a cookie app `logOut()` rejects when its request fails, and nothing local is cleared: ask the user to
try again later. See [docs/cookie-delivery.md](docs/cookie-delivery.md#sign-out).

### Passwordless Authentication

```javascript
// Start passwordless authentication flow
const startPasswordless = async () => {
  try {
    const response = await passflow.passwordlessSignIn({
      email: "user@example.com",
      challenge_type: "otp", // or 'magic_link'
      redirect_url: "https://yourapp.com/auth/callback",
    });
    console.log("Passwordless authentication started", response);
    // Store the challenge_id for the next step
  } catch (error) {
    console.error("Passwordless authentication failed", error);
  }
};

// Complete passwordless authentication flow
const completePasswordless = async (challengeId, otp) => {
  try {
    const response = await passflow.passwordlessSignInComplete({
      challenge_id: challengeId,
      otp: otp,
    });
    console.log("Passwordless authentication completed", response);
  } catch (error) {
    console.error("Passwordless authentication completion failed", error);
  }
};
```

**PKCE apps: approving a magic link from any device.** On an app with PKCE on, a magic link's answer
holds a `match_code`. The tab that started the sign-in shows that code and finishes the sign-in. The
device that opens the link only approves or denies, by typing the code, and gets no tokens. A second
tab in the same browser approves like any other device.

```typescript
// Tab A: the tab that called passwordlessSignIn
const { challenge_id } = await passflow.passwordlessSignIn({
  email: "user@example.com",
  challenge_type: "magic_link",
  redirect_url: "https://yourapp.com/auth/callback",
});

const pending = passflow.getPendingPasswordlessSignIn(challenge_id);
if (pending) {
  showCode(pending.matchCode);
  const result = await passflow.waitForPasswordlessSignIn(challenge_id);
  // result.status: "signed-in" | "second-factor-required" | "denied" | "expired" | "completed"
}

// Device B: the link carries challenge_id, otp and flow=approval
const info = await passflow.getPasswordlessApproval(challengeId); // app, browser, OS, location, attempts_left
await passflow.decidePasswordlessApproval(challengeId, otp, true, typedMatchCode); // or false to deny
```

If `getPendingPasswordlessSignIn` answers `undefined`, there is no approval step: show today's "check
your email" screen. The record that finishes the sign-in lives in this tab only. If it is lost or
replaced (a new start, Resend, sign-out), the wait rejects and the user starts again. Results, errors
and the device B screen: [docs/pkce-sign-in.md](docs/pkce-sign-in.md).

### Federated Authentication

```javascript
// Sign in with a provider using popup
passflow.federatedAuthWithPopup(
  "google", // or 'facebook'
  "https://yourapp.com/auth/callback",
  ["openid", "offline", "email"] // optional scopes
);

// Sign in with a provider using redirect
passflow.federatedAuthWithRedirect(
  "google", // or 'facebook'
  "https://yourapp.com/auth/callback",
  ["openid", "offline", "email"] // optional scopes
);
```

**PKCE apps.** `federatedAuthWithRedirect` still returns `void`, but it now navigates asynchronously:
a missing `appId` still throws synchronously, and a later failure emits `Error` with operation
`federated.redirect`. The landing (`?code=&user_state=`) is taken by the constructor under
`parseQueryParams`, or by `handleTokensRedirect()`, which returns `undefined` for it. The exchange runs
in the background, so `SignIn` with `source: "federated-landing"`, `TwoFactorRequired` or that `Error` is
the signal. A `?code=` this tab did not ask for leaves the URL alone and emits no `SignIn`.

A host that builds its instance during render, as React StrictMode may discard it, sets
`deferFederatedLanding: true` and calls `completeFederatedLanding()` once the instance is kept. It takes
the hosted sign-in landing (`?code=&state=`) the same way: `true` means this tab started that
sign-in and the outcome follows by event; `false` means nothing was touched and no event follows.

The federated payload also takes `state` (echoed back on a Simple-mode landing) and
`parent_challenge_id` (the hosted login's OIDC parent sign-in); both are sent on the start URL. Details:
[docs/pkce-sign-in.md](docs/pkce-sign-in.md).

#### Google's account picker

Some browsers can show Google's account picker without leaving the page. `federatedSignInMode` in the
config chooses when to use it:

| Mode                     | A click                                                                 | Page open        |
| ------------------------ | ----------------------------------------------------------------------- | ---------------- |
| `'native'` (default)     | Opens the picker, also after the user closed it                         | Opens the picker |
| `'redirect'`             | Redirects                                                               | Opens nothing    |
| `'native-then-redirect'` | Opens the picker until one click's picker gave no token, then redirects | Opens the picker |

`'native-then-redirect'` starts again on a page load and when a new `Passflow` instance is made. In both
picker modes, a click also redirects after the server refused the ID token of an earlier click as invalid.

`googleNativeAvailable()` answering `false` means a click redirects and a page open does nothing:

```typescript
import { NativeSignInError } from "@passflow/core";

const redirect = () => passflow.federatedAuthWithRedirect({ provider: "google" });
const pageOpen = new AbortController();
const available = await passflow.googleNativeAvailable();

// Page open: never redirect, whatever the error.
if (available && passflow.googleSignInMethod("page-open") === "native") {
  passflow.googleNativeSignIn({ mode: "passive", signal: pageOpen.signal }).catch(() => {});
}

async function onGoogleClick() {
  pageOpen.abort();
  if (!available || passflow.googleSignInMethod("click") === "redirect") return redirect();
  try {
    await passflow.googleNativeSignIn({ mode: "active" });
  } catch (error) {
    if (passflow.googleSignInNeedsRedirect(error)) return redirect();
    // The user closed the picker, or the browser would not show it: leave the page as it is.
    if (error instanceof NativeSignInError) return;
    showError(error); // the server refused the sign-in
  }
}
```

`googleNativeSignIn` opens the picker in every mode, so ask `googleSignInMethod` first.

The reason `'dismissed'` means that the user closed the picker or that the browser would not show it: the
SDK cannot tell which. So with `'native'`, a user whose browser does not show the picker for that reason
gets no redirect from a click. An app that wants the second click to go to Google's page sets
`'native-then-redirect'`.

### SSO

An app's settings list the SSO connections to show as buttons. `ssoWithRedirect` starts one and leaves the page:

```typescript
const { sso } = await passflow.getAppSettings();
if (sso?.enabled) {
  for (const { id, name } of sso.connections) {
    addButton(name, () => passflow.ssoWithRedirect({ connection_id: id, redirect_url: window.location.origin }));
  }
}
```

With `sso.only` the server refuses every other sign-in: show only that button. A company's own connection is not
in the list. Its login page gets the connection id from its address and calls `ssoLoginPage(connectionId)`, which
answers `{ company, connection }`.

When the user submits an email, ask `ssoCompanyLogin(email)` once, before `passwordlessSignIn`. It answers whether
to offer the company's login, with the `connection_id` to start. A failed call means `none`, except 503
`error.rate_limit.unavailable`: ask the user to try again later.

A failed start stays on the page and emits `Error` with operation `sso.redirect`. The landing works as the
federated one. It needs a Passflow server with SSO per app: an older one sends no `sso` in the settings. Contract
and error ids: [docs/sso.md](docs/sso.md).

### Passkey Authentication

```javascript
// Register a new passkey
const registerPasskey = async () => {
  try {
    const response = await passflow.passkeyRegister({
      passkey_display_name: "My Passkey",
      passkey_username: "user@example.com",
      relying_party_id: window.location.hostname,
      redirect_url: "https://yourapp.com/auth/callback",
      scopes: ["openid", "offline", "email"], // optional
    });
    console.log("Passkey registered successfully", response);
  } catch (error) {
    console.error("Passkey registration failed", error);
  }
};

// Authenticate with a passkey
const authenticateWithPasskey = async () => {
  try {
    const response = await passflow.passkeyAuthenticate({
      relying_party_id: window.location.hostname,
      scopes: ["openid", "offline", "email"], // optional
    });
    console.log("Passkey authentication successful", response);
  } catch (error) {
    console.error("Passkey authentication failed", error);
  }
};

// Add additional passkey to user account
const addPasskey = async () => {
  try {
    await passflow.addUserPasskey({
      relyingPartyId: window.location.hostname,
      passkeyUsername: "user@example.com",
      passkeyDisplayName: "My Secondary Passkey",
    });
    console.log("Passkey added successfully");
  } catch (error) {
    console.error("Adding passkey failed", error);
  }
};

// Manage user passkeys
const managePasskeys = async () => {
  try {
    // Get all passkeys
    const passkeys = await passflow.getUserPasskeys();
    console.log("User passkeys", passkeys);

    // Rename a passkey
    await passflow.renameUserPasskey("New Name", "passkey-id");

    // Delete a passkey
    await passflow.deleteUserPasskey("passkey-id");
  } catch (error) {
    console.error("Passkey management failed", error);
  }
};
```

### Password Reset

```javascript
// Send password reset email
const sendResetEmail = async () => {
  try {
    await passflow.sendPasswordResetEmail({
      email: "user@example.com",
      reset_page_url: "https://yourapp.com/reset-password",
    });
    console.log("Password reset email sent");
  } catch (error) {
    console.error("Sending password reset email failed", error);
  }
};

// Reset password (after receiving reset token)
const resetPassword = async (newPassword) => {
  try {
    // The token is read from the URL query, or from the query of a hash route
    // (#/reset?token=...). Pass it as the third argument when it lives elsewhere.
    const response = await passflow.resetPassword(newPassword);
    if (isPasswordChanged(response)) {
      // The password is changed and nobody is signed in: no tokens.
      showLogin("Your password is changed. Log in with it.");
    }
    // Otherwise the user is signed in, for example after a finished sign-up: see below.
  } catch (error) {
    console.error("Password reset failed", error);
  }
};
```

With a server that supports it, `resetPassword` answers `{ status: "password_changed", redirect_url? }`: no tokens,
and no `SignIn`. Import `isPasswordChanged` from `@passflow/core` to check it. A password
sign-up finished from its emailed link ends on the same call and still signs in, also on a new server: a new token
pair, a second factor or an email step. An older server does this for a reset too. Keep both branches. See
[docs/account-recovery.md](docs/account-recovery.md#password-reset).

### Account Recovery

```javascript
const { recovery_id } = await passflow.recovery.start({ email: "user@example.com" });
const step = await passflow.recovery.verify({ method: "email_code", recovery_id, code });
if (step.next === "set_up") await passflow.recovery.addPasskey(); // or setPassword(newPassword)
```

It signs nobody in: show the login page at the end. The steps, the second factor and the errors:
[docs/account-recovery.md](docs/account-recovery.md).

### Email verification

When the server needs the user's email proven first, `signIn`, `signUp` and `resetPassword` answer
with an email verification step instead of a session. They do not throw: the step comes back as the
response, no tokens are stored, and the SDK emits `PassflowEvent.EmailVerificationRequired`.

```typescript
type PassflowEmailVerificationStep = {
  email_verification_required: true;
  message: string; // e.g. "We sent a code to a***@example.com."
  challenge_id?: string; // present when a code was emailed
};
```

Check the answer with `isEmailVerificationStep`. With a `challenge_id`, ask the user for the code
from the email and finish with `verifyEmailCode({ challenge_id, otp })`:

```typescript
import { isEmailVerificationStep } from "@passflow/core";

const response = await passflow.signUp({
  user: { email: "user@example.com", password: "password123" },
});

if (isEmailVerificationStep(response)) {
  showMessage(response.message);
  if (response.challenge_id) {
    const otp = await askUserForCode();
    const session = await passflow.verifyEmailCode({
      challenge_id: response.challenge_id,
      otp,
    });
    // session holds a new token pair, or a tfa_token when a second factor is owed
  }
}
```

`verifyEmailCode` answers like `signIn`: a new token pair, or a `tfa_token` when a second factor is
owed (`isTwoFactorVerificationRequired()` is then true and `TwoFactorRequired` is emitted). A wrong,
expired or spent code throws a `PassflowError` with an `error.otp.*` id, and an unknown challenge
throws `error.not.found`. To send a fresh code, call the original method again; the new step has a
new `challenge_id`.

- **Register or SignIn.** `verifyEmailCode` emits `Register` then `SignIn` for a challenge this
  `Passflow` instance got from `signUp`, and `SignIn` alone for one from `signIn` or
  `resetPassword`. Challenges are remembered in memory only, so a code entered in another tab, after
  a reload, or on a recreated instance emits `SignIn` alone, even for a sign-up. `verifyEmailCode`
  emits no `SignInStart` or `RegisterStart`. `signUp` and `passkeyRegister` that sign the user in at
  once also emit `Register` then `SignIn`.
- **No `challenge_id`.** The code budget is spent and the server emailed a link instead. There is
  nothing to call: show `message` and let the user follow the link.
- **Password reset.** `resetPassword(newPassword, scopes?, resetToken?)` takes the reset token as
  an optional third argument. Without it, the SDK reads `token` from the URL query, then from the
  query of a hash route (`#/reset?token=...`).

### Two-factor sign-in and first-time enrolment

A `required` app answers every sign-in with a `tfa_token`, also for a user who has no factor yet.
Ask the server what this sign-in can do next before asking for a code:

```typescript
const { enrollment } = await passflow.getTwoFactorEnrollment();
switch (enrollment) {
  case "verify": // the user has a factor
    await passflow.verifyTwoFactor(code);
    break;
  case "email_link": // no factor, validated email: the user enrols from the email, then signs in again
    await passflow.sendTwoFactorSetupLink();
    break;
  case "direct": { // no factor, no validated email: enrol on this sign-in
    const setup = await passflow.beginTwoFactorEnrollment(); // setup.secret, setup.qr_code (base64 PNG)
    const confirmed = await passflow.confirmTwoFactorEnrollment(code, {
      completeLogin: true, // the same code finishes the sign-in
      beforeSignIn: async ({ recovery_codes }) => {
        await showRecoveryCodes(recovery_codes); // resolves when the user has saved them
      },
    });
    // No login_completed (an older server): show the codes, then the next authenticator code finishes it
    if (!confirmed.login_completed) await showRecoveryCodes(confirmed.recovery_codes ?? []);
    const answer = confirmed.login_completed ? confirmed : await passflow.verifyTwoFactor(nextCode);
    if (answer.form_post) submitForm(answer.form_post);
    else if (answer.redirect_url) window.location.assign(answer.redirect_url);
    break;
  }
  case "unavailable": // no way to enrol here: tell the user to contact the administrator
    break;
}
```

- **One code to enrol and sign in.** With `completeLogin: true`, `confirmTwoFactorEnrollment` works in this
  order: `TwoFactorEnabled` with the codes, `beforeSignIn`, the session is stored, `TwoFactorVerified`,
  `SignIn`, then the promise resolves. Only in a cookie-delivery app the session is stored before `beforeSignIn`.
  - **With `beforeSignIn`**, nothing is stored and `isAuthenticated()` stays false until it settles, so a page
    that swaps its sign-in screen on `SignIn` keeps showing the codes. It is not called when there are no codes
    or the sign-in is still pending. If it throws or rejects, the call rejects with that error, an `Error` event
    with operation `2fa.setup.confirm` is sent and nothing is stored.
  - **In a cookie-delivery app** the server sets the cookies with its answer, so the session is stored before
    `beforeSignIn`, and only `TwoFactorVerified` and `SignIn` wait for it. `isAuthenticated()` is already true
    while the codes show, also in a tab opened meanwhile: leave the sign-in screen on `SignIn`, not by
    `isAuthenticated()`. When the callback rejects, the call rejects as above and the user stays signed in
    without a `SignIn` event; `logOut()` ends the session.
  - **When a cookie-delivery app cannot store the session**, `beforeSignIn` does not run: storing comes first,
    so when it fails (the answer set no cookies, for example) the call rejects at once, with an `Error` event
    with operation `2fa.setup.confirm`, and neither `TwoFactorVerified` nor `SignIn` is sent. The recovery codes
    are then only in the `TwoFactorEnabled` event, which comes before the session is stored: subscribe to it
    before the call if the page must show the codes in that case too.
  - **Rejecting does not end the session on the server.** On the hosted login page the session cookie is already
    set.
  - **A sign-out in the same tab during the wait** makes the call reject, and the user stays signed out. So does
    another sign-in, whose session then stays, but only one that has completed. In a cookie-delivery app a sign-out
    in another tab does it too. A sign-out is not noticed, and the sign-in goes on, on the hosted login page and,
    without cookie delivery, in a tab whose earlier session had already ended in any way since the page was loaded
    (a sign-out here or in another tab, or an expired session). Do not resolve `beforeSignIn` after you sign the
    user out.
  - **Do not show or hide the codes screen by `isTwoFactorVerificationRequired()`.** It turns false 5 minutes
    after the password step, also while `beforeSignIn` waits, and it stays true after a rejection although that
    sign-in is over.
  - **Without it**, `SignIn` comes before the promise resolves. Such a page would lose the codes, so it must
    keep its sign-in screen until the user has saved them.
  - **If the wait is longer than the access token lives**, the `expiredSession` callback of `session()` runs after
    `SignIn`, although the user is signed in: `isAuthenticated()` is true and `getTokensWithRefresh()` refreshes.
  - **If the page is closed or reloaded while the SDK waits**, the user signs in again with the authenticator.
    In a cookie-delivery app and on the hosted login page (`hostedSession: true`) the user is signed in after the
    reload, and the codes are gone from the page.
  - **Redirects.** The SDK follows neither `redirect_url` nor `form_post`: follow it after the codes are saved.
    It can expire within minutes.
  - `login_completed` says that the sign-in is over, not that the user is signed in: `redirect_url` can ask for
    a new sign-in. `enabled` can be `false` with it; then there is no authenticator and there are no codes.
  - If finishing fails after the server ended the sign-in, the call rejects and the user signs in again with
    the authenticator. The rejection carries no codes: they were in `TwoFactorEnabled`, and in `beforeSignIn`
    if it ran. When the server itself answers with the error, neither ran and no codes were shown: the user makes
    new ones after signing in.
  - Older servers ignore the option: `login_completed` is absent and the sign-in is still pending.
- **Trusted devices.** `device_trust_available` on the enrolment and on a v2 challenge says whether
  to offer "trust this device" (`trust_device`) on this sign-in. Older servers leave it out: absent
  means unknown, so hide the option only when it is `false`.
- **TOTP digits.** Read `getTwoFactorEnrollment()` before asking for the code. With a TOTP
  enrolment it answers `totp_digits` (6 or 8) and `totp_period`, as does `requestChallenge`: size the
  code input from `totp_digits`, and `verifyTwoFactor` then expects exactly that many digits. Until
  an answer gives the count, `verifyTwoFactor` accepts 6 or 8 digits and the server decides. The
  count lasts one sign-in.
- **Recovery codes** are 12 characters by default, issued as `XXXX-XXXX-XXXX`; apps choose 10–16
  (only 12 is grouped with dashes). The server issues recovery codes
  on every enrolment; `recovery_codes` on confirm is optional only so an older or different server
  that omits it doesn't break the type. Older 8-character `XXXX-XXXX`
  codes still work until they are regenerated. The SDK checks only the form (letters, digits and
  optional dashes) and upper-cases the code; the server decides whether it is valid. `remaining_recovery_codes` may be
  absent from the answer.
- **Bypass code.** A bypass code from an administrator has the form `XXXX-XXXX-XXXX` and goes where
  a recovery code goes: pass it to `useTwoFactorRecoveryCode`. The SDK sends it upper-cased with its
  dashes. The answer does not say which kind of code it was. `remaining_recovery_codes`, when sent,
  still counts the user's recovery codes, so `TwoFactorRecoveryCodesLow` or
  `TwoFactorRecoveryCodesExhausted` can follow a bypass code; without the count neither is raised.
- **Preferred method.** A signed-in user can choose the factor sign-in offers first:

  ```typescript
  const preferred = await passflow.getPreferredTwoFactorMethod(); // "totp", or null
  await passflow.setPreferredTwoFactorMethod("email_otp"); // resolves "email_otp"
  await passflow.clearPreferredTwoFactorMethod();
  ```

  `null` means the user has no preference this app can use now. The server refuses `recovery_codes`
  and a method the user cannot present at this app with 400
  `error.2fa.preferred_method.unavailable`. Clearing when nothing is stored is no error.
  `passflow.twoFactor.getRegisteredMethods()` marks the preferred method with `preferred: true`.
- **Suggested method and account hint.** A v2 challenge carries `suggested_method`, the method
  sign-in offers first. From `requestChallenge` it equals `method`. From `switchToAlternative`,
  `method` is the one the user chose and `suggested_method` is the one sign-in would offer first
  now: the server works it out again at the switch, so it can differ from the first challenge's.
  `account_hint`, on the challenge and on `getTwoFactorEnrollment()`, is a masked name of the account
  signing in: the email (`h***@example.com`), else the phone (`***-***-1234`), else the username
  (`u***`). It is absent when the user has none. Older servers send neither field.
- **Relying party for a passkey second factor.** `requestChallenge` and `switchToAlternative` take
  an optional `relying_party_id`, the value the app passes to `passkeyAuthenticate`:

  ```typescript
  await passflow.twoFactor.requestChallenge({ relying_party_id: window.location.hostname });
  ```

  It is sent only when it is set. From server v0.161.0 the server reads it in the body; without it
  the server uses the request's Origin. A relying party the app does not have is answered 400
  `error.passkey.rp.not.allowed.for.app`. Older servers ignore the field.
- **No second factor.** `verifyTwoFactor` and `useTwoFactorRecoveryCode` reject with 400
  `error.2fa.not_enabled` when the user has no second factor. The session and the pending sign-in
  are kept.
- **Step-up offers what the server lists.** The step-up 403 from `/auth/session/exchange` carries
  `available_factors`, the factors this user can step up with, and the SDK offers exactly those in
  that order, emailed and texted codes included (see
  [docs/two-factor-codes.md](docs/two-factor-codes.md#codes-at-step-up)). Without it (older servers),
  the order is TOTP, passkey, emailed code, texted code, recovery codes. When the list includes
  `totp`, the body also carries `totp_digits`, which the SDK gives as `challenge.totpDigits` (a
  positive integer, 6 or 8 today), so a UI can show one box per digit. It is absent from older
  servers and from the `WWW-Authenticate` header. When the list is empty,
  no prompt opens and an open prompt is closed (its `onClosed` is called). The body's
  `sign_in_required` says why:
  - `true`: no step-up can meet the requirement, and the user must sign in again (`prompt=login`,
    `max_age=0`, or an expired `max_age` with no factor to meet it). If the requested level is also
    out of the account's reach, the next answer after that sign-in is the `false` case. The step-up
    rejects with `UpgradeSignInRequiredError` (on a response, `isUpgradeSignInRequired(res)` is
    true). Sign the user in again: an embedded app can call `authRedirect()`; the hosted login page
    shows its own sign-in form instead.
  - `false`: a step-up could meet it, but this account has no factor that reaches the level (for
    example AAL3 needs a device-bound passkey). The step-up rejects with `UpgradeUnsatisfiableError`;
    signing in again will not help.
  - absent (older servers): an empty list counts as `true`.

  A requirement like this that joins an open step-up ends it for every waiter, including one whose
  own requirement the open prompt could have met: they all settle with the same error.

  `UpgradeUnsatisfiableError` also means the server listed only factors this SDK cannot complete.
- **A hosted step-up is proved once per requirement.** `passflow.hostedUpgrade` remembers the
  challenge it last proved on this page. An `elevate()` with a challenge that is not strictly
  stronger (a higher level or a shorter `max_age`) rejects with `UpgradeInsufficientError`, with no
  prompt and no request: the server refused a proof that met it, so prompting again would loop. Sign
  the user in again instead. The proof counts for 10 seconds from its commit request (or the
  requirement's `max_age`, if shorter): after that the same requirement prompts again. A sign-in or
  sign-out clears it. Keep the app's elevation window (`auth_assurance.elevation_max_age`) at 10
  seconds or more: a shorter window can lapse inside those 10 seconds, and the re-challenge is then
  refused, costing one extra sign-in. Servers before src/v0.50.0 accept any window. src/v0.50.0 (not
  yet released) refuses new windows under 10 seconds; after upgrading, re-save any shorter one
  already stored.
- **The server decides.** Setup calls in the wrong state answer 403 `error.2fa.enrollment.not_allowed`.
- **The sign-in is over** on a 401 `error.tfa.token.invalid` or `error.otp.already.used`: sign in again.
- **Rate limits are per user.** `sendTwoFactorSetupLink`, `beginTwoFactorEnrollment`,
  `requestChallenge` and `switchToAlternative` share 3 requests in 5 minutes, then a 10-minute
  lockout. `confirmTwoFactorEnrollment` and `verifyTwoFactor` share 5 in 15 minutes. On
  `requestChallenge` and `switchToAlternative`, a 429 `error.2fa.rate_limit_exceeded` rejects with
  `PassflowSendLimitError` (`retryAfter` in seconds) and a 429 `error.2fa.sms.quota.exceeded` with
  `PassflowSmsQuotaExceededError`. Every other 429 rejects with the raw axios error
  (`error.response.status`).
- **Emailed and texted codes.** `email_otp` and `sms_otp` challenges carry `code_sent_to` and
  `expires_in_minutes`; `resend: true` sends a new code. Recovery codes for these users, the
  address-change proof and the discovery fields are in
  [docs/two-factor-codes.md](docs/two-factor-codes.md).
- **Push approval.** A `push_webpush` challenge carries `number_match` and `expires_in_seconds`;
  poll `pushStatus(challengeId)`, then finish with `verifyV2({ challenge_id, method: 'push_webpush' })`
  and no `response`. See [docs/two-factor-codes.md](docs/two-factor-codes.md).
- **The emailed link.** Call `validateTwoFactorSetupMagicLink(token)` on its page. While that session
  is active, `getTwoFactorStatus`, `beginTwoFactorSetup` and `confirmTwoFactorSetup` run on it instead
  of the stored session, and a correct confirm ends it. A used link reads as error code `ALREADY_USED`.
  On a success, `reset` is `true` for a link an administrator sent to replace an enrolled
  authenticator: `beginTwoFactorSetup` on that session replaces it once, without a code. Otherwise
  `reset` is `false`. `getMagicLinkSession()` and the `TwoFactorSetupMagicLinkValidated` payload
  carry the same `reset`.

## Token Management

```javascript
import { PassflowEvent } from "@passflow/core";

// Check if user is authenticated
const isAuthenticated = passflow.isAuthenticated();

// Get current tokens
const tokens = passflow.getCachedTokens();

// Get parsed tokens (decoded JWT payload)
const parsedTokens = passflow.getParsedTokens();

// Tenant membership, from the ID token (or the access token when an app claim list names `tenants`)
const tenants = passflow.getMembership()?.tenants ?? [];

// Manually refresh token
const refreshToken = async () => {
  try {
    const response = await passflow.refreshToken();
    console.log("Token refreshed", response);
  } catch (error) {
    console.error("Token refresh failed", error);
  }
};

// Set tokens manually. They replace the stored session: pass every token you want to keep
// (read the current ones with getTokens()).
const setTokens = async (tokens) => {
  try {
    await passflow.setTokens({
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token,
      id_token: tokens.id_token,
      scopes: tokens.scopes,
    });
  } catch (error) {
    console.error("Setting tokens failed", error);
  }
};

// Handle tokens from redirect
const handleRedirect = () => {
  passflow.subscribe(
    {
      onAuthChange: (event, payload) => {
        if (event === PassflowEvent.SignIn && payload?.source === "tokens-in-url") {
          console.log("Tokens received from redirect", payload.tokens);
        }
      },
    },
    [PassflowEvent.SignIn, PassflowEvent.Error],
  );
  passflow.handleTokensRedirect();
};
```

`handleTokensRedirect()` returns nothing. It removes the tokens (and their `state`), `client_challenge`
and `user_state` from the URL at once; the other query and fragment params stay. Core accepts URL tokens only for apps in Simple mode,
where a federated sign-in returns them (the hosted sign-in returns a code in every app):
it reads the app settings first, and an app in SDK mode, an instance with no app id, or a failed read
ends in `Error` with operation `tokens.from-url` and code `TOKENS_IN_URL_NOT_ALLOWED`, with nothing
saved. For a Simple app it then verifies the tokens in the background before saving them: each signature against the keys at
`<url>/.well-known/jwks.json`, `iss` against the issuer in `<url>/.well-known/openid-configuration`,
`aud` against your `appId` (required), `exp`, and the token type. The outcome is `SignIn` with
`source: "tokens-in-url"`, or `Error` with operation `tokens.from-url` and code `TOKEN_NOT_VERIFIED`
with nothing saved. Verification needs the Web Crypto API (https or localhost). `SignIn` carries
`state` when the URL had one. A federated popup that returns tokens in its callback URL (query or
fragment) follows the same Simple-only rule and is verified the same way; on a PKCE app it requires a
code.

### Calling your API with the access token

`passflow.withAuth(fetch, options?)` returns a `fetch` that adds `Authorization: Bearer <access
token>` for you, and handles a step-up challenge on the answer. `passflow.attachAuth(axios, options?)`
and `passflow.createClient(axiosConfig?, options?)` do the same for axios, with a request interceptor
next to the step-up one; `attachAuth`'s disposer removes both.

```javascript
const api = passflow.withAuth(fetch, { origins: ["https://api.example.com"] });
const res = await api("https://api.example.com/orders"); // carries the token
await api("/api/me"); // the page's own origin: carries the token
await api("https://cdn.example.net/data.json"); // any other origin: no token

const client = passflow.createClient({ baseURL: "https://api.example.com" }, { origins: ["https://api.example.com"] });
await client.get("/orders"); // carries the token
```

- The token goes only to the page's own origin (`location.origin`) and to the origins in
  `options.origins`. Origins are compared exactly, scheme, host and port: `https://api.example.com`
  does not cover `http://api.example.com`, `https://api.example.com:8443` or
  `https://api.example.com.evil.com`. A relative URL resolves as the browser does it, `<base href>`
  included. On axios the check uses the URL axios sends: a relative URL is joined to `baseURL`, an absolute one is judged by its own
  origin, and with `allowAbsoluteUrls: false` an absolute one is joined to `baseURL` too. Outside a
  browser page (SSR, React Native) only the listed origins get it. List http(s) origins only: an
  `origins` entry that is not a URL, or has no origin to match (`capacitor://localhost`, `file:`, a
  custom app scheme), throws.
- A request that already has an `Authorization` header goes out as you set it, including an axios
  client default.
- An expired access token is refreshed first, as `getTokens(true)` does. With no signed-in user, or
  when the refresh fails (the expired token is never sent), no header is added.
- On an axios instance you already own, a request interceptor you added before `attachAuth` runs
  after the token one (axios runs request interceptors last-added first). If it rewrites `baseURL`
  or `url`, the request goes where it points, with the token decided for the URL before the rewrite.
  Add such interceptors after `attachAuth`, or set the header in them yourself.
- Requires axios 1.x. On 0.27.x the interceptor cannot see a client default
  `defaults.headers.common.Authorization`, so the token replaces it.
- In a cookie app the same requests go with credentials and `X-Passflow-CSRF: 1` instead of a token. Your
  backend must allow both: see [docs/cookie-delivery.md](docs/cookie-delivery.md#your-own-backend). In a tab
  whose session has ended they reject and are not sent.
- A BFF session holds no access token in the page, so nothing is added there. In a tab whose session has
  ended these requests reject and are not sent, as in a cookie app.

### Token refresh across tabs

Every refresh in a `Passflow` instance (`refreshToken()`, `getTokens(true)`,
`getTokensWithRefresh()`, the refresh before an SDK API call whose access token expires within
30 s, and the step-up commit) goes through one refresh controller. In a browser it coordinates
with the other tabs of the origin, so the engine's one-time refresh tokens are never replayed:

- **One refresh at a time.** One tab refreshes under the Web Lock `passflow-refresh`; the others
  adopt its result through the `BroadcastChannel` `passflow-auth`. In cookie and BFF modes a second tab
  may still send a refresh of its own afterwards, with the new cookie.
- **Compare-and-set save.** An answer is saved only if storage still holds the token that was
  sent; a late answer never rolls a newer token back.
- **Failures are classified.** Network errors, timeouts, 429 and 5xx keep the tokens and retry
  on one shared schedule: 1, 3, 10, 30 s, then every 60 s, plus up to 20 % jitter, never sooner
  than a `Retry-After`. Authentication failures end the session after `refreshStrikes` (default
  3); a terminal one (`error.token.access_ended`, or a device-key error) ends it at once, whatever
  the count, and so does `error.token.blocked` (the token was already used or its session is over); in a
  cookie app `error.api.request.token.invalid` does too.
- **Events.** `RefreshFailing` once when an outage starts, `RefreshRecovered` once when it ends,
  `Refresh` with `source: 'refresh' | 'upgrade' | 'adopted'`, `SessionExpired` only for a real end,
  and exactly one `SignOut` per sign-out in every tab of the user.

```javascript
const passflow = new Passflow({
  appId: "your-app-id",
  refreshCoordination: "web-locks", // default; 'none' or a custom coordinator
  refreshStrikes: 3, // default
});

// Not at once: when somebody signs in in another tab, "session:expired" (reason "identity_changed")
// or "signout" can come just before the "signin" of that user in this tab.
const goToSignInIfSignedOut = () =>
  setTimeout(() => {
    if (!passflow.isAuthenticated()) goToSignIn();
  }, 1000);

passflow.subscribe({
  onAuthChange: (event) => {
    if (event === "refresh:failing") showNotice("Reconnecting…"); // tokens are kept
    if (event === "refresh:recovered") hideNotice();
    if (event === "session:expired" || event === "signout") goToSignInIfSignedOut();
  },
});

// On SPA teardown (never called by the SDK itself):
passflow.dispose();
```

With `refreshCoordination: 'none'` tabs do not coordinate: each refreshes on its own, and in cookie and
BFF modes a sign-out in one tab may not be noticed in the others.

Without `navigator.locks` or `BroadcastChannel` each tab refreshes on its own, still with the
compare-and-set save, and the SDK writes one `[passflow]` warning at the first refresh. Cookie and
BFF modes use the same lock, schedule and strikes.

The full contract (options, exact event payloads and order, the classification table, the exact
retry schedule and what resets it, the wire protocol, fallback, cookie/BFF, and migration from
0.20.1) is in [docs/token-refresh.md](docs/token-refresh.md).

## Tenant Management

```javascript
// Create a new tenant
const createTenant = async () => {
  try {
    const response = await passflow.createTenant("My Organization", true);
    console.log("Tenant created", response);
  } catch (error) {
    console.error("Tenant creation failed", error);
  }
};

// Join a tenant via invitation: the session goes on with the same refresh token
const joinTenant = async (invitationToken) => {
  try {
    const response = await passflow.joinInvitation(invitationToken);
    console.log("Joined tenant", response);
  } catch (error) {
    console.error("Joining tenant failed", error);
  }
};
```

## Invitation Management

```javascript
// Invite a user by email. To get a link to share instead, pass send_to_email: false and read invitation.link
const requestInvite = async () => {
  try {
    const invitation = await passflow.requestInviteLink({
      email: "newuser@example.com", // only an account with this email can join
      tenant: "tenant-id", // optional
      group: "group-id", // optional
      role: "role-name", // optional
      callback: "https://yourapp.com/onboarding", // optional
      send_to_email: true, // optional, default: true with an email or a destination_email, false without
    });
    // isBankLockHeld is exported by "@passflow/core"
    console.log(
      isBankLockHeld(invitation) ? "Invitation waits for approval" : "Invitation sent",
      invitation,
    );
  } catch (error) {
    console.error("Creating the invitation failed", error);
  }
};

// Email an open invitation. Anyone who has the link can join, and the first person who uses it does.
// To invite one person, use email as above. Needs Passflow v0.215.0 or later
const requestOpenInvite = async () => {
  try {
    const invitation = await passflow.requestInviteLink({
      destination_email: "team@example.com", // not together with email
      tenant: "tenant-id", // optional
    });
    console.log(
      isBankLockHeld(invitation) ? "Invitation waits for approval" : "Invitation sent",
      invitation,
    );
  } catch (error) {
    console.error("Creating the invitation failed", error);
  }
};

// Get all active invitations
const getInvitations = async () => {
  try {
    const invitations = await passflow.getInvitations({
      tenant_id: "tenant-id", // optional
      group_id: "group-id", // optional
      skip: 0, // optional
      limit: 10, // optional
    });
    console.log("Active invitations", invitations);
  } catch (error) {
    console.error("Getting invitations failed", error);
  }
};

// Delete an invitation
const deleteInvitation = async (token) => {
  try {
    await passflow.deleteInvitation(token);
    console.log("Invitation deleted");
  } catch (error) {
    console.error("Deleting invitation failed", error);
  }
};
```

## Events and Subscriptions

```javascript
// Define a subscriber
const subscriber = {
  onAuthChange: (eventType, source) => {
    console.log(`Auth event: ${eventType}`, source);

    // Handle different event types
    switch (eventType) {
      case "signin":
        // Handle sign in. source.source is "federated-landing" only when this tab
        // took a federated redirect's landing and exchanged its code.
        break;
      case "signout":
        // Handle sign out
        break;
      case "register":
        // Handle registration
        break;
      case "error":
        // Handle error
        break;
      case "refresh":
        // Handle token refresh
        break;
      case "email-verification:required":
        // signIn, signUp, resetPassword or joinInvitation is waiting for the email to be proven.
        // source: { email?, challengeId?, operation: "sign-up" | "sign-in" | "reset-password" | "join-invitation" }
        // challengeId is set when a code was emailed (finish with verifyEmailCode),
        // and absent when a link was emailed instead. email is set when the SDK knows it.
        break;
    }
  },
};

// Subscribe to all events
passflow.subscribe(subscriber);

// Subscribe to specific events
passflow.subscribe(subscriber, ["signin", "signout"]);

// Unsubscribe from all events
passflow.unsubscribe(subscriber);

// Unsubscribe from specific events
passflow.unsubscribe(subscriber, ["error"]);
```

## Error Handling

Errors thrown by the SDK are typically instances of `PassflowError` which include details about the error:

```javascript
try {
  await passflow.signIn({
    email: "user@example.com",
    password: "wrong-password",
  });
} catch (error) {
  if (error instanceof PassflowError) {
    console.error(`Error ID: ${error.id}`);
    console.error(`Error Message: ${error.message}`);
    console.error(`Status Code: ${error.status}`);
    console.error(`Location: ${error.location}`);
    console.error(`Time: ${error.time}`);
  } else {
    console.error("Unknown error:", error);
  }
}
```

### Password change required

A password sign-in for a user who must change the password first rejects with
`PassflowPasswordChangeRequiredError` (a `PassflowError`, status 403, id
`error.api.password.change.required`, exported as `PASSWORD_CHANGE_REQUIRED_ERROR_ID`). No token
comes with it.

### Code send refused

A call that sends a code (`requestChallenge`, `switchToAlternative`, `startRecoveryCodesByCode`,
`completeRecoveryCodesByCode`, `requestAddressChangeProof`, `updateProfile`) can be refused with 429:

- `PassflowSmsQuotaExceededError` (id `error.2fa.sms.quota.exceeded`,
  `TWO_FACTOR_SMS_QUOTA_EXCEEDED_ERROR_ID`): the user's monthly text quota is spent. Offer another
  method.
- `PassflowSendLimitError` (id `error.2fa.rate_limit_exceeded`, `TWO_FACTOR_SEND_LIMIT_ERROR_ID`):
  the app's send limit is spent. `retryAfter` is the seconds to wait, or `undefined` when the server
  sent no `Retry-After`. On `updateProfile` it can also come from the proof check: too many wrong
  codes, not a spent send limit.

Any other 429 on these calls rejects with the raw axios error, as on every other call.

### Recovery codes step-up required

`startRecoveryCodesByCode` and `completeRecoveryCodesByCode` below level 2 reject with
`PassflowRecoveryCodesStepUpRequiredError` (status 403, id
`error.2fa.recovery_codes.step_up_required`, `RECOVERY_CODES_STEP_UP_REQUIRED_ERROR_ID`), unless an
installed step-up handles it. Its `challenge` is the RFC 9470 challenge, at least
`{ acrValues: '2', requiredLevel: 2, status: 403 }`. Step up or sign in again, then repeat the call.

### Bank-lock step-up required

`passflow.bankLock.veto` below level 2 (a 401 with an empty body) and `passflow.bankLock.addKey`
without a level-2 sign-in in the last 10 minutes (403, id `error.banklock.key.step_up_required`,
`BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID`) reject with `PassflowBankLockStepUpRequiredError`, unless
an installed step-up handles it. The veto's error has id `error.http.401`. Its `challenge` is the
RFC 9470 challenge: `acrValues` `'2'` and `requiredLevel` 2, and on the key add also `maxAge` 600.
Step up or sign in again, then repeat the call. Every other bank-lock error is a `PassflowError` with
the server's id and status; see `docs/bank-lock.md`.

### Address change proof required

`updateProfile` that changes `email` or `phone_number` without a proof that holds rejects with
`PassflowAddressChangeProofRequiredError` (status 403, id
`error.user.address.change.proof.required`, `ADDRESS_CHANGE_PROOF_REQUIRED_ERROR_ID`). Get a code
with `requestAddressChangeProof`, or use a TOTP or recovery code, and save again with the proof.

### Service unavailable

In a browser, when the Passflow API cannot be reached or its gateway answers 502, 503 or 504 itself,
an SDK API call rejects with one `PassflowError`:

- `id`: `error.service.unavailable`, exported as `SERVICE_UNAVAILABLE_ERROR_ID`
- `message`: `Passflow is temporarily unavailable. Please try again in a moment.`, exported as
  `SERVICE_UNAVAILABLE_MESSAGE`
- `status`: the gateway status (502, 503 or 504), or `0` when no answer arrived
- `cause`: the underlying network error, without the request's config, body or headers

```typescript
import { PassflowError, SERVICE_UNAVAILABLE_ERROR_ID } from "@passflow/core";

try {
  await passflow.signIn({ email: "user@example.com", password: "secret" });
} catch (e) {
  if (e instanceof PassflowError && e.id === SERVICE_UNAVAILABLE_ERROR_ID) {
    showBanner(e.message);
  }
}
```

It also covers a device that is offline and a request the browser blocked (a gateway answer with no
CORS headers). The call is not retried; token refresh keeps its own retry schedule. A tab that
joins another tab's failed token refresh gets `error.refresh.unavailable` instead (see
[docs/token-refresh.md](docs/token-refresh.md)). An error the Passflow server wrote keeps its own
id, even with status 503. Calls that wrap their errors in a result object report it in that shape.

## API Reference

### Passflow Class

The main class that provides access to all functionality of the SDK.

#### Constructor

```typescript
constructor(config: PassflowConfig)
```

Configuration options:

- `url`: The URL of the Passflow service (default: 'https://auth.passflow.cloud')
- `appId`: Your application ID
- `scopes`: Token scopes to request (default: ['openid', 'offline', 'email', 'profile', 'tenant:all']).
  The ID token carries profile claims (`name`, `given_name`, `family_name`, `picture` and the
  like) only with `profile`: an app that passes its own list without `profile` gets none.
- `createTenantForNewUser`: Whether to create a tenant for new users (default: false)
- `parseQueryParams`: Whether to parse tokens from URL query parameters (default: false)
- `deferFederatedLanding`: Leave a federated `?code=` landing to `completeFederatedLanding()` (default: false)
- `keyStoragePrefix`: Prefix for localStorage keys
- `federatedSignInMode`: When a Google sign-in uses the browser's account picker: `'native'`, `'redirect'` or
  `'native-then-redirect'` (default: 'native', see [Google's account picker](#googles-account-picker))

#### Methods

**Authentication Methods**

| Method                                                     | Description                            |
| ---------------------------------------------------------- | -------------------------------------- |
| `session({ createSession, expiredSession, doRefresh })`    | Set up session management              |
| `signIn(payload)`                                          | Sign in with email/password            |
| `signUp(payload)`                                          | Register a new user                    |
| `logOut(options?)`                                         | Sign out the current user              |
| `passwordlessSignIn(payload)`                              | Start passwordless authentication      |
| `passwordlessSignInComplete(payload)`                      | Complete passwordless authentication   |
| `federatedAuthWithPopup(provider, redirectUrl, scopes)`    | Sign in with a provider using popup    |
| `federatedAuthWithRedirect(provider, redirectUrl, scopes)` | Sign in with a provider using redirect |
| `googleNativeAvailable()`                                  | Whether this page can use Google's account picker |
| `googleNativeSignIn(payload, options?)`                    | Sign in with Google's account picker   |
| `googleSignInMethod(trigger)`                              | What a Google click or a page open does now |
| `googleSignInNeedsRedirect(error)`                         | Whether a click whose picker failed must redirect at once |
| `ssoCompanyLogin(email)`                                   | Whether an email belongs to a company with its own login |
| `ssoLoginPage(connectionId)`                               | What a company's own login page shows  |
| `ssoWithRedirect(payload, options?)`                       | Sign in through an SSO connection using redirect |
| `passkeyRegister(payload)`                                 | Register a new passkey                 |
| `passkeyAuthenticate(payload)`                             | Authenticate with a passkey            |
| `sendPasswordResetEmail(payload)`                          | Send password reset email              |
| `resetPassword(newPassword, scopes?, resetToken?)`         | Change the password with a reset link. Check the answer with `isPasswordChanged` |
| `verifyEmailCode({ challenge_id, otp })`                   | Finish an email verification step      |
| `waitForPasswordlessSignIn(challengeId, { signal? })`      | Wait for approval on another device, then finish here |
| `getPendingPasswordlessSignIn(challengeId)`                | The match code to show while waiting   |
| `getPasswordlessApproval(challengeId)`                     | What the approving device shows        |
| `decidePasswordlessApproval(challengeId, otp, approve, matchCode?)` | Approve or deny a waiting sign-in |
| `completeFederatedLanding()`                               | Take a federated landing, with `deferFederatedLanding` |

**Account Recovery Methods** (`passflow.recovery`, see [docs/account-recovery.md](docs/account-recovery.md))

| Method                          | Description                                              |
| ------------------------------- | -------------------------------------------------------- |
| `start(who, options?)`          | Email a recovery code                                    |
| `requestAdmin(who, options?)`   | Ask the administrator for help                           |
| `verify(proof)`                 | Send the emailed code, a recovery code or an admin token |
| `sendSecondFactor(method)`      | Send a code for the second factor                        |
| `verifySecondFactor(proof)`     | Send the second factor                                   |
| `addPasskey(options?)`          | Create a passkey as the new login                        |
| `setPassword(password)`         | Set a password as the new login                          |
| `cancel()`                      | Forget the recovery                                      |

**Token Methods**

| Method                     | Description                    |
| -------------------------- | ------------------------------ |
| `isAuthenticated()`        | Check if user is authenticated |
| `getCachedTokens()`        | Get current tokens             |
| `getParsedTokens()`        | Get parsed tokens              |
| `getMembership()`          | Get the session's tenant membership |
| `refreshToken()`           | Refresh the access token       |
| `setTokens(tokens)`        | Replace the stored tokens      |
| `handleTokensRedirect()`   | Handle tokens from redirect    |
| `authRedirect(options)`    | Redirect to hosted sign-in (async, see [Hosted Sign-In](#hosted-sign-in)) |

**Tenant Methods**

| Method                             | Description                  |
| ---------------------------------- | ---------------------------- |
| `createTenant(name, refreshToken)` | Create a new tenant          |
| `joinInvitation(token, scopes)`    | Join a tenant via invitation |

**Invitation Methods**

| Method                       | Description                |
| ---------------------------- | -------------------------- |
| `requestInviteLink(payload)` | Request an invitation link |
| `getInvitations(options)`    | Get all active invitations |
| `deleteInvitation(token)`    | Delete an invitation       |

**Passkey Methods**

| Method                               | Description                   |
| ------------------------------------ | ----------------------------- |
| `getUserPasskeys()`                  | Get all user passkeys         |
| `renameUserPasskey(name, passkeyId)` | Rename a passkey              |
| `deleteUserPasskey(passkeyId)`       | Delete a passkey              |
| `addUserPasskey(options)`            | Add a passkey to user account |

**Device Methods**

| Method          | Description                                                   |
| --------------- | ------------------------------------------------------------- |
| `getDeviceId()` | The id that identifies this browser or device, sent with every request. A read before sign-in, such as the app settings, sends it only when it exists |

**Event Methods**

| Method                            | Description                  |
| --------------------------------- | ---------------------------- |
| `subscribe(subscriber, events)`   | Subscribe to auth events     |
| `unsubscribe(subscriber, events)` | Unsubscribe from auth events |

### Services

The SDK includes several services that handle specific functionality:

- `AuthService`: Handles authentication and session management
- `UserService`: Handles user-related operations
- `TenantService`: Handles tenant operations
- `BankLockService` (`passflow.bankLock`): Handles a tenant's bank-lock requests and the user's bank-lock keys (`docs/bank-lock.md`)
- `RecoveryService` (`passflow.recovery`): Recovers the account of a person who cannot log in (`docs/account-recovery.md`)
- `InvitationService`: Handles invitation operations
- `DeviceService`: Manages device identification
- `TokenService`: Handles token parsing and validation
- `StorageManager`: Manages token storage

### Types

Key types used in the SDK:

#### PassflowConfig

```typescript
type PassflowConfig = {
  url?: string;
  appId?: string;
  scopes?: string[];
  createTenantForNewUser?: boolean;
  parseQueryParams?: boolean;
  deferFederatedLanding?: boolean; // see docs/pkce-sign-in.md
  keyStoragePrefix?: string;
  refreshCoordination?: "web-locks" | "none" | RefreshCoordinator; // see docs/token-refresh.md
  refreshStrikes?: number;
  federatedSignInMode?: "native" | "redirect" | "native-then-redirect"; // see Google's account picker
};
```

#### Tokens

```typescript
type Tokens = {
  access_token: string;
  id_token?: string;
  refresh_token?: string;
  scopes?: string[];
};
```

#### Token

```typescript
type Token = {
  aud: string[];
  exp: number;
  iat: number;
  iss: string;
  jti?: string; // access and refresh tokens; an ID token has none
  sub: string;
  sid?: string;
  type?: string; // `access`, `refresh`, `invite`, ...; an ID token has none
  auth_time?: number;
  acr?: string;
  amr?: string[];
  scope?: string; // the access token's granted scopes, space separated
  client_id?: string;
  email?: string;
  email_verified?: boolean;
  phone_number?: string;
  phone_number_verified?: boolean;
  given_name?: string;
  family_name?: string;
  preferred_username?: string;
  tenants?: TenantClaim[];
  pf_sso?: { connection_id: string; tenant_id?: string }; // after an SSO login, see docs/sso.md
  payload?: unknown;
  membership?: UserMembership; // `tenants`, parsed
};
```

#### PassflowSignInPayload

```typescript
type PassflowSignInPayload = {
  password: string;
  scopes?: string[];
  email?: string;
  phone?: string;
  username?: string;
} & ({ email: string } | { phone: string } | { username: string });
```

#### PassflowSignUpPayload

```typescript
type PassflowSignUpPayload = {
  user: PassflowUserPayload;
  scopes?: string[];
  create_tenant?: boolean;
  anonymous?: boolean;
  invite?: string;
};
```

#### UserMembership

```typescript
type UserMembership = {
  raw: TenantClaim[]; // the `tenants` claim as read
  tenants: TenantMembership[];
};

type TenantMembership = {
  tenant: { id: string; name: string };
  roles: string[]; // the roles of the tenant's root group
  groups: { group: { id: string; name: string }; roles: string[] }[]; // the root group left out
};

// The `tenants` claim, one entry per tenant
type TenantClaim = {
  id: string;
  name: string;
  roles: string[];
  groups: { id: string; name: string; roles: string[] }[];
};
```

#### PassflowEvent

```typescript
enum PassflowEvent {
  SignIn = "signin",
  Register = "register",
  SignOut = "signout",
  Error = "error",
  Refresh = "refresh",
  RefreshStart = "refresh:start",
  RefreshFailing = "refresh:failing",
  RefreshRecovered = "refresh:recovered",
  SessionExpired = "session:expired",
  TokenCacheExpired = "token-cache-expired",
  EmailVerificationRequired = "email-verification:required",
  HostedSessionChanged = "hostedSessionChanged", // see docs/hosted-session.md
  // ...and the sign-in, 2FA and session events; see lib/store.ts
}
```

#### Admin settings secrets

App secrets are write-only and server settings secrets come back masked. The SDK has no admin
client; these exports are for admin UIs that call the admin routes themselves.

```typescript
type AppSettings = {
  // ...
  debug_otp_code_for_registration?: string; // write-only: answers return ""
  debug_otp_code_set?: boolean; // read-only: true when a code is stored
};
type AppSecretName = "debug_otp_code_for_registration" | "webpush_vapid_private_key";
const APP_SECRET_NAMES: readonly AppSecretName[]; // DELETE /admin/apps/{id}/secrets/{name}

type MaskedSecret = string; // "mask://********" or "mask://********/<16 hex>"
const MASKED_SECRET_PREFIX = "mask://";
const SETTINGS_MASKED_VALUE_UNKNOWN_ERROR_ID = "error.server.update.settings.masked.value.unknown";
function isMaskedSecret(value: unknown): value is MaskedSecret;
```

Write, keep and clear rules: [docs/admin-secrets.md](docs/admin-secrets.md).

## Detailed Examples

### Complete Sign In Flow

```javascript
import { Passflow, PassflowError } from "@passflow/core";

// Initialize Passflow
const passflow = new Passflow({
  appId: "your-app-id",
  parseQueryParams: true,
});

// Set up session management
passflow.session({
  createSession: async (tokens) => {
    // Store authentication state
    localStorage.setItem("isAuthenticated", "true");

    // Update UI
    document.getElementById("login-form").style.display = "none";
    document.getElementById("user-dashboard").style.display = "block";
  },
  expiredSession: async () => {
    // Clear authentication state
    localStorage.removeItem("isAuthenticated");

    // Update UI
    document.getElementById("login-form").style.display = "block";
    document.getElementById("user-dashboard").style.display = "none";
  },
  doRefresh: true,
});

// Handle form submission
document
  .getElementById("login-form")
  .addEventListener("submit", async (event) => {
    event.preventDefault();

    const email = document.getElementById("email").value;
    const password = document.getElementById("password").value;

    try {
      await passflow.signIn({ email, password });
      // Login successful - session callback will handle UI update
    } catch (error) {
      if (error instanceof PassflowError) {
        document.getElementById("error-message").textContent = error.message;
      } else {
        document.getElementById("error-message").textContent =
          "An unexpected error occurred";
        console.error(error);
      }
    }
  });

// Handle logout
document.getElementById("logout-button").addEventListener("click", async () => {
  await passflow.logOut();
  // Logout successful - session callback will handle UI update
});

// Check for redirect tokens on page load; SignIn with source "tokens-in-url" reports success
window.addEventListener("load", () => {
  passflow.handleTokensRedirect();
});
```

### Authentication with Passkeys

```javascript
import { Passflow } from "@passflow/core";

// Initialize Passflow
const passflow = new Passflow({
  appId: "your-app-id",
});

// Set up session management
passflow.session({
  createSession: async (tokens) => {
    console.log("Session created", tokens);
  },
  expiredSession: async () => {
    console.log("Session expired");
  },
  doRefresh: true,
});

// Handle passkey registration
document
  .getElementById("register-passkey-button")
  .addEventListener("click", async () => {
    try {
      const email = document.getElementById("email").value;

      await passflow.passkeyRegister({
        passkey_display_name: "My Passkey",
        passkey_username: email,
        relying_party_id: window.location.hostname,
        redirect_url: window.location.origin,
        scopes: ["openid", "offline", "email"],
      });

      alert("Passkey registered successfully!");
    } catch (error) {
      alert(`Passkey registration failed: ${error.message}`);
      console.error(error);
    }
  });

// Handle passkey authentication
document
  .getElementById("login-with-passkey-button")
  .addEventListener("click", async () => {
    try {
      await passflow.passkeyAuthenticate({
        relying_party_id: window.location.hostname,
      });

      alert("Authenticated with passkey successfully!");
    } catch (error) {
      alert(`Passkey authentication failed: ${error.message}`);
      console.error(error);
    }
  });
```

### Multi-tenant Application

`getMembership()` returns the tenants the session's tokens name, and your app chooses which one to use. Each entry has `tenant`, `roles` (the root group's roles) and `groups`. The ID token carries `tenants` when the scopes include `openid` and a tenant scope (`tenant:all` names every tenant the user belongs to, `tenant:<id>` one) and the app's ID-token claim list is the default. The access token carries it only when an app or resource claim list names `tenants`. `undefined` means neither token carries membership, which is also the answer for a user in no tenant (the server omits an empty claim); it does not by itself mean the user has no tenant.

```javascript
import { isBankLockHeld, Passflow, PassflowEvent } from "@passflow/core";

// Initialize Passflow
const passflow = new Passflow({
  appId: "your-app-id",
});

// The tenant this app works in
let currentTenant;

// Every tenant the user belongs to
function getTenants() {
  return passflow.getMembership()?.tenants ?? [];
}

// Your app chooses the tenant. This example takes the first one.
function chooseTenant(tenants) {
  return tenants[0] ?? null;
}

function showTenant() {
  currentTenant = chooseTenant(getTenants());
  if (currentTenant) {
    updateTenantUI();
  } else {
    showCreateTenantUI();
  }
}

// Set up session management
passflow.session({
  createSession: async () => {
    showTenant();
  },
  expiredSession: async () => {
    currentTenant = null;
    showLoginUI();
  },
  doRefresh: true,
});

// Subscribe to auth events
passflow.subscribe({
  onAuthChange: (eventType) => {
    if (
      eventType === PassflowEvent.SignIn ||
      eventType === PassflowEvent.Register
    ) {
      showTenant();
    }
  },
});

// Create tenant function
async function createNewTenant() {
  const tenantName = document.getElementById("tenant-name").value;
  try {
    // true refreshes the tokens, so the new tenant is in the membership
    const created = await passflow.createTenant(tenantName, true);
    currentTenant =
      getTenants().find((m) => m.tenant.id === created.tenant_id) ?? null;
    if (currentTenant) {
      updateTenantUI();
    }
  } catch (error) {
    console.error("Failed to create tenant", error);
    alert(`Failed to create tenant: ${error.message}`);
  }
}

// Invite user function
async function inviteUser() {
  const email = document.getElementById("invite-email").value;
  try {
    // Passflow sends the email. If the app needs the link, call getInvitationLink(invitation.id)
    const invitation = await passflow.requestInviteLink({
      email,
      tenant: currentTenant.tenant.id,
      send_to_email: true,
    });
    alert(
      isBankLockHeld(invitation)
        ? `Invitation to ${email} waits for approval`
        : `Invitation sent to ${email}`,
    );
  } catch (error) {
    console.error("Failed to invite user", error);
    alert(`Failed to invite user: ${error.message}`);
  }
}

// UI update functions
function updateTenantUI() {
  document.getElementById("tenant-name-display").textContent =
    currentTenant.tenant.name;
  document.getElementById("tenant-id-display").textContent =
    currentTenant.tenant.id;
  // The user's roles in the tenant's root group, for display: the server authorizes every call
  document.getElementById("tenant-roles-display").textContent =
    currentTenant.roles.join(", ");
  document.getElementById("tenant-section").style.display = "block";
  document.getElementById("create-tenant-section").style.display = "none";
}

function showCreateTenantUI() {
  document.getElementById("tenant-section").style.display = "none";
  document.getElementById("create-tenant-section").style.display = "block";
}

function showLoginUI() {
  document.getElementById("tenant-section").style.display = "none";
  document.getElementById("create-tenant-section").style.display = "none";
  document.getElementById("login-section").style.display = "block";
}

// Event listeners
document
  .getElementById("create-tenant-form")
  .addEventListener("submit", (e) => {
    e.preventDefault();
    createNewTenant();
  });

document.getElementById("invite-form").addEventListener("submit", (e) => {
  e.preventDefault();
  inviteUser();
});
```
