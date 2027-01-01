# Hosted session

With `hostedSession: true`, the SDK signs the user in to a cookie session and holds no app tokens. The
option is **only for the login page that the Passflow server itself serves**. The server answers a
sign-in there with an HttpOnly cookie in place of tokens.

An app on any other origin must not set it: the app needs tokens, and its sign-in rejects with
`error.hosted_session.unexpected_tokens`. Such an app sends its users to the login page with
`authRedirect()` (see [pkce-sign-in.md](pkce-sign-in.md)).

The option is off by default and needs `@passflow/core` 0.56.0 or later. Off,
`passflow.hostedSession` is `undefined` and nothing on this page applies.

## Set up the page

```typescript
import { Passflow, PassflowEvent } from '@passflow/core';

const passflow = new Passflow({ url: window.location.origin, appId, hostedSession: true });

passflow.subscribe(
  {
    onAuthChange(event, payload) {
      if (event === PassflowEvent.HostedSessionChanged) render(passflow.hostedSession?.state);
      if (event === PassflowEvent.TwoFactorRequired) askForSecondFactor();
      if (event === PassflowEvent.EmailVerificationRequired) askForEmailCode(payload);
      if (event === PassflowEvent.Error) showError(payload);
    },
  },
  [
    PassflowEvent.HostedSessionChanged,
    PassflowEvent.TwoFactorRequired,
    PassflowEvent.EmailVerificationRequired,
    PassflowEvent.Error,
  ],
);

passflow.completeFederatedLanding(); // takes a federated sign-in that returned to this page
await passflow.hostedSession?.refresh(); // reads who is signed in
```

The constructor makes no request, and the state starts at `loading`. The page makes both calls at the
end itself: nothing reads the session or takes a landing for it. Subscribe first, because some landings
send their event before `completeFederatedLanding()` returns.

The option is read once, in the constructor. `tokenExchange` and `refreshCoordination` are ignored
with it. `url` can carry a path prefix; left out, it is the default Passflow server.

## The state

`passflow.hostedSession.state` is what was read last. `isAuthenticated()` is true only for `signed-in`.

| `status` | Meaning | What the page does |
|---|---|---|
| `loading` | Not read yet, or read again after an error | Wait |
| `signed-in` | `session` says who | Continue |
| `signed-out` | The server has no live session for the cookie | Show the sign-in form |
| `error` | The read failed; `error` is a `PassflowError` | Show "try again". Do not treat it as signed out |

```typescript
interface HostedSessionInfo {
  sub: string;
  acr: string;       // the level reached, such as '1' or '2'
  amr: string[];
  methods: string[];
  authTime: number;  // seconds
  expiresAt: number; // seconds
  appId?: string;    // the server's default login app; absent when the server names none
  account?: string;  // email, else username, phone or display name, not masked; from server v0.182.2, else absent
}
```

`refresh()` sends `POST /auth/session/info` and resolves with the new state. It never rejects.

- Only HTTP 401 together with `error.api.hosted_session.required` gives `signed-out`. Any other failure
  gives `error`: another 401, a 429, a 5xx, a network error or a body that is not a session.
- The old state stays until the answer arrives, except that `error` goes back to `loading`.
- When two reads overlap, the one started last decides, and both calls resolve with its result.
- There is no timer and no retry. Other tabs are not told: a sign-out there shows at the next request.

`HostedSessionChanged` (`'hostedSessionChanged'`, payload `{ state }`) fires on every change and on every
successful read, also when the same user is still signed in.

## Sign-in

Call the usual methods: `signIn`, `signUp`, passkeys, security keys, passwordless and the others. On a
PKCE app the SDK still sends the proof key and exchanges the code. The answer then says what comes next:

| Answer | What the SDK does | What the page does |
|---|---|---|
| `hosted_session: true` | Reads the session, sends `SignIn` (after `Register` for a registration), then resolves | Continue; `isAuthenticated()` is already true in the listener |
| `hosted_session: true` with `redirect_url` | The same; `resetPassword` can answer this when it finishes a sign-up from an emailed link, and on an older server | Go to `redirect_url` |
| `redirect_url` alone | Resolves, with no read and no `SignIn` | Go to `redirect_url` |
| `status: 'password_changed'` | Resolves, with no read and no `SignIn`; only `resetPassword` answers this ([account-recovery.md](account-recovery.md#password-reset)) | Show the login, also when `isAuthenticated()` is still true: the server ends the sessions of the person whose password changed. Keep `redirect_url`, if there is one, for after it |
| `form_post` | Resolves, with no read and no `SignIn` | Submit `form_post.fields` as a form to `form_post.action` |
| `tfa_token` | Sends `TwoFactorRequired` | Ask for the second factor |
| `email_verification_required` | Sends `EmailVerificationRequired` | Finish with `verifyEmailCode`, if a code was sent |

`redirect_url` alone and `form_post` end a sign-in for a request at `/oidc/authorize` that another Passflow app or
an OAuth app sent (`parent_challenge_id`). The second-factor calls can answer them too. `waitForPasswordlessSignIn` resolves with
status `signed-in` for them, so check its `tokens` for `redirect_url` or `form_post` before you read the state.

```typescript
const answer = await passflow.verifyTwoFactor(code);
if (answer.form_post) submitForm(answer.form_post);
else if (answer.redirect_url) window.location.assign(answer.redirect_url);
else showAccount();
```

A sign-in whose session cannot be read afterwards rejects with the read's error and sends no `SignIn`.
When that read says `signed-out`, the id is `error.api.hosted_session.required`: the browser did not keep the cookie.

In the `SignIn` payload, `tokens` is the server's answer and holds no token; `parsedTokens` is `undefined`.
The callbacks of `session()` never run.

**Second factor.** The step token stays in memory. Another `Passflow` instance on the page can finish
the step, and a reload loses it: the user signs in again. Complete the step with `verifyTwoFactor`,
`useTwoFactorRecoveryCode`, `twoFactor.verifyV2` or, for a user who enrols at this sign-in,
`confirmTwoFactorEnrollment` with `completeLogin: true`. Do not call `twoFactor.verify()` or
`twoFactor.useRecoveryCode()` directly: they send no `SignIn` and enrol no device key.
`twoFactor.confirmEnrollment()` with `completeLogin` does both.

With `completeLogin`, show the recovery codes in `beforeSignIn`: the session is read and `SignIn` is sent only
after it settles. The session cookie is already set by then, so a reload during it is signed in and the codes
are gone from the page. Do not call `hostedSession.refresh()` until it settles: that shows the user as signed in.

**Invitations.** `joinInvitation` answers `{ tenant_id }` and does not read the session. A join that also
proves the user's email ends the session on the server; the next request then turns the state `signed-out`.

## Landings

Only `completeFederatedLanding()` takes a landing. The constructor never does, also with
`parseQueryParams: true`, and `handleTokensRedirect()` reads only `?error=`.

| In the URL | Outcome, by event |
|---|---|
| `?code=&user_state=`, from a sign-in this tab started | `SignIn` with `source: 'federated-landing'`, or `TwoFactorRequired` |
| `#tfa_token=` | `TwoFactorRequired` |
| `#challenge_id=&email_verification_required=true` | `EmailVerificationRequired`; finish with `verifyEmailCode` |
| Any other `?code=` | `Error` with operation `federated.redirect`: this tab cannot exchange it |

It returns `true` for each of these and removes what it took from the URL. Other parameters stay. On
`false` the URL is unchanged and no event follows. An instance with no `appId` leaves a `?code=` in place
for the one that has it.

A code exchange that ends in neither a session nor a second factor also sends `Error` with operation
`federated.redirect`. App tokens in the URL are ignored and left there.

## Requests

Every request to the Passflow server goes with the cookie and these headers. A value you set yourself stays.

| Header | Value |
|---|---|
| `X-Passflow-CSRF` | `1` |
| `X-Passflow-DeviceId` | The browser's device id |
| `X-Passflow-Clientid` | The config's `appId`. Step-up, device-key enrolment and the helpers below use the session's `appId` once it is read |

`withAuth`, `attachAuth` and `createClient` add the same, and never a token. They do so only for the
Passflow server's origin; `origins` has no effect. The SDK sends an `Authorization` header only for a second-factor
step, a set-up link, a reset link and the steps of an account recovery, each with its own short-lived token.

### `hostedSession.fetch(path, init?)`

One request as the signed-in user, for the session's app:

```typescript
const response = await passflow.hostedSession?.fetch('/user/device/push', {
  method: 'PUT',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(registration),
});
```

- It resolves with the raw `Response`, whatever its status, and opens no step-up.
- `path` starts with `/` and goes after the config's `url`.
- An `Authorization` header in `init` is dropped, and a redirect rejects.
- It rejects with `error.hosted_session.unsupported`, and sends nothing, when nobody is signed in, the
  session has no `appId`, or `path` does not start with `/`.

## When a 401 ends the session

Two answers turn the state `signed-out`:

1. 401 `error.api.hosted_session.required`, on any request.
2. 401 `error.api.request.token.invalid`, on a request that had no `Authorization` header. The server
   answers this when the cookie is gone, for example after a sign-out in another tab.

Any other 401 leaves the state alone: a step-up challenge, a wrong code, a refused passkey. The rule covers the
SDK's own calls, the three helpers and `hostedSession.fetch`. The caller always gets the 401 with a
readable body, and nothing is sent again. `refresh()` has its own rule, in [The state](#the-state).

## Step-up

`passflow.upgrade` and `passflow.hostedUpgrade` are the same object, and it raises the cookie session's
level. Install a prompt with `upgrade.enable({ prompt })` as in any app. After the user proves the
factor, the SDK reads the session again and repeats the refused request once.

A request is repeated only for the person who sent it. The SDK notes who is signed in when a request goes
out, on its own calls, `withAuth`, `attachAuth` and `createClient`. When the answer asks for a step-up and
that person is unknown, or somebody else is signed in by then, no prompt opens and nothing is sent: the
call rejects with `UpgradeSessionChangedError`.

"No prompt when somebody else is signed in" holds once the page has read the new person. Until then the
prompt can open; the read after the step-up finds the change, and the request is not repeated.

**So wait for `signed-in` before a call that can need a step-up.**

```typescript
const state = await passflow.hostedSession?.refresh();
if (state?.status === 'signed-in') {
  await passflow.bankLock.addKey('Desk key'); // may open the step-up prompt
}
```

`upgrade()` and `upgrade.elevate()` have no request to repeat. On a page that never reads the session they
work and read nothing. One that began before the first read finished has nobody to compare with, so it
rejects with the same error once the session is read.

The error (`code: 'upgrade_session_changed'`) also means that the user signed out during the step-up, that
another user signed in, or that the read after the step-up failed. In the last case `cause` is the read's error.
`withAuth` rejects with it too, in place of answering the first 401 or 403.

`upgrade({ acrValues, maxAge })` is met by the level alone: a step-up raises `acr` and does not move `authTime`.

## Calls that are not available

Each fails with a `PassflowError`, id `error.hosted_session.unsupported`, before any request or navigation:

| Call | How it fails |
|---|---|
| `setTokens()`, `reset()`, `federatedAuthWithPopup()` | Throws |
| `refreshToken()`, `logOut()`, `authRedirect()` | Rejects |
| `createTenant(name, true)` | Rejects; no tenant is created |
| `enrolDeviceKey()` when the session has no `appId` | Rejects, with one `Error` event |
| `hostedSession.fetch()` as listed [above](#hostedsessionfetchpath-init) | Rejects |

The server accepts the session cookie only on the routes that its login page needs: bank-lock keys and
requests, the device key, push registration, `joinInvitation`, the second-factor status and methods, and trusted
devices. Any other account call, such as `createTenant(name)`, answers 401
`error.api.request.token.invalid`, and [that turns the state `signed-out`](#when-a-401-ends-the-session).
Do not make such calls from this page.

`logOut()` does not end the cookie session. For federated sign-in use `federatedAuthWithRedirect()`, and for
[SSO](sso.md) `ssoWithRedirect()`. `completeFederatedLanding()` takes the landing of both.
`getTokens()`, `getParsedTokens()` and the other token readers answer as if no token is stored.

## What the browser stores

| Where | What |
|---|---|
| `localStorage` | The device id |
| `sessionStorage` | The proof key of a PKCE sign-in in progress, and a pending passwordless sign-in |
| IndexedDB | The device key, only with `deviceKey: true` ([device-key.md](device-key.md)) |

App tokens stored earlier on the same origin are neither used nor deleted. The session cookie is
HttpOnly, so no script can read it.

## Troubleshooting

| What you see | Cause and fix |
|---|---|
| The state stays `loading` | The page never called `hostedSession.refresh()` |
| `error.hosted_session.unexpected_tokens` | An answer carried an access, refresh or ID token; a failed answer counts too. The page is not on the Passflow server's origin, or the server is misconfigured. Nothing is stored, and the error holds no token |
| The page looks signed out for no reason | A route that does not accept the cookie answers 401 `error.api.request.token.invalid` even with a live session, and that ends it here. Look at the last 401 |
| A federated sign-in does nothing | The page did not call `completeFederatedLanding()`, or subscribed after it |
| `UpgradeSessionChangedError` and no prompt | The request went out before the session was read, or somebody else signed in before its answer came. Wait for `signed-in`, then call again |
| `UpgradeSessionChangedError` from an axios client of your own, always | The client lost what the SDK noted on the request config: it has no request interceptors, or one of yours replaces the config with a new object. Return the config you were given, or a copy made with `{ ...config }` |
