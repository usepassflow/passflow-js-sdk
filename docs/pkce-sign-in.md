# Passwordless and federated sign-in on PKCE apps

What a host app must handle when an app has PKCE on. The SDK reads the app's setting and sends the
proof key itself, so the calls you already make stay the same. Apps with PKCE off behave as before:
no match code, no stored proof key, and the same requests.

Two names below:

- **Tab A** is the tab that called `passwordlessSignIn`. It holds the proof key and is the only place
  the sign-in can finish.
- **Device B** is wherever the user opens the emailed link. It only approves or denies, and it never
  gets tokens.

## OTP typed in tab A

`passwordlessSignIn` and `passwordlessSignInComplete` work as they did. `passwordlessSignInComplete`
now redeems the server's code in the background and answers with a new token pair, or a `tfa_token`
when a second factor is owed.

Complete the sign-in in the tab that started it. A code entered in another tab reaches the server,
but its answer cannot be redeemed there: the call throws and the user starts again.

## Magic link: approve on any device

`passwordlessSignIn` answers with `match_code`, a 4-digit code. Tab A shows it and waits. On device
B, the user opens the link, reads what is being approved, and types that code.

```typescript
const { challenge_id } = await passflow.passwordlessSignIn({
  email: "user@example.com",
  challenge_type: "magic_link",
  redirect_url: "https://yourapp.com/auth/callback",
});

const pending = passflow.getPendingPasswordlessSignIn(challenge_id);
if (pending) {
  showCode(pending.matchCode); // "Open the link we sent on any device and enter this code"

  const controller = new AbortController();
  const result = await passflow.waitForPasswordlessSignIn(challenge_id, {
    signal: controller.signal,
  });
} else {
  // No approval step: PKCE off, an older server, or an unknown user. Show "check your email".
}
```

Do not put the `passwordlessSignIn` answer into a URL as it is: it holds `match_code`.

### Tab A: `getPendingPasswordlessSignIn(challengeId)`

Returns `{ matchCode, expiresAt }`, with `expiresAt` in epoch milliseconds. Returns `undefined` unless
this tab's stored sign-in names that challenge and holds a match code.

### Tab A: `waitForPasswordlessSignIn(challengeId, options?)`

Polls every 3 s until the challenge expires. Network errors, 429, 5xx and unreadable answers keep
polling, so a phone changing networks only makes the sign-in land late.

| Result `status` | What happened | What the host does |
|---|---|---|
| `signed-in` | Tokens are applied and `SignIn` was emitted. `tokens` holds the new token pair. | Continue into the app. |
| `second-factor-required` | `TwoFactorRequired` was emitted. | Ask for the factor in tab A. |
| `denied` | Device B denied, or too many wrong answers. | "This sign-in was denied. Start again." |
| `expired` | The challenge ran out before it was redeemed. | "This link expired. Start again." |
| `completed` | The row was already used. This never means a session exists. | "This sign-in was already used. Start again." |

The method rejects in two other cases:

- **Abort.** It rejects with `signal.reason`, emits no `Error` and keeps the stored sign-in, so a later
  call can wait again. Once the approval has been read, the exchange finishes regardless of the signal.
- **Failure.** It rejects with a plain error and emits one `Error` with operation `passwordless.wait`:
  a 4xx on the poll, a failed exchange, or a lost or replaced record. Show "Sign-in failed. Start again."

Run one wait at a time for a challenge. The SDK does not coordinate two waits.

### Device B: the link

The email link carries `challenge_id`, `otp` and `flow=approval`. When `flow` is `approval`, show an
approve screen and do not call `passwordlessSignInComplete`: the server refuses it for this row with
`error.auth.passwordless.approval.unavailable`, and nothing is spent. A link with no `flow` works as
it did.

### Device B: `getPasswordlessApproval(challengeId)`

Answers what to show. It takes no OTP, changes nothing on the server, and holds no identity and never
the match code, so a mail scanner opening the link has no effect.

```typescript
type PasswordlessApprovalInfo = {
  state: "pending" | "approved" | "denied" | "expired" | "completed";
  app_name: string;
  requested_at: string;
  expires_at: string;
  browser: string;
  os: string;
  location: { city: string; country: string } | null;
  attempts_left: number;
};
```

### Device B: `decidePasswordlessApproval(challengeId, otp, approve, matchCode?)`

Approving needs the OTP from the link and the code typed from tab A. Denying needs only the OTP. It
resolves with no value; tab A sees the outcome on its next poll.

| `PassflowError.id` | Meaning |
|---|---|
| `error.auth.passwordless.approval.invalid` | Unknown challenge or wrong OTP. Counted. |
| `error.auth.passwordless.approval.match.invalid` | Wrong match code. Counted. Re-read `attempts_left`. |
| `error.auth.passwordless.approval.attempts` | Five wrong answers. The sign-in is denied. |
| `error.auth.passwordless.approval.unavailable` | The app is inactive or PKCE is off, or the challenge has no approval step. |
| `error.otp.expired` | The link expired. |
| `error.otp.already.used` | Already decided (status 409). |
| `error.passwordless.approval` | No usable answer (status 0): a 429 with no error body. Try again later. |
| `error.service.unavailable` | Passflow could not be reached (status 0) or its gateway answered 502/503/504 itself. Try again in a moment. The same id replaces the call's own id on every passwordless and PKCE call. |

Failures of both device B calls emit one `Error` with operation `passwordless.approval`.

### Same browser

A second tab in the same browser is device B like any other. It shows the approve screen, the user
types the code, and tab A finishes. The second tab does not sign in by itself, so tell the user to
return to the tab that started sign-in.

### When tab A loses the record

Tab A keeps one record, in memory and `sessionStorage`. There is nothing to recover from when it is
gone: show "Start again".

| Event | Effect |
|---|---|
| Reload of tab A | The record survives; call `waitForPasswordlessSignIn` again. |
| New `passwordlessSignIn` in the tab, Resend included | Replaces the record. A wait on the old challenge rejects; wait on the new `challenge_id`. |
| `logOut()` in this tab | Deletes the record. A running wait rejects. |
| Tab closed, or a React Native relaunch (memory only) | Nobody can finish. The challenge expires. |
| Wrong OTP on `passwordlessSignInComplete` | The record stays, so the user can try again. |

## Federated sign-in

`federatedAuthWithRedirect` still returns `void`, but it now **navigates asynchronously**, because
the proof key takes a moment to compute. Do not run code after the call that assumes the page is
leaving, and listen for failures:

- A missing `appId` still throws synchronously.
- Any later failure emits `Error` with operation `federated.redirect`, and the page stays.

`ssoWithRedirect` keeps its verifier and lands the same way, but a failed start has operation `sso.redirect`.
See [sso.md](sso.md).

`federatedAuthWithPopup` finishes in the opening tab as before. If the browser blocks the popup, the
SDK falls back to a redirect, so a popup host's `redirect_url` page must also handle a landing. On a
PKCE app the popup's callback must carry a code; a callback with tokens instead (query or fragment) is
refused with an `Error` with operation `tokens.from-url` and code `TOKENS_IN_URL_NOT_ALLOWED`. Core
accepts URL tokens only for apps in Simple mode (`pkce_enabled: false`).

### The landing

The server sends the browser back with `?code=&user_state=`. The tab that started the sign-in holds
the verifier for 10 minutes, and redeems the code on the landing:

- With `parseQueryParams: true` the constructor takes the landing; otherwise `handleTokensRedirect()`
  does. `handleTokensRedirect()` stays sync and returns `undefined` here.
- `code` and `user_state` leave the URL. Other parameters, such as `appid` and `redirectto`, stay.
- The exchange runs in the background. Subscribing right after construction still hears the outcome:

| Event | Meaning |
|---|---|
| `SignIn` with `source: 'federated-landing'` | This tab took the landing and exchanged its code. No other `SignIn` carries `source`. |
| `TwoFactorRequired` | A second factor is owed. Ask for it on this page. |
| `Error` with operation `federated.redirect` | The exchange failed. Show "Sign-in failed. Start again." There is no retry. |

A `?code=` this tab did not ask for changes nothing: with no stored verifier or an expired one, the URL
stays as it is, nothing is exchanged and no `SignIn` fires. Treat `source` as the signal for anything
you do after a landing, never the URL. Landing on another origin or in another tab has the same result.

### `deferFederatedLanding` and `completeFederatedLanding()`

A host that builds its `Passflow` instance during render may have that instance thrown away, as React
StrictMode does. Taking the landing there would spend the code on the discarded instance. Set
`deferFederatedLanding: true`, and run the landing from code that runs once the instance is kept:

```typescript
const passflow = new Passflow({ appId, parseQueryParams: true, deferFederatedLanding: true });

// Later, for example in an effect:
passflow.subscribe(subscriber, [PassflowEvent.SignIn, PassflowEvent.TwoFactorRequired, PassflowEvent.Error]);
const taken = passflow.completeFederatedLanding();
```

With the option on, neither the constructor nor `handleTokensRedirect()` takes a `?code=` landing, and
`completeFederatedLanding()` is the only thing that does. Token and `#tfa_token` landings keep their
path either way.

A federated sign-in that owes a second factor can land with `#tfa_token=` in place of `?code=`, in the
redirect and in the popup. The sign-in's verifier is then kept for the second factor: its completion
answers with a code, which the SDK exchanges with that verifier before `SignIn` fires.

`completeFederatedLanding()` returns `true` when the exchange began, once per landing. On `false`, the
URL and the stored verifier are unchanged, so an instance that has its app id can still take the
landing. An instance with no `appId` yet always answers `false`.

With `hostedSession: true` only `completeFederatedLanding()` takes a landing, whatever
`deferFederatedLanding` says, and it takes more kinds of them: see
[hosted-session.md](hosted-session.md#landings).

## Hosted sign-in

On every app, PKCE on or off, `authRedirect()` starts an authorization-code request with PKCE at
`/oidc/authorize`, and hosted sign-in returns an authorization code (`?code=&state=`). The proof key,
`state`, `nonce`, client id, redirect URI, scopes and your own `state` stay in this tab's sessionStorage
(`passflow_oidc_pkce`) for 10 minutes; a newer start in the same tab replaces them.

An app that delivers its tokens in cookies is refused before any redirect: `authRedirect()` rejects with
`PassflowOidcError` `COOKIE_DELIVERY_NOT_SUPPORTED`, with or without `acrValues` and `maxAge`. Use the app's own
sign-in form, and `passflow.upgrade` to step up. The refusal needs a server that sends
`token_delivery` in the app settings: see [cookie-delivery.md](cookie-delivery.md#hosted-sign-in-is-refused).

The landing is taken where the federated landing is: by the constructor under `parseQueryParams`, by
`handleTokensRedirect()`, or, with `deferFederatedLanding`, by `completeFederatedLanding()`, which tries
the federated landing first. The code is redeemed with a plain form POST to `/oidc/token`, with no
secret and none of the SDK's own headers.

| This tab | Result |
|---|---|
| No `appId` yet, or no stored slot | `false`: the URL is unchanged and no event follows. |
| A slot, the same `state` | `true`: `code`, `state` and `iss` leave the URL; `SignIn` with `source: 'oidc-landing'` follows, or one `Error` with operation `oidc.redirect` when the exchange fails. |
| A slot, a different `state` | `true`: `Error` with code `STATE_MISMATCH`. |
| A slot that is unreadable or expired | `true`: `Error` with code `VERIFIER_MISSING`. |
| A slot and `?error=` | `true`: `Error` with the OAuth error as its code. |

Every refused landing clears the slot, removes `code`, `state`, `iss`, `error` and `error_description`
from the URL, stores nothing, and is not retried. Every outcome is emitted after an `await`, so a
subscriber attached right after the call hears it.

### Through an SSO connection: `connection`

`authRedirect({ connection })` sends the id of an SSO connection as `connection`: the hosted sign-in then goes
through that connection, and only a sign-in through it completes the request. Use it, for example, with the
`connection_id` of a refused sign-up ([sso.md](sso.md#when-a-sign-up-is-refused)). Left out or empty, the
request is the same as without the option. With it, `prompt: 'create'` opens no sign-up page. A connection the app cannot use lands with one `Error` with
operation `oidc.redirect`.

### Step-up: `acrValues` and `maxAge`

`authRedirect({ acrValues, maxAge })` asks the hosted sign-in for a stronger or more recent sign-in:

- `acrValues` is sent as `acr_values`: the authentication levels the new session must reach,
  space-separated, for example `'2'` from a step-up challenge's `acrValues`. An empty string sends
  nothing.
- `maxAge` is sent as `max_age`: the most seconds since the user last proved who they are, for example
  a challenge's `maxAge`. It must be a non-negative integer; `0` asks for a new sign-in.

```typescript
try {
  await passflow.bankLock.addKey('Desk key');
} catch (e) {
  if (e instanceof PassflowBankLockStepUpRequiredError) {
    await passflow.authRedirect({ acrValues: e.challenge.acrValues, maxAge: e.challenge.maxAge, redirectUrl: SIGN_IN_LANDING });
  }
}
```

If the browser holds a hosted session below the level, the hosted login runs its step-up with a
factor the server offers; without one, the user signs in and is asked for the stronger factor. The
landing is the usual one: `SignIn` with `source: 'oidc-landing'`, and a **new** session whose `acr`
and `auth_time` come from that sign-in. Nothing is repeated for you: the page navigated away, so the
app repeats the refused action itself (keep a marker in sessionStorage if it wants to).

| Case | Result |
|---|---|
| Either or both given | sent as `acr_values` / `max_age` |
| `maxAge` not a non-negative integer (`-1`, `1.5`, `NaN`) | rejects `PassflowOidcError` `INVALID_MAX_AGE`, before the settings read |
| The app delivers its tokens in cookies | rejects `PassflowOidcError` `COOKIE_DELIVERY_NOT_SUPPORTED`; step up with `passflow.upgrade` |
| Neither given | as before |
| A user with no factor that reaches the level | the landing emits `Error` with operation `oidc.redirect` and code `unmet_authentication_requirements` (or the hosted login offers nothing) |

Each refusal is one `Error` with operation `auth-redirect` and a rejection; nothing navigates.

The `redirectUrl` must be one of the app's registered redirect URLs, and the server compares the path
exactly. A sign-in starts on the login page, which is registered; a step-up starts on whatever page the
refused action lives on (`/settings/team`, `/tenants/123/members`), which usually is not. **Pass the
app's registered sign-in landing as `redirectUrl` for a step-up**, the same one its sign-in uses, and
not the current page. An unregistered `redirect_uri` is refused at `/oidc/authorize`, which cannot send
the user back, so they are left on the Passflow error page. Keep your own "return to" path, and go
back to it after `SignIn` with `source: 'oidc-landing'`.

### Step-up in BFF mode

In BFF mode (`tokenExchange.enabled`) `passflow.upgrade` cannot commit, so a step-up challenge reaches
the caller as an error (`PassflowBankLockStepUpRequiredError` with `challenge`, or an RFC 9470 answer
read with the exported challenge readers). The step-up is the redirect above; nothing else is needed
in core:

1. A call rejects with a step-up challenge.
2. The app sees that it cannot step up in place: `passflow.getDeliveryMode() === TokenDeliveryMode.BFF`.
   (`passflow.upgrade.enabled` is not a BFF test: it is also false in any mode until
   `upgrade.enable()` is called.) It calls
   `passflow.authRedirect({ acrValues: challenge.acrValues, maxAge: challenge.maxAge, redirectUrl: SIGN_IN_LANDING })`.
3. The Passflow server runs the step-up at the hosted login and redirects back with a code.
4. The landing redeems the code with PKCE and forwards the new token pair to
   `tokenExchange.callbackUrl`: `POST` with `credentials: 'include'` and the JSON body
   `{ access_token, refresh_token, id_token, expires_in }`. The browser keeps only the ID token.
   `SignIn` follows with `source: 'oidc-landing'`. A `callbackUrl` that does not answer 2xx ends the
   landing with one `Error` (operation `oidc.redirect`) and no `SignIn`.
5. The user repeats the action.

What the app's server does:

- **Relay challenges unchanged.** In BFF mode a call reaches Passflow through the app's own server or
  proxy, which turns the cookie into a bearer token, so the challenge reaches that server first. It
  must pass Passflow's 401 or 403 status, the `WWW-Authenticate` header and the JSON body through to
  the browser unchanged. A 401 without a readable `WWW-Authenticate` challenge is taken as an expired
  session: the SDK refreshes, sends the call again, and on a second 401 marks the session invalid. A
  proxy that drops the header therefore turns every step-up into a sign-out. The call is not repeated
  when the signed-in user changed.
- **Keep the `callbackUrl` handler it has.** It receives the new token pair as at sign-in and stores it
  in its HttpOnly cookies, replacing the old ones. Its later Passflow calls carry the level-2 token.
  Optionally it revokes the replaced refresh token, so the old session does not live on until it
  expires.
- **Keep the refresh cookie only for a join.** A tenant join (`passflow.joinInvitation`) forwards the
  join's answer to the same `callbackUrl` with an access token (and an ID token) but no
  `refresh_token`. A missing `refresh_token` alone does not mark a join: a sign-in without `offline`
  looks the same. The handler keeps the refresh cookie only when the new access token's `sid` equals
  the `sid` of the session it already holds; it then replaces the access cookie and the session goes
  on. Otherwise it stores the new tokens and clears the old refresh cookie.

Limits:

- **Public clients only.** Core's redirect needs an app with no secret.
  A BFF registered as a confidential client gets `CONFIDENTIAL_CLIENT` from `authRedirect`, as at
  sign-in. Its server builds its own `/oidc/authorize` URL with `acr_values` and `max_age` (the server
  supports them) and redeems the code with its secret.
- **A user with no factor that reaches the level** lands with `unmet_authentication_requirements`.

## Magic link under an OIDC parent

When the hosted login runs a magic-link sign-in for an app in SDK mode, the status poll answers with
the relying party's `redirect_url` or `form_post`, or a `tfa_token` when a second factor is owed, instead
of a code. `waitForPasswordlessSignIn` then ends with `signed-in` (its `tokens` carry only `redirect_url`
or `form_post`) or `second-factor-required`. `PasswordlessApprovalInfo.one_click` tells the approving page that approval
takes one click and no number.
