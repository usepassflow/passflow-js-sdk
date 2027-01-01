# Bot mode and the anti-bot check

Each app has a bot mode, read from `GET /app/settings`:

- `bot_friendly` (and any server that does not report `bot_mode`): nothing changes. The SDK sends
  no challenge request, no extra header and no anti-bot event.
- `human_only`: every sign-in start must carry `X-Passflow-Anti-Bot`. The SDK adds it for the calls
  it sends. Its value is the answer to Passflow's built-in proof of work, or a token from the app's
  own provider (Turnstile, hCaptcha, reCAPTCHA).

`anti_bot.provider` in the settings says which. A `human_only` app with no `anti_bot` uses the
built-in check.

On any app, the server's attack protection can also ask one covered request to pass a check: see
[Forced challenge](#forced-challenge).

## Covered calls

The SDK adds the header to these requests, and only these:

| Method | Request |
|---|---|
| `signIn` | `POST /auth/login` |
| `signUp` | `POST /auth/register` |
| `passwordlessSignIn` | `POST /auth/passwordless/start` |
| `passkeyRegister` | `POST /auth/passkey/register/start` |
| `passkeyAuthenticate` | `POST /auth/passkey/authenticate/start` |
| `securityKeyRegister` | `POST /auth/webauthn/register/start` (operation `security-key.register`) |
| `securityKeyAuthenticate` | `POST /auth/webauthn/authenticate/start` (operation `security-key.authenticate`) |
| `sendPasswordResetEmail` | `POST /auth/password/reset` |
| `recovery.start` | `POST /auth/recovery/start` (operation `recovery.start`) |
| `recovery.requestAdmin` | `POST /auth/recovery/admin-request` (operation `recovery.request-admin`) |
| `federatedAuthWithPopup`, `federatedAuthWithRedirect` | `POST /auth/federated/start/{provider}` |
| `ssoWithRedirect` | `POST /auth/sso/start` (operation `sso.start`), on every app |
| `googleNativeSignIn` | `POST /auth/federated/native/start/{provider}` (operation `federated.start`) |

The value is produced inside the request, so each request gets its own. A second
`passwordlessSignIn` for "resend code" gets a new one. A value is accepted once.

The admin passkey routes (`/admin/auth/*`, used with no app id) are not covered.
The native Google complete (`POST /auth/federated/native/complete/{provider}`) is not covered.

## Built-in check

Before each covered request the SDK asks for a challenge, `POST /auth/anti-bot/challenge` with the
email, phone or username when the call has one (the server uses it for difficulty only). It finds
the number that answers the challenge with SHA-256 and sends the result.

The search runs in a Web Worker when you give the SDK the worker file. Serve
`@passflow/core/anti-bot-worker.js` from your own origin and pass its URL:

```typescript
const passflow = new Passflow({ appId, url, antiBotWorkerUrl: '/anti-bot-worker.js' });
```

With Vite you can import the URL: `import workerUrl from '@passflow/core/anti-bot-worker.js?url'`.
The file is a classic script, never a `blob:` URL, so a `script-src 'self'` policy allows it.
Without `antiBotWorkerUrl`, or where `Worker` does not exist, the search runs on the main thread.
A worker that fails to load is an error, not a reason to fall back.

A challenge whose `max` is above 5,000,000 is refused without solving, and a solve still running
after 60 seconds is stopped (the worker is terminated). Both reject with `error.anti_bot.solve_failed`
and the message "Verification failed. Try again."; neither is resent.

When the server answers 403 `error.api.anti_bot.failed` (the challenge expired, or the server
changed its key), the SDK asks for a new challenge, solves it, and sends the request once more.
A second `failed` is surfaced.

## Your own provider

Give the SDK a function that resolves with the provider's token:

```typescript
passflow.setAntiBotTokenProvider(({ action, provider, siteKey }) => renderWidget(provider, siteKey, { action }));
```

`action` is always `'passflow_auth'`; a reCAPTCHA score key must be executed with it. `operation`
names the call (`'sign-in'`, `'passwordless.start'`, ...). `provider` (`'turnstile'`, `'hcaptcha'`
or `'recaptcha'`) and `siteKey` name the widget to run: the app's own from its settings, or the one
a forced challenge names. `siteKey` is absent when neither gives one. The token is sent as it is. A
`failed` answer is surfaced at once, with no second call to the provider.

On a `human_only` app with a provider and no function set, a covered call rejects with
`error.anti_bot.provider_missing` and sends nothing. A function that rejects or resolves `''`
gives `error.anti_bot.provider_failed`.

## Forced challenge

The server's attack protection can answer a covered request with a 403 that names the check to pass,
also on a `bot_friendly` app:

```json
{
  "error": { "id": "error.api.anti_bot.required", "message": "...", "status": 403 },
  "anti_bot": { "provider": "turnstile", "site_key": "0x4AAA..." }
}
```

The id is `error.api.anti_bot.required` or `error.api.anti_bot.failed`; `anti_bot.provider` is
`builtin` or one of the own providers, which come with `site_key`. On such an answer the SDK produces a
value for that check, whatever the app's bot mode, and sends the request once more:

- `builtin`: the [built-in check](#built-in-check) (challenge, solve, worker, limits).
- An own provider: the `setAntiBotTokenProvider` function, called with that `provider` and `siteKey`.
  No function set gives `error.anti_bot.provider_missing`; a rejection or `''` gives
  `error.anti_bot.provider_failed`. The request is not sent again in either case.

The resend is a normal request: it also carries fresh [provider ids](risk-provider-ids.md) and fires
`AntiBotSolving` and `AntiBotSolved`. A request is sent at most twice. A second 403 that names a check
rejects with `PassflowAntiBotChallengeError`, which is a `PassflowError` with the same `id` and the
answer's check in `antiBot` (`{ provider, site_key? }`). A 403 with no `anti_bot` stays a plain
`PassflowError`, and a `bot_friendly` app that is never challenged sends exactly what it sent before.

For a [request the SDK does not send](#requests-the-sdk-does-not-send), read `anti_bot` from the 403
body and ask for a value for that check:

```typescript
const value = await passflow.antiBotToken({
  operation: 'session.exchange',
  settings: { bot_mode: 'human_only', anti_bot: body.anti_bot },
});
```

A `PassflowAntiBotChallengeError` carries the same object in `error.antiBot`.

## Events

`PassflowEvent.AntiBotSolving` and `PassflowEvent.AntiBotSolved` carry `{ operation, provider }`.
They fire once per value produced, so a resend fires a second pair. A failure fires `AntiBotSolving`
and no `AntiBotSolved`, then the covered call's usual `Error` event with its own `operation` and
`code` set to the error id.

## Errors

| Id | When |
|---|---|
| `error.api.anti_bot.required` (403) | The request had no value. Not resent, unless the answer names a check (forced challenge). |
| `error.api.anti_bot.failed` (403) | Wrong, expired or reused. The built-in check is resent once, and so is a request whose answer names a check. |
| `PassflowAntiBotChallengeError` (either id above) | The answer named a check and the request was already resent, or the SDK does not send it. `antiBot` holds the check. |
| `error.api.sign_in.refused` (403, `SIGN_IN_REFUSED_ERROR_ID`) | Attack protection refused the sign-in. A plain `PassflowError`; not resent, no session change. |
| `error.api.anti_bot.unavailable` (503) | The server cannot check now. Not resent; try again later. |
| `error.anti_bot.provider_missing` | Own provider, no `setAntiBotTokenProvider()`. |
| `error.anti_bot.provider_failed` | The provider function rejected or resolved `''`. |
| `error.anti_bot.solve_failed` | No Web Crypto (plain http), a worker error, no answer found, `max` above 5,000,000, or a solve past 60 s. |

## Federated sign-in

A header cannot ride a navigation, so the federated start is a POST on a `human_only` app and when
the app settings carry `attack_protection.challenge: true`. There a [forced
challenge](#forced-challenge) can be passed, which a navigation cannot. The SDK then goes to the
`auth_url` the POST answers with. On every app the popup opens blank at once, inside the
click and before any await (settings read, PKCE, the POST and its solve), and follows the URL once
it is known. A platform adapter can do the same with
`openPendingAuthUrl`; one without it gets `openAuthUrl(auth_url)` once the URL is known.

An `auth_url` that is not an http or https address is never followed: the start fails with an
`Error` reported as `federated.redirect` or `federated.popup` (`sso.redirect` for `ssoWithRedirect`), and a
pending popup is closed.

`createFederatedAuthUrl` still builds the GET start, which a `human_only` app refuses and which
cannot pass a forced challenge.

`ssoWithRedirect` is a POST on every app ([sso.md](sso.md)). `ssoLoginPage` and `ssoCompanyLogin`
are not covered.

The provider's callback needs a cookie. From server v0.182.0 on, the
`auth_url` is a page of the Passflow server that sets it and goes on to the provider, so the app's
page can be on any site.

On an older server the start answer itself sets the cookie. A browser keeps it only when the page and
the Passflow server are on the same site, such as the hosted login page or a custom domain. An app on
another site that starts federated sign-in itself on a `human_only` app can fail at the callback.

## Agent tools

`{ agentTool: true }` as the last argument of a sign-in method adds `X-Passflow-Agent-Tool: 1`, on
which the server refuses a device parent. Only agent tool actions set it. With it, a federated
start is always a POST.

The header also goes on the PKCE code exchange made in the same call. A later step (a second factor,
an emailed code, a redirect's return) sends it only if its own call was given the option.

```typescript
await passflow.signIn({ email, password }, { agentTool: true });
```

## Requests the SDK does not send

`POST /auth/session/exchange`, `/oidc/device/authenticate` and `/oidc/device/passkey/start` need the
header too. Ask the SDK for a value and send it yourself:

```typescript
const value = await passflow.antiBotToken({ operation: 'session.exchange' });
const headers = value ? { 'X-Passflow-Anti-Bot': value } : {};
```

`undefined` means the app is not `human_only`: send no header. The device page has no app id. It
passes the `bot_mode` and `anti_bot` from `GET /oidc/device/info`, and the user code with the page's
CSRF token. The challenge then comes from `POST /oidc/device/anti-bot/challenge`, which is
same-origin only, so that page's `Passflow` needs `url` set to its own origin:

```typescript
const value = await passflow.antiBotToken({
  operation: 'device.authenticate',
  identifier: email,
  settings: { bot_mode: info.bot_mode, anti_bot: info.anti_bot },
  device: { userCode, csrfToken },
});
```

A device passkey sign-in needs two values, one for each request.
