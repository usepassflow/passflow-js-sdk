# SSO

A user can sign in through an identity provider that the service or a company has connected. SSO is
a sign-in method of its own, next to password, passkey and the social providers. Four calls serve it:

| Call | Request | For |
|---|---|---|
| `getAppSettings()`, field `sso` | `GET /app/settings` | The buttons on the app's sign-in page |
| `ssoCompanyLogin(email)` | `POST /auth/sso/company-login` | Whether an email belongs to a company |
| `ssoLoginPage(connectionId)` | `GET /auth/sso/login-page?connection_id=<id>` | A company's own login page |
| `ssoWithRedirect(payload, options?)` | `POST /auth/sso/start` | The start of the sign-in |

What the server needs:

- The first Passflow server release with SSO per app, or a later one. An older server sends no `sso` block and
  answers `ssoLoginPage` and `ssoWithRedirect` with 404. Servers v0.202.0 to v0.205.0 do answer `ssoCompanyLogin`,
  also with a `connection_id` that they cannot start: call it only when the settings have an `sso` block.
- Its public address: `general.host`, or `PASSFLOW_HOST_NAME`, which wins when both are set. Without it the
  server refuses every SSO start.

## The buttons on the sign-in page

`AppSettings.sso` is `{ enabled, only, connections }`:

- `enabled`: `false` means show nothing about SSO.
- `only`: `true` means the server refuses every other sign-in, with 403
  `error.auth.flow.connection.required`. Show only the connection's button. `enabled` is then always
  `true`, and `connections` holds exactly one connection. `false` does not mean that there are other ways to sign
  in: `auth_strategies` of the app settings decides which to show. An app that takes only SSO has `only: false` and
  an empty `auth_strategies`: show nothing but SSO. The server refuses every other sign-in there with the same 403.
- `connections`: the connections of the whole service, each `{ id, name, provider }`. `name` goes on the
  button. `provider` is the identity provider's kind, typed as `string`, for an icon. A company's own
  connection is never listed: its users have [their own login page](#a-companys-login-page).

```typescript
const { sso } = await passflow.getAppSettings();
if (sso?.enabled) {
  for (const { id, name } of sso.connections) {
    const button = document.createElement('button');
    button.textContent = name;
    button.onclick = () => passflow.ssoWithRedirect({ connection_id: id, redirect_url: window.location.origin });
    document.body.append(button);
  }
}
```

The list can be empty with `enabled: true`: show the app's other ways to sign in, or, when there are none, a text
that asks the user to use their company's login address.

Start a listed connection directly. Do not check it with `ssoLoginPage` first: with `only: true` the connection
is listed also when its login page is switched off, and `ssoLoginPage` then answers 404.

## An email that belongs to a company

A company can own an email domain. A new account with an address of that domain is then made only through the
company's login. `ssoCompanyLogin(email)` tells the page whether to offer that login.

Read `sso.only` of `getAppSettings()` first. When it is `true`, show the connections in `sso.connections` and
nothing else, and do not make this call. Otherwise the answer decides:

| Answer | The page |
|---|---|
| `{ company_login: 'none' }` | Goes on as usual |
| `{ company_login: 'possible', connection_id }` | Shows "Log in through your company" beside the usual ways |
| `{ company_login: 'required', connection_id }` | Opens the connection at once. If the start fails, shows its message and a way to try again |

```typescript
async function onEmailSubmit(email: string) {
  let answer: PassflowSsoCompanyLogin = { company_login: 'none' };
  try {
    answer = await passflow.ssoCompanyLogin(email);
  } catch (error) {
    // Not a valid email, or the server asks to try again later.
    const stop = ['error.api.request.body.email.invalid', 'error.rate_limit.unavailable'];
    if (error instanceof PassflowError && stop.includes(error.id)) return showError(error);
  }
  if (answer.company_login === 'none') return showNextStep(email);

  const start = () =>
    passflow.ssoWithRedirect({
      connection_id: answer.connection_id,
      redirect_url: window.location.origin,
      login_hint: email,
    });
  if (answer.company_login === 'required') start();
  else showNextStep(email, { companyLogin: start });
}
```

- Ask once, when the user submits the email, not on every key. Do not keep the answer: it can change.
- **A failed call means `none`.** Go on with the usual step: the server refuses a wrong sign-up by itself.
  Two answers are different. Show an error for `error.api.request.body.email.invalid`, the address is not a valid
  email. On 503 `error.rate_limit.unavailable` ask the user to try again later, and send nothing.
- Ask before `passwordlessSignIn`. That call never says that a company login is needed: it succeeds, and no
  code comes to a new address of the company.
- Never put the email in an address: not in a link, a redirect or a GET request. The SDK sends it in the
  request body, and `ssoWithRedirect` does the same with `login_hint`. The server passes a `login_hint` on to an
  OpenID Connect identity provider in that provider's own login address.
- Do not show a company name or say who owns the domain. The answer does not say whether an account exists,
  so do not hint at it.

The SDK reads a value it does not know as `possible`, and an answer without a connection id as `none`. The
request carries the app id header and never the anti-bot header. A failure rejects with a `PassflowError` and
emits one `Error` with operation `sso.company-login`; neither holds the email. After a 429 the error's
`retryAfter` is the seconds to wait, when the page can read them: on another origin than the server, the browser
hides `Retry-After` unless the server exposes it, so do not rely on it. A server without this call
answers 404, which is such a failure.

### When a sign-up is refused

A new account with a company's address can be refused with 403 `error.company.login_required`
(`COMPANY_LOGIN_REQUIRED_ERROR_ID`), for example by `signUp`, `passkeyRegister` and
`googleNativeSignIn`. So can a change of the user's email with `updateProfile`.
`PassflowError.connection_id` names the connection to offer:

```typescript
try {
  await passflow.signUp({ user: { email, password } });
} catch (error) {
  if (error instanceof PassflowError && error.id === COMPANY_LOGIN_REQUIRED_ERROR_ID) {
    showCompanyLogin(error.connection_id); // undefined: show the text without a button
  } else {
    showError(error);
  }
}
```

A password `signIn` is refused with the same id when the address may log in only through its company. Then the
connection is the only way in: start it at once, as for `required`.

After a provider's redirect the same refusal comes back as `?error=`, `message` and `connection_id` at
`redirect_url`. Show your own text for the id, not `message`. Do not start the connection by yourself: show a
button. Use the id only as the `connection_id` of `ssoWithRedirect` or the `connection` of `authRedirect`, and
remove the three values from the address after reading them. Keep the other parameters: the hosted login page
still needs `appid` and `parent_challenge_id`.

## A company's login page

A company gets a link to its own login page, with the connection id in the address.
`ssoLoginPage(connectionId)` answers what that page shows:

```typescript
{
  company?: string; // absent for a connection of the whole service
  connection: { id: string; name: string; provider: string };
}
```

```typescript
try {
  const { company, connection } = await passflow.ssoLoginPage(connectionId);
  showLoginPage(company, connection.name, () =>
    passflow.ssoWithRedirect({ connection_id: connection.id, redirect_url: window.location.origin }),
  );
} catch (error) {
  if (error instanceof PassflowError && error.id === SSO_LOGIN_PAGE_NOT_FOUND_ERROR_ID) showNotFound();
  else showTryAgainLater();
}
```

Every reason the page is not available gives the same 404. The request carries the app id header and never
the anti-bot header. A failure rejects and emits one `Error` with operation `sso.login-page`. A 429 is sent
again up to three times, after the time the server names, as for every GET of the SDK, so the page can stay
in its loading state for a while.

## A link to your app with a connection

A page of your own app can take a link that names the connection, such as `?connection=<id>`, and call
`ssoWithRedirect` at once, without a button. Do that one time per address, so that a user who comes back from a
failed login sees the page and not the next redirect. Never do it when the address holds an `error`: show your
text for it and a button.

## The start

`ssoWithRedirect` returns `void` and leaves the page. There is no popup form.

```typescript
passflow.ssoWithRedirect({
  connection_id: connection.id,
  redirect_url: window.location.origin,
  login_hint: email, // optional: the identity provider need not ask for it again
});
```

1. `SignInStart` with `provider: 'sso'`. With no app id the call then throws, and sends nothing.
2. On an app with `pkce_enabled`, the SDK creates the PKCE pair.
3. `POST /auth/sso/start`, with credentials and the app id header. The body has `connection_id`,
   `redirect_url` (as given, else the page's origin), `scopes` (the payload's, else the SDK's) and
   `device`. It has `login_hint`, `create_tenant`, `invite_token`, `parent_challenge_id` and `state` only
   when given, and the `code_challenge` of step 2.
4. The page goes to the `auth_url` of the answer.

With `parent_challenge_id` (the hosted login's OIDC sign-in) the server ignores `redirect_url` and `state`.

The start is a POST on every app, so a refusal stays on your page with the server's message. The request can
carry the anti-bot header (operation `sso.start`, see [anti-bot.md](anti-bot.md)) and, with
`{ agentTool: true }`, `X-Passflow-Agent-Tool: 1`.

### `auth_url`

`auth_url` is always an address on the Passflow server itself, `/auth/sso/continue/<id>?...`. That page sets
the cookie the sign-in needs, then goes on to the identity provider. It must be opened as a top-level
navigation, because a browser can refuse a cookie set by a cross-site request. `ssoWithRedirect` does that:
it goes to the address exactly as answered and never fetches it. It refuses an address that is not http or
https.

### When the start fails

The page stays, and one `Error` comes with operation `sso.redirect`, the server's `message`, its error id as
`code` and the `originalError`. Nothing is thrown, except for a missing app id.

```typescript
passflow.subscribe(
  {
    onAuthChange: (event, payload) => {
      if (event === PassflowEvent.Error && payload?.operation === 'sso.redirect') showMessage(payload.message);
    },
  },
  [PassflowEvent.Error],
);
```

- A 429 has no `code`: `originalError` is the raw HTTP error, and
  `originalError.response.headers['retry-after']` holds seconds, when the page can read it. It is not sent again.
- A request that the browser cancels because the user leaves the page is reported like any failure.

## The landing

The browser comes back to `redirect_url`. The SDK takes the landing as it takes a
[federated landing](pkce-sign-in.md#the-landing): in the constructor with `parseQueryParams: true`, or in
`handleTokensRedirect()`. On the hosted login page (`hostedSession: true`) only
`completeFederatedLanding()` takes it.

| In the URL | Outcome |
|---|---|
| `?code=&user_state=` (PKCE) | The code is exchanged: `SignIn` with `source: 'federated-landing'` and `provider: 'sso'`, or `TwoFactorRequired` when a second factor is owed. A failure is an `Error` with operation `federated.redirect` |
| Tokens (an app without PKCE) | `SignIn` with `source: 'tokens-in-url'` and no `provider`. A failure is an `Error` with operation `tokens.from-url` |
| `#tfa_token=` (an app without PKCE, or the hosted login page) | `TwoFactorRequired` |
| `?user_state=#challenge_id=&email_verification_required=true` | The server emailed a code. The hosted login page takes it: `EmailVerificationRequired`; finish with `verifyEmailCode` |
| `?error=&message=` | No event. `passflow.error.message` holds the error id: show your own text for it, not `message` |

Check `passflow.error` first: a failed landing leaves an earlier session as it was.

The `SignIn` after a second factor has no `source` and no `provider`.

The server makes `user_state`; it is not the `state` you gave. A `?code=` without it is not exchanged.

## The claim in the tokens

After an SSO login the ID token and the access token carry `pf_sso`, also after a second factor and after a
refresh. The refresh token does not. The ID token needs the `openid` scope; in a
[cookie app](cookie-delivery.md) it is the only token the page has.

```typescript
const sso = passflow.getParsedTokens()?.id_token?.pf_sso; // { connection_id, tenant_id? } or undefined
```

- The claim belongs to the login, not to the user: the same person has none after a password login.
- `tenant_id` is the company of the connection. It is absent for a connection of the whole service, and in
  the tokens of an OAuth client whose grant has neither `tenant:all` nor `tenant:<that id>`.
- `amr` is `fed`, as after a social login. Read `pf_sso` to tell the two apart.

## Errors

| Constant | Id | Where |
|---|---|---|
| `SSO_LOGIN_PAGE_NOT_FOUND_ERROR_ID` | `error.sso.login_page.not_found` | `ssoLoginPage`, 404: the page is not available |
| `SSO_CONNECTION_UNAVAILABLE_ERROR_ID` | `error.sso.unavailable` | The start, 400, and `?error=` at `redirect_url`: the connection cannot be used |
| `SSO_CONNECTION_REQUIRED_ERROR_ID` | `error.auth.flow.connection.required` | Any other sign-in, 403: the app allows SSO only |
| `SSO_EMAIL_TAKEN_ERROR_ID` | `error.sso.email.taken` | `?error=` at `redirect_url`: an account with this email exists and is not connected |
| `COMPANY_LOGIN_REQUIRED_ERROR_ID` | `error.company.login_required` | A sign-up, a change of the email or a password sign-in, 403, and `?error=` at `redirect_url`: the address belongs to a company. `connection_id` can be missing |
| none | `error.api.request.body.email.invalid` | `ssoCompanyLogin`, 400: not a valid email |
| none | `error.rate_limit.unavailable` | `ssoCompanyLogin`, 503: the server cannot answer now. Ask the user to try again later |
| none | `error.sso.company_login` | `ssoCompanyLogin`: it failed without an error id of the server, as on a server without the call (404) |
| none | `error.sso.start_failed` | The start, 500: the server is not set up. Usually its public address is missing (`general.host` or `PASSFLOW_HOST_NAME`); the message is generic, and only the server's log names the setting |
| none | `error.sso.connection_id_required` | The start, 400: `connection_id` is missing |

The anti-bot ids ([anti-bot.md](anti-bot.md#errors)) can come at the start too. Other ids can come at the start
and at `redirect_url`, such as `error.sso.no_cookie` (the provider's answer came to another browser than the one
that started) or `error.app.registration_forbidden`.

Show the server's message only for a failed start. At `redirect_url` show your own text for the id, and a general
one for an id you do not know.

## Single logout (SAML)

For a session from a SAML connection with SP-initiated logout, the server's logout answer carries
`saml_logout_url`, the identity provider's logout address. `logOut()` resolves with it as
`{ samlLogoutUrl }` once the local session is cleared and `SignOut` has run, and with `{}`
otherwise. Only an http or https address is returned.

Nothing navigates by default. `logOut({ followSamlLogout: true })` sends the browser there, so the
identity provider ends its session too; code after `await logOut()` may then not run. After a
hosted sign-in the browser goes there instead of `/oidc/end_session`. The session already ended at
`POST /user/logout` (`POST /auth/logout` in a [cookie app](cookie-delivery.md#sign-out)), so `/oidc/end_session` could no longer send the identity provider a
LogoutRequest. Without the option, or when the answer has no `saml_logout_url`, a hosted sign-in
still goes to `/oidc/end_session`.

```typescript
const { samlLogoutUrl } = await passflow.logOut();
if (samlLogoutUrl) showSignedOutOfAppOnly(samlLogoutUrl); // or logOut({ followSamlLogout: true })
```

Where the browser lands after the identity provider's logout: `logOut({ postLogoutRedirectUri })`
sends the address as `post_logout_redirect_uri` in the `POST /user/logout` body, and the server
returns the browser there instead of Passflow's signed-out page. The server checks it as
`/oidc/end_session` does: it must be one of the app's registered redirect URLs, and an address that
is not is ignored without an error. After a hosted sign-in the body carries an address even
without the option: the address the hosted sign-in landed on, the same one the `/oidc/end_session`
visit uses. A user who signed in only in the app itself sends no such field without the option.
Needs Passflow server v0.137.1 or later; older servers ignore it.

```typescript
await passflow.logOut({ followSamlLogout: true, postLogoutRedirectUri: 'https://app.example.com/signed-out' });
```
