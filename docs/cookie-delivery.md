# Cookie delivery

From 0.56.0 on, with Passflow server v0.182.0 or later. The server keeps the access and refresh token of a cookie app in HttpOnly cookies, so
no script on the page can read them. The page gets only the ID token. The app's settings on the server
turn this on; the SDK has no option for it:

```ts
const passflow = new Passflow({ url: 'https://auth.example.com', appId: 'your-app-id', scopes: ['openid', 'offline', 'email'] });

await passflow.signIn({ email: 'ada@example.com', password });
passflow.isAuthenticated();                  // true
passflow.getParsedTokens()?.id_token?.email; // 'ada@example.com'
passflow.getToken(TokenType.access_token);   // undefined: it is in a cookie
```

Below, the **auth host** is the host of the `url` you give to `new Passflow({ url })`.

The SDK learns the mode from the first sign-in answer that says `token_delivery: "cookie"` and keeps it per
app id until the session is cleared. Before a sign-in it reads `token_delivery` from the app settings.
Server v0.182.0 is the first whose `GET /app/settings` sends `token_delivery` at the top level. On an older one
sign-in works, but [hosted sign-in is not refused](#hosted-sign-in-is-refused).

An app with `tokenExchange` (BFF mode) or `hostedSession: true` is never treated as a cookie app.

## The three layouts

The layout is a server setting. It decides which hosts get the access cookie. The SDK behaves the same in all three.

| Layout | Cookie domain | Hosts that get the access cookie |
|---|---|---|
| `single_host` | none | Only the auth host |
| `sub_zone` | A zone kept for the app, such as `app.example.com` | That host and every host under it |
| `parent_domain` | The whole domain, such as `example.com` | Every host of the domain |

The refresh cookie goes only to the auth host, under `/auth`, in every layout.

## What the app must have set up

- **The page's exact origin in the app's `origins`.** A wildcard entry does not count.
- **The page on the same site as the auth host**, such as `https://app.example.com` and
  `https://auth.example.com`. The browser does not send the cookies from another site.
- **A cookie domain that covers the auth host**, in `sub_zone` and `parent_domain`. Otherwise the browser
  drops the access cookie, although the sign-in answers 200.
- **The `openid` scope.** The ID token is the only thing the SDK can read the user from. Without it
  `isAuthenticated()` stays false.
- **Passflow at the root of the auth host.** The refresh cookie is limited to `/auth`, so behind a path
  prefix no refresh works.

## Requests to Passflow

| Request | Credentials | `X-Passflow-CSRF: 1` | `Authorization` |
|---|---|---|---|
| A call on the session, reads included | yes | yes | none |
| Refresh and sign-out | yes | yes | none |
| A call that can set the cookies: sign-in, registration, passwordless (emailed code or link), password reset, second factor, passkey, security key, Google account picker, code exchange | yes, also before the SDK knows the mode | no | only the call's own (reset token, second-factor token) |
| A call with its own bearer token | as before | no | the call's own |

A value you set for `X-Passflow-CSRF` stays. The SDK no longer sends `X-CSRF-Token`.

## Sign-in

Call the usual methods: `signIn`, `signUp`, passkeys, security keys, passwordless. A finished
sign-in emits one `SignIn`.

`resetPassword` is a sign-in when it finishes a password sign-up from an emailed link, and for a reset on an
older server. A reset that answers `password_changed` sets no cookies, and the SDK does not touch the
session it stores. But the server ends the sessions of the person whose password changed, so show the login page
also when `isAuthenticated()` is still true. Choose with `isPasswordChanged`: see
[account-recovery.md](account-recovery.md#password-reset).

- The answer has `token_delivery`, `cookies`, `expires_in` and `id_token`, and no access or refresh token. If a
  server answer did carry one, the SDK drops it. Tokens you pass to `setTokens()` are your own: they are in
  the `SignIn` payload and the token cache.
- `getTokens()` resolves with the ID token only. For the token use `(await passflow.getTokens())?.id_token`, for
  its claims `passflow.getParsedTokens()?.id_token`.
- `getToken()` answers `undefined` for all three token types, also when the user is signed in.
- `cookies: []` means that a step is still owed, a code or a second factor. No `SignIn` follows and
  `isAuthenticated()` stays as it was.
- Where nothing more can be owed, `cookies: []` is a failure. A second-factor completion or an approved
  emailed link rejects, and a popup or redirect landing ends in one `Error`.
- When `confirmTwoFactorEnrollment()` finishes the sign-in, the session is stored before `beforeSignIn` runs:
  `isAuthenticated()` is true while the recovery codes show, and `SignIn` follows once it has resolved.
- The sign-in removes tokens this app stored earlier under JSON delivery.

Once a tab's session has ended, that tab stays signed out until it signs in or loads again, also when another
tab has signed in since: `isAuthenticated()` is false and `getTokens()` resolves with `undefined`. SDK calls that
need a session, and requests through `withAuth()`, `attachAuth()` and `createClient()`, reject with 401
`error.api.request.token.invalid` and are not sent. `logOut()` still works. `setTokens()` without an `id_token`
throws the same error there: the stored one can be another user's.

**Another user signs in in another tab.** The tabs of a browser share the cookies, so the first user's tabs end:
one `SessionExpired` with reason `identity_changed` each, and `isAuthenticated()` is false. Show the sign-in
form there. After a reload the tab is signed in as the new user.

The SDK cannot stop a plain `fetch` of your own in such a tab: the browser adds the new user's cookies to it, and
your backend answers for that user. Send requests to your backend through `withAuth()`, `attachAuth()` or
`createClient()`, or stop sending them, and take the first user's data off the page, on `SessionExpired`. An API
class that you build yourself, such as `new UserAPI(...)`, is not guarded either: use the methods of `passflow`.

**A page origin that is not listed.** When the server knows the origin but this app does not list it, the call
rejects with 403 `error.api.origin.not.allowed` and nothing is stored. An origin the server does not trust at
all gets no CORS headers: the browser reports a network error, and no id can be read. Check `origins` for both.

**Step-up and tenants.** `passflow.upgrade` works as with JSON delivery, and the answer replaces the cookies. The
level reached is the ID token's `acr`. `joinInvitation()` keeps the session and replaces the access cookie.

## Page load

The SDK checks the stored session with the server:

| Answer | Result |
|---|---|
| The user of the stored ID token | `SessionRestored`, `isAuthenticated()` is true |
| Another user | The stored ID token is dropped, one `SessionExpired`, `isAuthenticated()` is false |
| 401 | A refresh. If that ends the session, one `SessionExpired` |
| 403 `error.api.origin.not.allowed`, on the check or on the refresh after its 401 | One `Error` with that id as `code`. The session is not ended, and `isAuthenticated()` keeps its answer |
| Network failure, 429, 5xx | No `SessionExpired`. `isAuthenticated()` is false until a check or a refresh succeeds |

## Refresh

An SDK call answered 401 starts one refresh and is sent once more. The call is not repeated when the
signed-in user changed. Tabs do not refresh at the same time. One refresh usually serves them all, but
a second tab may send one of its own afterwards
(see [token-refresh.md](token-refresh.md#cross-tab-protocol-coordinated-mode)). The request is `POST /auth/refresh` with the body `{}`, or `{"upgrade": …}` for a step-up. With
`deviceKey: true` the [device proof](device-key.md) goes with it.

| Refresh answer | Result |
|---|---|
| 200 | One `Refresh` |
| 401 `error.api.request.token.invalid` or `error.token.access_ended`, 403 `error.api.login_gate.refused`, 400 `error.token.blocked` | The session ends at once, in the user's other tabs too: one `Error`, one `SessionExpired`. If another tab signed in after the request was sent, the session goes on: the waiting call rejects, and the refresh is tried again |
| 403 `error.api.origin.not.allowed` | One `Error` with `refresh.classification` `'setup'` and `willRetry: false`. Every waiting call rejects with this 403. No retry, no strike, no sign-out |
| 429, 5xx, network failure | A retry on the usual schedule. The session stays |

Do not sign the user out on `'setup'`: the app's `origins` are wrong, not the session.

```ts
passflow.subscribe({
  onAuthChange: (event, payload) => {
    if (event === PassflowEvent.SessionExpired) goToSignIn();
    if (event !== PassflowEvent.Error) return;
    const error = payload as ErrorPayload;
    if (error.refresh?.classification === 'setup') reportSetupError(error.message);
  },
});
```

A refused step-up commit is not retried: the step-up rejects. After `error.api.request.token.invalid` or
`error.token.access_ended` there, `isAuthenticated()` is false at once and `SessionExpired` follows with the
next refresh. Every other answer and the exact schedule are in [token-refresh.md](token-refresh.md).

## Your own backend

`withAuth()`, `attachAuth()` and `createClient()` send credentials and `X-Passflow-CSRF: 1`, and no
`Authorization`, while the user is signed in:

```ts
const api = passflow.withAuth(fetch, { origins: ['https://api.app.example.com'] });

await api('https://api.app.example.com/orders'); // listed: credentials and the header
await api('/api/me');                            // the page's own origin: the same
await api('https://cdn.example.net/data.json');  // any other origin: sent as you wrote it
```

- Origins are compared exactly. A relative address is resolved as the browser does it, `<base href>` included.
- A request with its own `Authorization` header goes out as you wrote it.
- `credentials` you set stay, and so does `credentials: 'omit'` on a `Request`. On axios, your `withCredentials` stays.
- When the access cookie ends within 30 s, the session is refreshed first. If that fails and the session goes
  on, the request is sent anyway and does not wait for the retry schedule. It can wait for a refresh that is
  already running.
- If the session has ended in this tab, a request to the page's own origin or a listed one rejects with a
  `PassflowError`, 401 `error.api.request.token.invalid`, and is not sent, until a new sign-in there or a reload. After
  a sign-out it goes out as you wrote it, unless a user has signed in in another tab since.
- If `isAuthenticated()` is false for another reason, the request goes out as you wrote it.
- A step-up challenge from your backend is answered, and the request sent again with the same headers. A plain
  401 from your backend starts no refresh.

The cookie must reach the backend: see [the layouts](#the-three-layouts). With `single_host` only a backend on
the auth host itself gets it. The refresh cookie never reaches a backend.

### What the backend must do

A backend on another origin than the page must:

- answer the preflight, which every method now causes, `GET` included;
- send the page's exact origin in `Access-Control-Allow-Origin`, never `*`;
- send `Access-Control-Allow-Credentials: true`;
- name `X-Passflow-CSRF` in `Access-Control-Allow-Headers`: `*` does not work with credentials;
- send `Access-Control-Expose-Headers: WWW-Authenticate` if it asks for a step-up with that header alone;
- refuse a cookie request whose `Origin` it does not know, or that comes from another origin without
  `X-Passflow-CSRF`.

The browser sends the cookie by itself, so the last point is your protection against forged requests. It
holds for a backend on the page's own origin too. The helpers send the header on every request, so you can ask for it always:

```ts
const PAGE_ORIGINS = new Set(['https://app.example.com']);

function corsHeaders(origin: string): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Headers': 'Content-Type, X-Passflow-CSRF',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE',
    'Access-Control-Expose-Headers': 'WWW-Authenticate',
    Vary: 'Origin',
  };
}

/** The answer to send at once, or undefined when the request may go on to the token check. */
function guard(request: Request): Response | undefined {
  const origin = request.headers.get('Origin');
  if (origin !== null && !PAGE_ORIGINS.has(origin)) return new Response(null, { status: 403 });
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: origin ? corsHeaders(origin) : {} });
  if (!request.headers.has('X-Passflow-CSRF')) return new Response(null, { status: 403 });
  return undefined;
}
```

Put `corsHeaders(origin)` on the real answers too, errors included.

## Sign-out

Only the server can clear the cookies, so `logOut()` sends `POST /auth/logout` first. The other tabs and the
local session follow once it has succeeded.

| Answer | Result |
|---|---|
| 204 | The local session is cleared, one `SignOut`, resolves with `{}` |
| 200 with `saml_logout_url` | The same, and resolves with `{ samlLogoutUrl }` |
| 500, or no network | Rejects, one `Error`, no `SignOut`. Nothing local is cleared. Try again later: a repeat is safe |
| 403 `error.api.origin.not.allowed` | The same rejection, but a repeat gets the same answer. Fix the app's `origins` |

```ts
try {
  await passflow.logOut();
} catch {
  showError('Sign-out failed. Try again later.');
}
```

- **`followSamlLogout`.** The page goes to the identity provider's logout only with `logOut({ followSamlLogout: true })`.
  Without it the identity provider's own session stays open. The app's cookies are gone in both cases.
- **`logOut()`, not `reset()`.** `reset()` clears only this browser's local state and leaves the cookies. The SDK then
  no longer knows of the session, so a later `logOut()` does not clear them either.
- **Leaving the page.** When the page is left before `logOut()` is done, the browser finishes the request. The local
  session stays then, because no answer can be read, and the next session check finds that it has ended.
- **Another user's session.** When another user has signed in in another tab since, `logOut()` ends only its own
  tab: one `SignOut`, no request, and the other user stays signed in. `reset()` leaves that user's stored ID token too.
- **Waiting calls.** A call that waits for a refresh when `logOut()` starts rejects, also when the sign-out then
  fails. The next call refreshes again.
- **`revokeSession()`** of the current session clears the cookies with its own answer. No logout request
  follows, and one `SignOut` does.
- **A session left from a hosted sign-in** under JSON delivery also ends at the hosted login: after the sign-out the page goes
  to `/oidc/end_session` on the ID token's issuer. With no ID token this step is skipped.

## Hosted sign-in is refused

In this version `authRedirect()` does not work for a cookie app. It rejects before any redirect with a
`PassflowOidcError` of code `COOKIE_DELIVERY_NOT_SUPPORTED` and emits one `Error` with operation
`auth-redirect`. Nothing navigates and nothing is stored.

- Use the app's own sign-in form: password, code, passkey or security key.
- To use the hosted login instead, set the app's token delivery to JSON.
- `authRedirect({ acrValues, maxAge })` is refused too. Step up with `passflow.upgrade`.
- When the app settings cannot be read, it rejects with the read's error.
- **On a server older than v0.182.0 the refusal does not work.** The hosted
  sign-in then runs as in a JSON app and its tokens are stored in the page. Do not call `authRedirect()` in a
  cookie app there.

## Social and company sign-in

`federatedAuthWithPopup`, `federatedAuthWithRedirect`, `ssoWithRedirect`, `createFederatedAuthUrl` and the Google
account picker work as before. For a cookie app that means:

- **PKCE must be on.** The popup and the redirect then send a `code_challenge`, and the exchange of the
  returned code on the auth host sets the cookies. With PKCE off the server refuses the start with
  `error.api.app.cookie.requires.pkce`: on its own error page for a social provider, and for `ssoWithRedirect` as an
  `Error` with operation `sso.redirect`, while your page stays. See [sso.md](sso.md).
- **Tokens in a URL are refused** with `TOKENS_IN_URL_NOT_ALLOWED`.
- **The auth host can be the app's own host.** The start sends the browser on to the server's public host, which sets
  the cookie that the provider's answer needs. The server must have that public address set: `general.host`, or
  `PASSFLOW_HOST_NAME`, which wins when both are set.
- **`error.federated.no.cookie`** (`error.sso.no_cookie` for SSO) means that the provider's answer came without that cookie, for example in another
  browser than the one that started. Start the sign-in again.
- **The Google account picker** is available only when the page is on the auth host's own origin. Elsewhere
  `googleNativeAvailable()` answers `false`.

## Other limits

- An app switched from JSON to cookie delivery signs its users in once more. A tab that was open at the switch can
  emit one `Refresh` first, while `isAuthenticated()` is already false; `SessionExpired` follows its next refused
  refresh.
- With no network there is no sign-out.
- `single_host` cannot run on the hosted login's own host. Give the app an auth host of its own.
- Safari drops the `single_host` access cookie on `http://*.localhost`. Use https or another browser for local work.

## Troubleshooting

| What you see | Cause and fix |
|---|---|
| A network error on every call, with no id | The server does not trust the page's origin. Add it to the app's `origins` |
| 403 `error.api.origin.not.allowed` | The app does not list the page's exact origin. A wildcard does not count |
| The sign-in succeeds and the next call answers 401 | The browser dropped or does not send the access cookie. Check the cookie domain, the same-site rule and, on `http://*.localhost`, Safari |
| The sign-in succeeds and `isAuthenticated()` is false | The scopes lack `openid` |
| Every refresh ends the session | Passflow is not at the root of the auth host, so the refresh cookie never arrives |
| Your backend gets no cookie | It is on a host the layout does not cover, or its origin is not in `origins` of `withAuth` |
| The browser blocks the call to your backend | The preflight answer lacks the exact origin, `Access-Control-Allow-Credentials` or `X-Passflow-CSRF` |
