# Enterprise SSO

A login page can sign a user in through an enterprise connection (OIDC or SAML) that the app offers
for the email's domain. Three methods do it, and the federated flows take a connection too:

| Method | Request |
|---|---|
| `enterpriseResolve(email)` | `POST /auth/enterprise/resolve` |
| `createEnterpriseAuthUrl(payload)` | none: builds a `GET /auth/enterprise/start?...` address |
| `enterpriseStart(payload, options?)` | `POST /auth/enterprise/start` |
| `federatedAuthWithRedirect`, `federatedAuthWithPopup` with `provider: 'conn_<connection_id>'` | the federated start of that connection |

On the server, an enterprise start finds the connection, then continues as the federated start
`/auth/federated/start/conn_<connection_id>`. Every start field (`redirect_url`, `scopes`,
`invite_token`, `create_tenant`, `code_challenge`, `state`, `parent_challenge_id`) means what it
means there.

## A "Sign in with SSO" button

1. Take the email and call `enterpriseResolve(email)`.
2. One connection: start it. More than one: show a picker with each `display_name` (and
   `protocol`, for an icon), then start the chosen one. None: say SSO is not set up for the domain.
3. Start with the federated flow and `conn_<connection_id>`, or with `enterpriseStart`.

```typescript
const { connections } = await passflow.enterpriseResolve(email);
if (connections.length === 1) {
  passflow.federatedAuthWithRedirect({
    provider: `conn_${connections[0].connection_id}`,
    redirect_url: window.location.origin,
  });
}
```

Never drive the button with `createEnterpriseAuthUrl`. A refused GET start lands on the server's
error page, not on the app, so the app cannot show the picker. A `human_only` app refuses the GET
start with 403.

## Resolve

`enterpriseResolve(email)` sends `{ "email": <email as given> }`. The SDK does not trim or check it.
The request carries the app id header and never the anti-bot header.

It answers:

```typescript
{
  available: boolean; // true when connections is not empty
  connections: { connection_id: string; display_name: string; protocol: 'oidc' | 'saml' }[];
}
```

`connections` is always an array, in the server's order (by display name).

## The app's connections

`getAppSettings()` answers `AppSettings.connections`: the enabled, verified connections a sign-in
button may offer for the app, without asking for an email. Each entry is an `AppSettingsConnection`,
`{ id, name, provider }`:

- `id`: the bare connection id, no prefix.
- `name`: the display name, shown on the button.
- `provider`: the connection's kind: `oidc`, `saml`, `auth0`, `clerk`, `firebase` or `cognito`. The
  SDK types it as `string`, not a closed union. It is not the `provider` of a federated start.

The federated `provider` that starts the sign-in is `conn_` followed by `id`. One button per
connection:

```typescript
const settings = await passflow.getAppSettings();
for (const { id, name } of settings.connections ?? []) {
  const button = document.createElement('button');
  button.textContent = name;
  button.onclick = () =>
    passflow.federatedAuthWithRedirect({
      provider: `conn_${id}`, // the same for federatedAuthWithPopup
      redirect_url: window.location.origin,
    });
  document.body.append(button);
}
```

The field is absent when the server has no connection storage. `[]` means the server has no
connection to offer: the app has none, or the server could not list them.

The names differ from the resolve answer:

| `AppSettings.connections` | `enterpriseResolve` |
|---|---|
| `id` | `connection_id` |
| `name` | `display_name` |
| `provider`: the kind, as above | `protocol`: `oidc` or `saml` |

`provider` and `protocol` are not the same value set.

## The federated flow with `conn_<connection_id>`

`PassflowFederatedAuthPayload.provider` takes `conn_<connection_id>` as well as a social provider.
`federatedAuthWithRedirect` and `federatedAuthWithPopup` then start that connection with everything
they do for a social provider: the PKCE pair and its landing exchange, the device id, the POST start
with the anti-bot header on a `human_only` app, and `agentTool`. The landing is the federated
landing, so `SignIn` with `source: "federated-landing"`, `TwoFactorRequired` or an `Error` reported
as `federated.redirect` or `federated.popup` follows. See [pkce-sign-in.md](pkce-sign-in.md).

This is the form a sign-in button should use on a PKCE app: only these flows keep the verifier.

`login_hint` passes the email the user typed to the identity provider, so it need not ask again.
It goes in the start's query (GET) or body (POST) for a `conn_<connection_id>` provider only; a
social provider never sends it, and `enterpriseStart` and `createEnterpriseAuthUrl` do not take it.
It needs Passflow server v0.136.9 or later; an older server ignores the field.

```typescript
passflow.federatedAuthWithRedirect({
  provider: `conn_${connectionId}`,
  redirect_url: window.location.origin,
  login_hint: email,
});
```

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
visit uses. A sign-in made in the app itself without the option sends no such field. Needs Passflow
server v0.137.1 or later; older servers ignore it.

```typescript
await passflow.logOut({ followSamlLogout: true, postLogoutRedirectUri: 'https://app.example.com/signed-out' });
```

## Start as a POST

`enterpriseStart(payload, options?)` sends, with credentials:

- `connection_id` or `email`, as given
- `redirect_url`: as given, else the page's origin, else `''`
- `scopes`: as an array, the payload's or the SDK's
- `device`: the SDK's device id
- `create_tenant`, `invite_token`, `parent_challenge_id`, `code_challenge`, `code_challenge_method`,
  `state`: each only when given

The app id rides in the header, not the body. On a `human_only` app the request carries
`X-Passflow-Anti-Bot`, as the federated start does; the anti-bot operation is `federated.start`, and
its identifier is the email when the start is by email. `{ agentTool: true }` adds
`X-Passflow-Agent-Tool: 1`.

It answers `{ auth_url }` when that is an http or https address, and rejects otherwise. The SDK
never navigates: the caller goes to `auth_url`. No PKCE pair is created, so on a PKCE app pass your
own `code_challenge` and exchange the landing code yourself, or use the federated flow above.

## Start as a URL

`createEnterpriseAuthUrl(payload)` sends nothing and emits no event. It throws when the SDK has no
app id. The address carries `connection_id` or `email`, `scopes` (joined with a space),
`redirect_url`, `appId` and `device`, and `invite_token`, `create_tenant`, `code_challenge`,
`code_challenge_method`, `state` and `parent_challenge_id` when given.

Use it for plain links or server-rendered pages on a `bot_friendly` app. Pass `connection_id`
rather than `email`: an email in the address ends up in browser history and access logs. On
navigation:

- Success: 307 to the identity provider.
- A refusal of the enterprise start itself (`start_input`, `email_invalid`, `no_connection`,
  `connection_ambiguous`, no app): 307 to the server's error page with `?error=<id>&message=<text>`,
  not to `redirect_url`.
- A refusal after the hand-off to the federated start follows the federated rules: `redirect_url`
  with `?error=…`.
- 429, and the 403 of a `human_only` app: a JSON answer shown in the tab.

## Errors

Rejections are `PassflowError`, compared by `id`:

| Constant | Id | When |
|---|---|---|
| `ENTERPRISE_EMAIL_INVALID_ERROR_ID` | `error.api.enterprise.email_invalid` | The email is not one plain address (resolve and start) |
| `ENTERPRISE_START_INPUT_ERROR_ID` | `error.api.enterprise.start_input` | The start named neither or both of `connection_id` and `email` |
| `ENTERPRISE_NO_CONNECTION_ERROR_ID` | `error.api.enterprise.no_connection` | No connection serves the email's domain |
| `ENTERPRISE_CONNECTION_AMBIGUOUS_ERROR_ID` | `error.api.enterprise.connection_ambiguous` | Several connections serve it: show the picker and start by `connection_id` |

```typescript
try {
  const { auth_url } = await passflow.enterpriseStart({ email, redirect_url: window.location.origin });
  window.location.assign(auth_url);
} catch (error) {
  if (error instanceof PassflowError && error.id === ENTERPRISE_CONNECTION_AMBIGUOUS_ERROR_ID) {
    showPicker((await passflow.enterpriseResolve(email)).connections);
  }
}
```

The federated start's own ids (for example `error.federated.connection.unavailable`) and the
anti-bot ids ([anti-bot.md](anti-bot.md#errors)) reach the start unchanged. A 429 rejects with the
raw HTTP error, as every SDK POST does: `error.response.status` is 429 and
`error.response.headers['retry-after']` holds seconds. It is not retried.

Every rejection emits one `Error` event, with operation `enterprise.resolve` or `enterprise.start`.

## Cookie site

The identity provider's callback needs a cookie. From the server release that adds cookie delivery
on, the page behind `auth_url` sets it, so your page can be on any site. Go there in the same
browser. On an older server the start answer sets it, and the browser keeps it only when the page
and the Passflow server share a site. See [anti-bot.md](anti-bot.md#federated-sign-in).

The user's new token pair is issued at the landing, as for any federated sign-in.
