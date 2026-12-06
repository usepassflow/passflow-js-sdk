# Security keys

A **security key** is a WebAuthn credential the user picks after typing who they are: an email, a
phone number or a username. The server answers the start with the credentials of that user, and the
browser asks for the matching key. Passkeys are the discoverable kind (`passkeyRegister`,
`passkeyAuthenticate`, `getUserPasskeys`, …): the browser offers them without an identifier. The two
stay separate: a security key is never listed or offered as a passkey, and a passkey never as a
security key.

## App setting

`AppSettings.security_keys` (`SecurityKeysSetting`) says what a security key may do on the app:

| Value | Sign up and sign in with a key | A signed-in user adds a key |
|---|---|---|
| `sign_in` | yes | yes |
| `second_factor` | no | yes |
| `off` | no | no |

A server that does not report the setting means `second_factor`. The SDK does not read the setting
before a call: a call the setting refuses rejects with 403
`error.api.passkey.app.not.support.non.discoverable.passkey`.

## Calls

| Call | Request |
|---|---|
| `securityKeyRegister(payload, options?)` | `POST /auth/webauthn/register/start`, security key, `POST /auth/webauthn/register/complete` |
| `securityKeyAuthenticate(payload, options?)` | `POST /auth/webauthn/authenticate/start`, security key, `POST /auth/webauthn/authenticate/complete` |
| `getUserSecurityKeys()` | `GET /user/webauthn` |
| `renameUserSecurityKey(name, securityKeyId)` | `PUT /user/webauthn/{securityKeyId}`, body `{ name }` |
| `deleteUserSecurityKey(securityKeyId)` | `DELETE /user/webauthn/{securityKeyId}` |
| `addUserSecurityKey(options?)` | `POST /user/webauthn/add/start`, security key, `POST /user/webauthn/add/complete` |

These need Passflow server v0.159.1 or later; an older server answers them 404. There are no admin
routes: with no app id the call goes to the app route and the server refuses it.

`AuthAPI` (`securityKeyRegisterStart`, `securityKeyRegisterComplete`, `securityKeyAuthenticateStart`,
`securityKeyAuthenticateComplete`) and `UserAPI` (`getUserSecurityKeys`, `renameUserSecurityKey`,
`deleteUserSecurityKey`, `addUserSecurityKeyStart`, `addUserSecurityKeyComplete`) have the same calls
one per route, without the ceremonies. The completes send the credential as `webauthn_data` (passkey
completes send `passkey_data`). Path ids are URL-encoded.

## Identifier

The identifier goes flat in the start body, and the types allow exactly one:

- Sign-up (`PassflowSecurityKeyIdentifier`): `email`, `phone` or `username`.
- Sign-in (`PassflowSecurityKeySignInIdentifier`): `email`, `phone` or `username`, or `user_id` for a
  user the page already knows.

The server refuses none or more than one with 400 `error.api.passkey.user.id.not.filled`. It turns a
phone number into E.164; the SDK sends what it is given. The server answers every identifier alike: for
an unknown one the browser finds no matching key and the ceremony rejects, or the complete answers 400
`error.passkey.security_key.assertion.invalid`. Show the error and let the user try again.

## Sign-up

```typescript
const answer = await passflow.securityKeyRegister({
  email: 'user@example.com',
  relying_party_id: window.location.hostname,
  redirect_url: '',
  scopes: ['id', 'offline', 'email', 'openid'],
});
```

The payload has the `passkeyRegister` fields (`passkey_display_name`, `passkey_username`,
`invite_token`, `scopes`, `relying_party_id`, `redirect_url`) plus the identifier and
`parent_challenge_id` (the hosted login's OIDC sign-in this one continues). The SDK adds `device`, `os` and `create_tenant`, and on a PKCE app `code_challenge`; it
does not change the object you pass. The complete answers one of:

- a new token pair (or a code, which the SDK redeems): stored, then `Register` and `SignIn`;
- a second factor: `TwoFactorRequired`, finished with `passflow.twoFactor`;
- the email code step: `EmailVerificationRequired` with `operation: 'sign-up'` and the email, finished
  with `verifyEmailCode({ challenge_id, otp })`, which emits `Register` and `SignIn`.

The start answers 409 `error.passkey.user.id.is.already.registered` when the identifier has an account.

## Sign-in

```typescript
const answer = await passflow.securityKeyAuthenticate({
  email: 'user@example.com',
  relying_party_id: window.location.hostname,
});
```

The payload is the identifier, `relying_party_id`, and optionally `scopes`, `redirect_url` (a
registered redirect URL, or empty), `invite_token` and `parent_challenge_id`. The answer is a new token
pair (stored, then `SignIn`) or a second factor (`TwoFactorRequired`).

The key must verify the user (PIN or fingerprint); a key that signed without it is refused with 403
`error.passkey.security_key.user_verification.required`. With `deviceKey: true` and an enrolled device
key, the complete carries a `use: "sign_in"` device proof, as for passkeys (`docs/device-key.md`).

Both starts are covered by the anti-bot check (`docs/anti-bot.md`), with the operations
`security-key.register` and `security-key.authenticate`; the identifier sets the built-in check's
difficulty (none for a `user_id` sign-in). The completes carry no anti-bot value. Neither call sends a
risk-provider id.

## Errors

| Where | Error |
|---|---|
| no `platform.passkeys` | `Error('Security keys are not supported on this platform')` |
| the user cancels the ceremony | `Error('Security key registration was not completed')` / `Error('Security key authentication was not completed')` |
| start, the setting refuses | 403 `error.api.passkey.app.not.support.non.discoverable.passkey` |
| start, none or more than one identifier | 400 `error.api.passkey.user.id.not.filled` |
| sign-up, the identifier has an account | 409 `error.passkey.user.id.is.already.registered` |
| sign-in complete, any failure before the key signed | 400 `error.passkey.security_key.assertion.invalid` |
| sign-in complete, signed without PIN or fingerprint | 403 `error.passkey.security_key.user_verification.required` |
| sign-in complete, no new token pair | 401 |
| add start or complete, setting `off` | 403 `error.api.passkey.app.not.support.non.discoverable.passkey` |

Server errors reject with `PassflowError` (`id` as above). Each failed `securityKeyRegister` or
`securityKeyAuthenticate` emits one `Error` event with `operation` `security-key.register` or
`security-key.authenticate` and `code` the error id. The SDK does not retry.

## Managing keys

`getUserSecurityKeys` answers the same rows as `getUserPasskeys` (`PassflowUserPasskey[]`). Listing,
renaming and deleting are always allowed. `addUserSecurityKey` needs a setting other than `off`; it
takes `relyingPartyId` (default: the page's host name), `passkeyDisplayName` and `passkeyUsername`.
A failure emits one `Error` event with `operation` `security-key.list`, `security-key.rename`,
`security-key.delete` or `security-key.add`.
