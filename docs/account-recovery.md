# Account recovery

A person who cannot log in proves who they are, then sets up a new passkey or password. The old
logins of the account are removed. Recovery signs nobody in: at the end the person logs in with the
new login.

Recovery needs a Passflow server version that is not released yet. Its number will be added here.
Show the link to recovery only when `AppSettings.recovery` is there: a server without recovery does
not send it.

The same server version changes what `resetPassword` answers. See
[Password reset](#password-reset): a caller of `resetPassword` must be changed.

## App setting

`AppSettings.recovery` is `{ methods }`, with the ways this app offers:

| Method | The person |
|---|---|
| `email_code` | gets a code by email: `start`, then `verify` |
| `recovery_code` | types a saved recovery code: `verify` |
| `admin_request` | asks the administrator for help: `requestAdmin` |

It is absent when the app offers none. A token from the administrator works also then, so keep the
recovery page open to it. The SDK does not read the setting before a call: a way that is off rejects
with 400 `error.recovery.not_offered`.

## Calls

All calls are on `passflow.recovery`.

| Call | Request | Recovery session |
|---|---|---|
| `start(who, options?)` | `POST /auth/recovery/start` | not needed |
| `requestAdmin(who, options?)` | `POST /auth/recovery/admin-request` | not needed |
| `verify(proof)` | `POST /auth/recovery/verify` | starts one |
| `sendSecondFactor(method)` | `POST /auth/recovery/second-factor/send` | needed |
| `verifySecondFactor(proof)` | `POST /auth/recovery/second-factor/verify` | needed, gets a new one |
| `addPasskey(options?)` | `POST /auth/recovery/passkey/start`, passkey, `POST /auth/recovery/passkey/complete` | needed, ends it |
| `setPassword(password)` | `POST /auth/recovery/password` | needed, ends it |
| `cancel()` | none | ends it |

`who` (`AccountRecoveryIdentifier`) is exactly one of `{ email }`, `{ phone }` and `{ username }`.

```typescript
// 1. Email a code. The answer is the same for a known and an unknown account.
const { recovery_id, code_length } = await passflow.recovery.start({ email: 'ann@example.com' });

// 2. Prove it. `next` says what comes now.
let step = await passflow.recovery.verify({ method: 'email_code', recovery_id, code });

// 3. Prove a second factor, when one is owed.
if (step.next === 'second_factor') {
  const { challenge_id } = await passflow.recovery.sendSecondFactor('sms_otp');
  step = await passflow.recovery.verifySecondFactor({ method: 'sms_otp', code: textedCode, challenge_id });
}

// 4. Set up a new login, then show the login page.
if (step.next === 'set_up') await passflow.recovery.addPasskey(); // or setPassword(newPassword)
if (step.next === 'admin') showAskYourAdministrator();
```

## The first proof

`verify` takes one of (`AccountRecoveryProof`):

- `{ method: 'email_code', recovery_id, code }`: the emailed code. `recovery_id` is from `start`.
- `{ method: 'recovery_code', code, email }`: a saved recovery code, with `email`, `phone` or `username`.
- `{ method: 'admin_token', code, user_id }`: a token from the administrator, with `user_id`, `email`,
  `phone` or `username`. The administrator's link has both after the `#`:
  `#recovery_token=...&user_id=...`. Your page reads them; the SDK does not.

Recovery codes and tokens may be typed in lower case and with spaces: the SDK changes them to the
saved form.

## What comes next

`verify` and `verifySecondFactor` answer an `AccountRecoveryStep`:

| `next` | Also in the answer | What the page does |
|---|---|---|
| `second_factor` | `second_factors`, `expires_in` | Asks for one of the factors. An empty list means that only the administrator can help |
| `set_up` | `set_up` (`passkey`, `password`), `expires_in`, `recovery_codes_left` | Offers a new login |
| `admin` | nothing | Says that only the administrator can help. Nothing was changed |

`expires_in` is in seconds. `recovery_codes_left` is absent when the person holds none.

For `sms_otp` and `email_otp` call `sendSecondFactor(method)` first and give its `challenge_id` to
`verifySecondFactor`. For `totp` and `recovery_code` call `verifySecondFactor({ method, code })` at once.
The method is `recovery_code` here; the second factor of a sign-in calls it `recovery_codes`.

## The new login

`addPasskey` and `setPassword` answer an `AccountRecoveryResult`:

```json
{ "status": "recovered", "set_up": "passkey", "removed": ["passkey", "password", "google"], "recovery_codes_left": 6 }
```

`removed` names the kinds of login that are gone: `passkey`, `security_key`, `password` or a provider. The
answer holds no tokens. Show the login page.

An older sign-in that waits for its second factor is dropped: `isTwoFactorVerificationRequired()` is false after
it. After an error or a closed passkey prompt it stays.

`addPasskey` takes `relyingPartyId` (default: the page's host name). The passkey must check the person
with a fingerprint, a face or a PIN.

## The recovery session

Between the steps the server knows the person by a recovery session. The SDK keeps it in memory, in
this `Passflow` object only. It is in no answer, event, error or storage, and a reload loses it.

It ends:

- after `addPasskey` or `setPassword` is done, and after `next: 'admin'`;
- with `cancel()`, `setAppId()`, a new `start()` and a new `verify()`, also when that `start()` or `verify()` fails;
- when its time (`expires_in`) is over;
- when the server answers `error.recovery.session.ended` or `error.recovery.incomplete`.

It stays after a wrong second proof, a refused password or passkey, a passkey prompt the person closes,
and a network failure: the person can try again.

A call that needs a session and has none rejects with 401 `error.recovery.session.ended`, and nothing is
sent. It is the server's own id, so the page handles one case: start again.

A late answer of an older recovery changes nothing in a newer one. A late `verify` or `verifySecondFactor`
rejects with `error.recovery.session.ended`. A late `addPasskey` or `setPassword` that the server has done
still returns its result: the login was changed.

The session of a signed-in user is a different thing. Recovery does not read, change or end the one the SDK
stores, in any token delivery mode and on the hosted login page. But the server ends the sessions of the person
whose login changed. So after `addPasskey` or `setPassword` show the login page, also when
`isAuthenticated()` is still true.

One exception on the hosted login page: a 401 `error.api.hosted_session.required`, and a 401
`error.api.request.token.invalid` on a call without a bearer, still end the hosted session, as on every call.

## Errors

A refused call rejects with a `PassflowError` with the server's `id` and `status`.

| Status | Id | Constant |
|---|---|---|
| 400 | `error.recovery.not_offered` | `ACCOUNT_RECOVERY_NOT_OFFERED_ERROR_ID` |
| 400 | `error.recovery.passkey_not_verified` | `ACCOUNT_RECOVERY_PASSKEY_NOT_VERIFIED_ERROR_ID` |
| 401 | `error.recovery.proof.invalid` | `ACCOUNT_RECOVERY_PROOF_INVALID_ERROR_ID` |
| 401 | `error.recovery.session.ended` | `ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID` |
| 429 | `error.recovery.rate_limited`, with `retryAfter` in seconds | `ACCOUNT_RECOVERY_RATE_LIMITED_ERROR_ID` |
| 500 | `error.recovery.incomplete` | `ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID` |

- After `error.recovery.incomplete` the new login is saved, but an old one may still work. Tell the
  person to contact the service.
- `sendSecondFactor` can also reject with `PassflowSmsQuotaExceededError` or `PassflowSendLimitError`, as
  other code sends do ([two-factor-codes.md](two-factor-codes.md)).
- An app that takes only SSO refuses with the ids of [sso.md](sso.md).
- Without `platform.passkeys`, `addPasskey` rejects with
  `Error('Passkeys are not supported on this platform')`. When the person closes the prompt, it rejects
  with the browser's error.

The SDK does not retry a refused call. One exception is the anti-bot check: it sends a covered call (`start`,
`requestAdmin`) once more, with a value, when the server asks for one ([anti-bot.md](anti-bot.md)).

No error holds the code, the password or the recovery session.

## Events

Recovery sends no success event, and no `SignIn`, `Register` or `SignOut`. Each failure sends one `Error`
with one of these operations: `recovery.start`, `recovery.request-admin`, `recovery.verify`,
`recovery.second-factor.send`, `recovery.second-factor.verify`, `recovery.passkey.add`,
`recovery.password.set`.

`start` and `requestAdmin` are covered by the anti-bot check ([anti-bot.md](anti-bot.md)), with the
operations `recovery.start` and `recovery.request-admin`.

## Password reset

`resetPassword` asks the server to change the password and sign nobody in. With a server version that
supports it (not released yet, the number will be added here), the answer is:

```json
{ "status": "password_changed", "redirect_url": "https://app.example.com/after-login" }
```

**What a caller must change.** This answer holds no tokens, and `SignIn` does not fire. Code that reads
`access_token`, or waits for `SignIn`, after a reset stops working with that server. Check the answer
with `isPasswordChanged` and show the login page:

```typescript
import { isPasswordChanged } from '@passflow/core';

const answer = await passflow.resetPassword(newPassword);
if (isPasswordChanged(answer)) {
  // Nobody is signed in. Keep answer.redirect_url, if there is one, for after the login.
  showLogin('Your password is changed. Log in with it.');
} else {
  // A sign-up was finished, or the server is older: go on as after signIn().
  continueSignIn(answer);
}
```

- The SDK does not touch a session it stored before the reset. But the server ends the sessions of the person
  whose password changed. So show the login page also when `isAuthenticated()` is still true.
- A sign-in that waits for its second factor is dropped: `isTwoFactorVerificationRequired()` is false after it.
- **Keep both branches for good.** A password sign-up that goes on from an emailed link ends on the same
  page and the same call, and it still signs in, also on a new server: a new token pair, a second factor or
  an email step. Choose with `isPasswordChanged`, not by the server's version.
- An older server also signs in with a reset.
- 403 `error.reset.password_saved.sign_in_again` (`PASSWORD_SAVED_SIGN_IN_AGAIN_ERROR_ID`): the new password
  is saved, and the person must log in with it.
- `SignInStart` still fires before the request.
- A refused reset link no longer marks a stored session invalid.

## Recovery codes

`passflow.twoFactor.issueRecoveryCodes()` issues recovery codes without sending a code first. See
[two-factor-codes.md](two-factor-codes.md#recovery-codes-without-a-code).
