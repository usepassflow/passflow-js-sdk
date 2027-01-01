# Emailed and texted second-factor codes

A user's verified email or phone number can be a second factor: the server sends a code there
(`email_otp`, `sms_otp`), and the user types it in. This page covers the calls that send or use such
a code:

| Call | Request |
|---|---|
| `passflow.twoFactor.requestChallenge(payload)` | `POST /v2/auth/2fa/challenge` |
| `passflow.twoFactor.switchToAlternative(payload)` | `POST /v2/auth/2fa/alternative` |
| `passflow.twoFactor.verifyV2(payload)` | `POST /v2/auth/2fa/verify` |
| `passflow.twoFactor.pushStatus(challengeId)` | `POST /v2/auth/2fa/push/status` |
| `passflow.twoFactor.startRecoveryCodesByCode(via)` | `POST /v2/user/2fa/setup/start` |
| `passflow.twoFactor.completeRecoveryCodesByCode(setupId, code)` | `POST /v2/user/2fa/setup/complete` |
| `passflow.requestAddressChangeProof(method)` | `POST /v2/user/address-change/proof` |
| `passflow.updateProfile(patch, proof?)` | `PATCH /user/profile` |
| `passflow.twoFactor.getRegisteredMethods(query?)` | `GET /v2/user/2fa/methods` |

`passflow.twoFactor.issueRecoveryCodes()` is not in the table: it sends and uses no code. It calls
`POST /v2/user/2fa/setup/start` and needs a server version that is not released yet. See
[Recovery codes without a code](#recovery-codes-without-a-code).

The calls in the table need Passflow server v0.114.0 or later.

## Codes at sign-in

A sign-in waiting on its second factor asks for a challenge. When the challenged method is
`email_otp` or `sms_otp`, the answer says where the code went and for how long it holds:

```typescript
const challenge = await passflow.twoFactor.requestChallenge({});
// challenge.method: 'email_otp'
// challenge.code_sent_to: 'j***@e***.com'  (masked)
// challenge.code_digits: 6                 (4 to 8; absent means six)
// challenge.expires_in_minutes: 5          (whole minutes, at least 1)

await passflow.twoFactor.verifyV2({
  challenge_id: challenge.challenge_id,
  method: challenge.method,
  response: code,
});
```

- **Size the code input from `code_digits`.** Absent means six. The answer is returned as the server
  sent it: the SDK does not check the value.
- **Asking again sends nothing.** Without `resend`, a challenge request while this sign-in's code is
  still live answers that same challenge again (same `challenge_id`), and no new code is sent. A
  page reload can call `requestChallenge` safely.
- **"Send a new code"** is `requestChallenge({ resend: true })`, or
  `switchToAlternative({ challenge_id, method, resend: true })` for another method. A new code is
  sent, the answer has a new `challenge_id`, and the previous code stops working.
- **A wrong code** answers 401 `error.api.request.2fa_code.invalid`. Each code allows four tries.
- **A spent, replaced or used-up code** answers 401 `error.otp.expired`. Ask for a new code with
  `resend: true`; the SDK never does it on its own.
- `getTwoFactorEnrollment()` may answer `{ enrollment: 'unavailable', verify_address: true }`: the
  only way on is an email or phone number the user has not verified yet.
- With `hostedSession: true` the pending second factor is kept in memory only, so after a page reload
  the user signs in again (see [hosted-session.md](hosted-session.md#sign-in)).

## Codes at step-up

`passflow.upgrade` and `passflow.hostedUpgrade` offer emailed and texted codes when the step-up
answer lists them in `available_factors`, in the server's order. Without the list, the default order
is TOTP, passkey, emailed code, texted code, recovery codes (`DEFAULT_UPGRADE_FACTORS`; the factors
are exported as `emailOtpFactor` and `smsOtpFactor`). The code goes out through
`POST /auth/upgrade/start`, or `POST /auth/session/upgrade/start` for the hosted session.

Codes at step-up need Passflow server src/v0.114.0 or later. From src/v0.115.0 on, a start while
the session's code for that method is still live answers with that code again and sends nothing.

- **The code is sent when the user picks the factor.** The prompt's `onFactorSelected('email_otp')`
  asks for it, and the prompt's `onCodeSent` slot is called with an `UpgradeCodeSent`:
  `{ factor, codeSentTo, codeDigits, expiresAt, resent }` (`codeSentTo` masked, such as
  `j***@e***.com`). Picking the same factor again asks for nothing. Picking the other code factor asks
  for its code; switching back answers with the first code again while it is live.
- **Size the code input from `codeDigits`**, 4 to 8. Absent means six; the SDK leaves it out when the
  server sends no number or one outside 4 to 8. Each new code brings its own.
- Only the open prompt of a running step-up asks for a code: a prompt left on screen after its step-up
  ended sends nothing, and its `resend` rejects with `UpgradeFactorError`.
- **A wrong code** (401 `error.api.request.2fa_code.invalid`) re-opens the prompt with
  `previousError` and `codeSent`, and the next answer goes against the same challenge. No new code is
  sent. Each code allows four tries.
- **A spent or expired code** (401 `error.upgrade.challenge_invalid`, also after the fourth wrong
  try) gets one new code, then the prompt re-opens with the new `codeSent` (`resent: true`). On the
  step-up's last attempt nothing is sent, and the step-up rejects with `attempts_exhausted`. When that
  new code is refused (a 429, say), the step-up ends with the refusal's error.
- **"Send a new code"** is `request.resend(factor)`. It asks with `resend: true` and resolves with
  the server's answer, which the next submit uses. `resent` tells whether a new code went out:
  - `true`: a new code, in place of the one held before.
  - `false`: the server answered with the live code again and sent nothing. Servers from
    src/v0.115.0 up to src/v0.153.2 do this while the code is live: say "your code is still on its
    way" rather than "new code sent". A new code goes out once that one is spent or expired. From
    src/v0.154.0 on, the server honours `resend: true` for codes and sends a new one.

  It rejects for a factor that sends no code, and with the send's error (such as a 429
  `rate_limited`) when the request fails; the code held before still works.
- **A refused send** (an older server without codes at step-up, or an address the user has not set
  up) is reported on the next submit as that answer's error, with no second send. A
  `not_registered` refusal drops the factor for this step-up and the prompt re-opens with the others.
- A prompt that does not call `onFactorSelected` still works: its first answer sends the code and
  fails (as an empty code, or as `wrong_code` if it held digits), and the re-opened prompt takes the
  code. That first answer counts as one of the step-up's four attempts.

```typescript
const prompt: UpgradePromptHandler = (request) => {
  request.onCodeSent = (sent) => showHint(`Code sent to ${sent.codeSentTo}`);
  return showUpgradeDialog({
    factors: request.factors,
    onPick: (factor) => request.onFactorSelected(factor),
    onResend: (factor) => request.resend(factor),
  });
};
```

## Push at sign-in

When the challenged method is `push_webpush`, the user approves the sign-in on another device. The
challenge carries `number_match`, the number the user types on the approving device, and
`expires_in_seconds`, the seconds the push can still be answered. Show the number, then poll
`pushStatus` until the push is approved, and finish the sign-in with `verifyV2` without a
`response`:

```typescript
const challenge = await passflow.twoFactor.requestChallenge({});
// challenge.method: 'push_webpush'
// challenge.number_match: '42'
// challenge.expires_in_seconds: 90

const status = await passflow.twoFactor.pushStatus(challenge.challenge_id);
// { status: 'pending', expires_in_seconds: 74 }  or  { status: 'approved' }

if (status.status === 'approved') {
  await passflow.twoFactor.verifyV2({ challenge_id: challenge.challenge_id, method: 'push_webpush' });
}
```

- A pending answer without `expires_in_seconds` from the server reads as `0`.
- `pushStatus` goes with the sign-in's 2FA token as the Bearer, like `requestChallenge`.
- **Denied:** 403 `error.2fa.push.denied`. **Expired:** 401 `error.2fa.push.expired`. **No push
  configured on the server:** 501 `error.2fa.push.not_configured`. Each rejects with a
  `PassflowError` carrying the id and emits one `Error` with operation `2fa.push.status`.

## Send refusals

A call that sends a code can be refused with 429. Two of those refusals reject as typed errors, both
`PassflowError` subclasses with the server's `id`, `message` and `status`:

| Error | id | Meaning |
|---|---|---|
| `PassflowSmsQuotaExceededError` | `error.2fa.sms.quota.exceeded` (`TWO_FACTOR_SMS_QUOTA_EXCEEDED_ERROR_ID`) | The user's monthly text quota is spent. The server's message: "Too many text messages were sent to this account this month. Use another method or try again next month." |
| `PassflowSendLimitError` | `error.2fa.rate_limit_exceeded` (`TWO_FACTOR_SEND_LIMIT_ERROR_ID`) | The app's send limit (per user and method) or the challenge budget is spent. `retryAfter` holds the seconds from `Retry-After`, or `undefined` when the server sent none. On `updateProfile` it can also come from the proof check: too many wrong codes, not a spent send limit. |

The calls that reject with them: `requestChallenge`, `switchToAlternative`,
`startRecoveryCodesByCode`, `completeRecoveryCodesByCode`, `requestAddressChangeProof` and
`updateProfile`. Any other 429 on these calls without a `challenge_id` (see below), and every 429 on
any other call (`verifyV2` included), rejects as before: a POST with the raw axios error (`error.response.status`), not retried.

A refused login code (`requestChallenge`, `switchToAlternative`, a resend) also says how the sign-in
goes on: both errors carry `challenge` (`TwoFactorSendRefusalChallenge`) when the body has a
`challenge_id`, and `undefined` otherwise.

On `requestChallenge` and `switchToAlternative` (a resend included), and on no other call, any
other refused send whose body carries a `challenge_id`, whatever its status, rejects as
`PassflowSendRefusedError`: a `PassflowError` subclass with the server's `id`, `status` and
`message`, and `challenge` always set. The server answers these, among others:

| id | Status | Meaning |
|---|---|---|
| `error.sms.number.invalid` | 400 | The phone number cannot take text messages. |
| `error.sms.credit.empty` | 402 | No text credit is left. |
| `error.sms.country.not_allowed` | 403 | Text messages to this country are not allowed. |
| `error.sms.project.spend_cap` | 429 | The project's text spend cap is reached. |
| `error.sms.project.daily_cap` | 429 | The project's daily text cap is reached. |
| `error.rate_limit.unavailable` | 503 | The send limit could not be counted. |

With a `challenge_id`, `PassflowSmsQuotaExceededError` and `PassflowSendLimitError` keep their own
class at any status. A body without a `challenge_id` rejects as it did before.

| Field | Meaning |
|---|---|
| `challenge_id` | The challenge to go on with: the live code, if one was sent before, still verifies against it. |
| `suggested_method` | The method to suggest. |
| `alternative_methods` | The methods to switch to with `switchToAlternative`. Never the refused method; `undefined` when there are none. |

```typescript
import { PassflowSendLimitError, PassflowSendRefusedError, PassflowSmsQuotaExceededError } from '@passflow/core';

try {
  await passflow.twoFactor.requestChallenge({ resend: true });
} catch (e) {
  if (e instanceof PassflowSendLimitError) showMessage(`Try again in ${e.retryAfter ?? 60} seconds.`);
  else if (e instanceof PassflowSmsQuotaExceededError) showMessage(e.message);
  // Go on with e.challenge.challenge_id: switchToAlternative({ challenge_id, method }) with a picked method.
  else if (e instanceof PassflowSendRefusedError) offerMethods(e.challenge);
  else throw e;
}
```

A 503 `error.rate_limit.unavailable` (the limit could not be counted, with `Retry-After`) without a
`challenge_id` stays a plain `PassflowError` with that id.

## Recovery codes for code users

A user whose second factor is an emailed or texted code gets recovery codes by proving a code sent
to that address. The session must be at level 2 (acr `"2"`).

```typescript
const { setup_id, code_sent_to, code_digits } = await passflow.twoFactor.startRecoveryCodesByCode('email_otp');
// ask the user for the code sent to code_sent_to; size the input from code_digits (absent means six,
// and the SDK does not check the value)
const { recovery_codes } = await passflow.twoFactor.completeRecoveryCodesByCode(setup_id, code);
// show the 8 codes once; they replace any older ones
```

Neither call raises a success event. A failure raises one `Error` event with the operation
`2fa.recovery-codes.start` or `2fa.recovery-codes.complete`.

**Below level 2** both answer 403 `error.2fa.recovery_codes.step_up_required` with
`WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="2"`. What the caller
gets depends on the step-up seam:

1. **No step-up installed** (`passflow.upgrade.enable()` never called, the default): the call rejects
   with `PassflowRecoveryCodesStepUpRequiredError`. Its `challenge` is the parsed RFC 9470
   challenge, at least `{ acrValues: '2', requiredLevel: 2, status: 403 }`; that minimum also applies
   when a cross-origin answer does not expose `WWW-Authenticate`. Step up or sign in again, then
   repeat the call.
2. **Step-up installed but it does not act**: no `url` in `PassflowConfig`, an unreadable header, or
   a replay policy that refuses POST (`replay: 'idempotent-only'`). The call rejects with the same
   `PassflowRecoveryCodesStepUpRequiredError`.
3. **Step-up installed and in scope**: the prompt opens. On success the request is sent once more
   with the same body and the call resolves with the setup answer (the server refuses before any
   code is sent, so this is safe). A cancelled or failed step-up rejects with the upgrade error
   (`UpgradeCancelledError`, `UpgradeUnsatisfiableError`, `UpgradeInsufficientError`, ...).

A user whose only factor is an emailed or texted code finishes case 3 with that code (see
[Codes at step-up](#codes-at-step-up)).

Other refusals, as plain `PassflowError`:

- 400 `error.2fa.method.not_supported`: `via` is not a code method.
- 400 `error.2fa.method.not_enabled`: that address is not a second factor on this app.
- 400 `error.api.request.2fa.already_enabled`: the user has TOTP; use `regenerateRecoveryCodes`.
- 400 `error.api.request.2fa_code.invalid` or `error.otp.expired` on complete.

## Recovery codes without a code

`issueRecoveryCodes` issues the codes in one call, without sending a code first. It needs a server version
that is not released yet; the number will be added here.

```typescript
const { recovery_codes } = await passflow.twoFactor.issueRecoveryCodes();
// show the codes once; they replace any older ones
```

The call asks for a recent login. Without one it answers the same 403
`error.2fa.recovery_codes.step_up_required` as above, and the three cases above apply. The `challenge` of its
`PassflowRecoveryCodesStepUpRequiredError` always has a `maxAge`: pass it on when you step up. A failure raises
one `Error` event with the operation `2fa.recovery-codes.issue`; a success raises none.

## Changing the email or phone number

A profile save that changes `email` or `phone_number` carries a proof:

```typescript
// an emailed or texted code, sent to the CURRENT address
const { challenge_id } = await passflow.requestAddressChangeProof('sms_otp');
await passflow.updateProfile(
  { phone_number: '+15550100' },
  { method: 'sms_otp', challenge_id, code: '123456' },
);

// or a TOTP or recovery code, with no challenge
await passflow.updateProfile({ email: 'new@example.com' }, { method: 'totp', code: '123456' });
```

- `requestAddressChangeProof(method)` sends a code to the user's current verified email or phone; it
  holds for 10 minutes. It answers 400 `error.2fa.method.not_supported` when that address cannot get
  codes, and the send refusals above.
- `challenge_id` goes with `email_otp` and `sms_otp` only; the `AddressChangeProof` type enforces it.
- A recovery code used as the proof is spent by the change.
- Without a proof that holds, the save rejects with `PassflowAddressChangeProofRequiredError` (403,
  `error.user.address.change.proof.required`, `ADDRESS_CHANGE_PROOF_REQUIRED_ERROR_ID`).
- No proof is needed after a sign-in or step-up with a second factor (AAL2) in the last 15 minutes,
  or when the user has nothing to prove with.
- `updateProfile(patch)` writes only the fields in `patch` and answers the saved user. Without
  `proof`, the body has no `proof` key.

Failures raise one `Error` event with the operation `profile.address-proof` or `profile.update`.

## Discovery

`getRegisteredMethods()` lists the user's factors in the order sign-in challenges them. Verified
addresses appear as `email_otp` and `sms_otp` items. An optional query narrows it; keys left
`undefined` are not sent, and with no keys the request has no query:

```typescript
const methods = await passflow.twoFactor.getRegisteredMethods({ purpose: 'upgrade', required_acr: '2', max_age: 300 });
```

Each item may carry:

| Field | Meaning |
|---|---|
| `reaches_acr_max` | The highest acr a step-up with this factor reaches (`'1'`, `'2'`, `'3'`); `''` without a session |
| `requires_prepare` | The client asks for a challenge first (every method but `totp` and `recovery_codes`) |
| `code_sent_to_hint` | The masked address of an `email_otp` or `sms_otp` item; `''` otherwise |
| `recommended` | `true` on the first item |
| `preferred` | The user's preferred method; not sent with `purpose: 'upgrade'` |

`purpose: 'upgrade'` or `required_acr` without an active session answers 400
`error.upgrade.no_session`; a bad query answers 400. Failures raise one `Error` event with the
operation `2fa.methods.registered`.
