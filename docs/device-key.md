# Device keys

With `deviceKey: true`, the browser keeps its own signing key and proves it holds that key when it
signs in and on every refresh. A session bound to the key cannot be refreshed from another device
with a copied refresh token. Needs Passflow server v0.137.0 or later.

```ts
const passflow = new Passflow({ url, appId, deviceKey: true });
```

The option is off by default. Off, the SDK behaves exactly as without it: it opens no IndexedDB
database, sends no new header and no new request, and `/auth/refresh` goes out as before.

## What is stored where

| What | Where |
|---|---|
| The key pair (ECDSA P-256, ES256). The private key is non-extractable: script can sign with it but never read it. | IndexedDB, database `passflow_device_key` (`<keyStoragePrefix>_passflow_device_key` with a prefix), object store `key`, record `current` |
| The public key as a JWK, the last counter value signed, and whether the key is enrolled | The same record |
| `refresh_challenge` of the last token answer | `localStorage` (the platform storage), next to the CSRF token, per app; removed with the tokens |

The key belongs to the origin and storage prefix, like the device id (`X-Passflow-DeviceId`) it
signs for. Every tab and every app id on that origin and prefix shares one key, because the server
keeps one key per user and device.

## What each request carries

The proof is a compact JWS in `X-Passflow-Device-Proof`:

```
header  {"alg":"ES256","typ":"pf-device-proof+jwt","jwk":{"kty":"EC","crv":"P-256","x":"…","y":"…"}}
payload {"jti":"<challenge>","ctr":<counter>,"did":"<device id>","use":"enrol|sign_in|refresh|push_enrol|push_info|push_approve|push_deny","iat":<unix seconds>}
```

`ctr` rises with every proof the browser signs, across all tabs: it is taken from one IndexedDB
transaction and stored before the proof is signed.

| Request | With the option on |
|---|---|
| `POST /auth/login` (`signIn`) | When the key is enrolled: `POST /auth/device/challenge` first, then the login with a `use: "sign_in"` proof over that challenge. If the challenge or the signature fails, the login goes without a proof. |
| `POST /auth/passkey/authenticate/complete` (`passkeyAuthenticate`) | The same, after the passkey ceremony. |
| `POST /auth/webauthn/authenticate/complete` (`securityKeyAuthenticate`) | The same, after the security-key ceremony. |
| `POST /auth/refresh` | Always `withCredentials: true`. When the key is enrolled, a `use: "refresh"` proof over the refresh challenge of the token presented: in JSON mode the SDK hashes the refresh token it sends; in cookie mode it uses the stored `refresh_challenge`, and the body is `{}`, or `{"upgrade": …}` for a step-up. Every attempt, retries and the step-up commit included, signs a new counter value. |
| `POST /user/device/key` (enrolment) | A `use: "enrol"` proof over a new challenge, body `{"proof","key_storage":"software"}`. |

The refresh challenge is base64url (no padding) of SHA-256 of the refresh token. Every token
answer states it as `refresh_challenge`.

## Enrolment

The key is created and enrolled after a second factor:

- **Automatically**, when a sign-in completes its second factor (`twoFactor.verify`,
  `useRecoveryCode`, `verifyV2`, `confirmEnrollment` with `completeLogin`). The enrolment runs
  before the call resolves. If it fails, an `Error` event with operation `device-key.enrol` reports
  it and the sign-in result is unchanged.
- **On demand**, with `passflow.enrolDeviceKey()`, for example after a step-up. The server needs a
  second factor in the last 10 minutes; without one it answers 403
  `error.device.key.step_up_required` with an RFC 9470 challenge. With an upgrade prompt handler
  installed, the SDK's upgrade interceptor runs the step-up and repeats the request. Without one,
  the call rejects.

With `hostedSession: true` the automatic enrolment runs after `SignIn`, for the session's own app, and a
reused key turns the state `signed-out` with no `SignOut` event (see [hosted-session.md](hosted-session.md)).

Enrolment binds the signed-in session to the key. A sign-in with an enrolled key binds the new
session at once.

## Push-approval proofs

An app that approves sign-ins from this browser signs its push-approval requests with the same
key: `passflow.devicePushProof(use, jti)`. It uses the same IndexedDB record and the same counter,
so each call takes the next counter value, above any sign-in or refresh proof before it. The SDK
sends nothing itself: the app puts the proof on its own request, with the device id
(`passflow.getDeviceId()`) in `X-Passflow-DeviceId` (`DEVICE_ID_HEADER_KEY`).

| `use` | `jti` |
|---|---|
| `push_enrol` (register this browser for push approvals) | The `challenge` of `POST /auth/device/challenge` |
| `push_info` (read a pending approval) | `await pushChallengeOf(challengeId)` |
| `push_deny` (refuse it) | `await pushChallengeOf(challengeId)` |
| `push_approve` (approve it) | `await pushChallengeOf(challengeId, typedNumber)`, with the number the user typed |

`pushChallengeOf(challengeId, number = '')` is base64url (no padding) of SHA-256 of the UTF-8
bytes of `challengeId + "\n" + number`, the value the server compares the proof's `jti` to.

```ts
import { DEVICE_ID_HEADER_KEY, pushChallengeOf } from '@passflow/core';

const proof = await passflow.devicePushProof('push_approve', await pushChallengeOf(challengeId, typedNumber));
if (!proof) throw new Error('This browser has no enrolled device key.');
const headers = { 'X-Passflow-Device-Proof': proof, [DEVICE_ID_HEADER_KEY]: passflow.getDeviceId() };
```

`devicePushProof` resolves `undefined` with the option off, in BFF mode, without IndexedDB or
`crypto.subtle`, and when no enrolled key is stored. If IndexedDB or WebCrypto throws while reading
the key or signing, the call rejects with that error and the key is kept: show "try again". It
sends no request and emits no event.

## Errors and events

| What happens | What the app sees |
|---|---|
| A refresh (not the step-up commit, below) answers any `error.device.*` id (`error.device.key.reused`: the key was used with a counter that did not rise or was retired; `error.device.proof.required`: no valid proof) | The key is deleted. The session ends at once, in every tab of that session: one `Error` (operation `refresh`, `code` = the id, `refresh.willRetry: false`), then `SessionExpired{reason: 'refresh_failed'}`. The refresh call rejects with the error. No retry, no strikes. |
| The SDK cannot read the key or sign a refresh proof (IndexedDB or WebCrypto throws) | The same, with `code: 'error.device.proof.unavailable'`. |
| A refresh answers `error.device.is.detached`, with or without `deviceKey: true` | The session ends as in the first row. In JSON mode an SDK call answered 401 with this id starts that refresh (see [token-refresh.md](token-refresh.md)). |
| The step-up commit (`/auth/refresh` with `upgrade`) answers any `error.device.*` id | The key is deleted and the commit rejects with that error; the session is not ended there, because a step-up commit is never classified (a refused code must not sign the user out). The session ends at the next refresh, which carries no proof: after `error.device.proof.required` the server refuses it with that id and the session ends as in the first row; after `error.device.key.reused` the server has already ended the session, so it answers `error.token.blocked` and the session ends at that answer, in every tab (`SessionExpired{reason: 'refresh_failed'}`). Without the refresh lock it ends after the successor wait instead, in this tab only (`successor_timeout`). |
| Enrolment answers 401 `error.device.key.reused` (the server reset the device and ended the session) | The key is deleted, this tab signs out (`SignOut{origin: 'this-tab'}`), one `Error` (operation `device-key.enrol`); `enrolDeviceKey()` rejects. |
| Any other enrolment failure (403 step-up, 400 `error.device.id.required` or `error.device.proof.invalid`, 429, a network error) | One `Error` (operation `device-key.enrol`); the key is kept, not enrolled. |
| A sign-in with a copied or retired key | The server resets the device and asks for the second factor: a normal `tfa_token` answer. |

`DeviceKeyErrorId` names these ids. For any device error at refresh, show "Sign in again".

```ts
passflow.subscribe(
  {
    onAuthChange(_event, payload) {
      const code = (payload as ErrorPayload | undefined)?.code;
      if (code?.startsWith('error.device.')) showMessage('Sign in again.');
    },
  },
  [PassflowEvent.Error],
);
```

## Several tabs

- All tabs share the key and its counter. The counter is incremented in one IndexedDB readwrite
  transaction, which the browser runs one at a time across tabs, so no two proofs carry the same
  value.
- Refreshes of one session run under the `passflow-refresh` Web Lock, so their counters reach the
  server in order. With `refreshCoordination: 'none'`, two instances that refresh one bound session
  at once get `error.token.blocked` (a bound session has no reuse period), which without the lock
  keeps the usual successor wait.
- When a device error ends the session, the other tabs of that session end too.

## Not supported

- **BFF mode** (`tokenExchange.enabled`): the option is ignored. The BFF holds the refresh token,
  so the SDK cannot sign for it.
- **A runtime without IndexedDB or `crypto.subtle`** (some private modes, React Native): nothing is
  signed; `/auth/refresh` still goes with credentials; `enrolDeviceKey()` rejects.

## DBSC

The SDK does not register Device Bound Session Credentials itself. The browser does, from the
server's headers. A DBSC-bound session needs its `__Host-pf_dbsc_<sid>` cookie on `/auth/refresh`
(else 403 `error.dbsc.proof.required`), which is why the option sends `/auth/refresh` with
credentials. When the app and the Passflow server are on different sites, that cookie is a
third-party cookie: the browser must allow third-party cookies for the server, and the server's
CORS answer must allow credentials for the app's origin.
