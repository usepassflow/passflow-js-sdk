# Bank lock

A tenant with the bank lock on holds its sensitive commands (tenant, role and group changes, member
removal, …) as **bank-lock requests**. Approvers sign a request with a bank-lock security key; after
the signatures, the request waits out its veto window and then runs. `passflow.bankLock`
(`BankLockService`) gives the signed-in user the requests of a tenant and their own bank-lock keys:

| Call | Request |
|---|---|
| `passflow.bankLock.listRequests(tenantId, query?)` | `GET /user/bank-lock/tenants/{tenantId}/requests?open=&limit=&cursor=` |
| `passflow.bankLock.getRequest(tenantId, requestId)` | `GET /user/bank-lock/tenants/{tenantId}/requests/{requestId}` |
| `passflow.bankLock.cancelRequest(tenantId, requestId)` | `POST …/requests/{requestId}/cancel`, body `{}` |
| `passflow.bankLock.startSign(tenantId, requestId)` | `POST …/requests/{requestId}/sign/start`, body `{}` |
| `passflow.bankLock.finishSign(tenantId, requestId, start)` | security key, then `POST …/requests/{requestId}/sign/complete`, body `{ response }` |
| `passflow.bankLock.sign(tenantId, requestId)` | `startSign` + `finishSign` |
| `passflow.bankLock.veto(tenantId, requestId)` | `POST …/requests/{requestId}/veto`, body `{}` |
| `passflow.bankLock.listKeys()` | `GET /user/bank-lock/keys` (answers the `keys` array) |
| `passflow.bankLock.addKey(name?)` | `POST /user/bank-lock/keys/add/start`, security key, `POST /user/bank-lock/keys/add/complete` |
| `passflow.bankLock.deleteKey(keyId)` | `DELETE /user/bank-lock/keys/{keyId}` (204) |

These need Passflow server v0.159.0 or later. An older server answers 404; a server without the
bank-lock service answers 501 `error.banklock.not_configured` (`BANK_LOCK_NOT_CONFIGURED_ERROR_ID`) on
every call.

`BankLockAPI` has the same calls one per route (`signStart`, `signComplete`, `addKeyStart`,
`addKeyComplete`, and `listKeys` answering `{ keys }`), without the ceremonies. Path values are
URL-encoded.

## Requests

`listRequests` answers one page, `{ requests, next_cursor }`. Only the query keys given are sent;
without `open` the server lists open requests. Follow `next_cursor` for the next page: a page may be
empty while `next_cursor` is not null, so the SDK does not loop pages for you.

A request (`BankLockRequest`) carries the held command (`action`, `payload`), its `state`, the
`signatures`, the veto window (`wait_seconds`, `execute_at`, `vetoes`), the `result` once it ran, the
`approval_url`, and `viewer`: what the signed-in user may do (`can_sign`, `can_cancel`, `can_veto`, …).

`payload_hash` is the lowercase hex SHA-256 of the canonical payload. Show it; the SDK never recomputes
or checks it, and neither should the page. `payload.args` is the command's canonical JSON: show it,
never re-serialise it.

## Held writes

On a tenant whose bank lock holds the action, a tenant write does not run. The server answers
`202 Accepted` with the new request, and nothing has changed yet:

```
HTTP/1.1 202 Accepted
Location: /user/bank-lock/tenants/{tenantId}/requests/{requestId}

{"bank_lock_request": { …the same BankLockRequest getRequest answers, viewer included… }}
```

The call resolves with that body; it does not reject. An unlocked write keeps its usual answer. These
17 calls can be held, and each resolves with `BankLockHoldable<its usual answer>`:

| Call | Usual answer |
|---|---|
| `passflow.tenant.updateTenant`, `deleteTenant`, `deleteUserFromTenant` | `PassflowStatusResponse` |
| `passflow.tenant.createGroup`, `updateGroup` | `PassflowGroupResponse` |
| `passflow.tenant.deleteGroup`, `addUserToGroup`, `removeUserRolesFromGroup`, `changeUserRoles`, `deleteUserFromGroup` | `PassflowStatusResponse` |
| `passflow.tenant.createRoleForTenant`, `updateRole` | `PassflowRoleResponse` |
| `passflow.tenant.deleteRole` | `PassflowStatusResponse` |
| `passflow.tenant.invalidateInviteById`, `invalidateInviteByEmail` | `PassflowStatusResponse` |
| `passflow.requestInviteLink` (`POST /user/invite`) | `RequestInviteLinkResponse` |
| `passflow.deleteInvitation` (`DELETE /user/invite/{id}`) | `InvitationDeleteResponse` (`{ status: 'ok' }`) |

`TenantAPI`, `TenantService`, `InvitationAPI` and `InvitationService` have the same return types.
`createTenant`, `joinInvitation`, `resendInvitation`, `getInvitationLink` and every read are never held.

`BankLockHoldable<T>` is `T & { bank_lock_request?: BankLockRequest }`, so code that reads the usual
fields still compiles. On a held answer those fields are typed but **absent**: check
`isBankLockHeld(answer)` first. It is true when the answer carries a `bank_lock_request` object, and
narrows the answer to `BankLockHeld` (`{ bank_lock_request: BankLockRequest }`).

```typescript
import { isBankLockHeld } from '@passflow/core';

const answer = await passflow.tenant.deleteUserFromTenant(tenantId, userId);
if (isBankLockHeld(answer)) {
  showPending(answer.bank_lock_request); // approval_url, state, payload_hash, viewer …
} else {
  refreshMembers();
}
```

The held request then goes through [signing](#signing-a-request) and its veto window like any other;
`passflow.bankLock.listRequests(tenantId)` lists it.

## Signing a request

```typescript
const start = await passflow.bankLock.startSign(tenantId, requestId);
showHash(start.payload_hash); // the hash the key signs, equal to the request's payload_hash
const request = await passflow.bankLock.finishSign(tenantId, requestId, start);
```

`finishSign` passes `start.public_key` (the request options object itself, not wrapped in `publicKey`)
to `platform.passkeys.startAuthentication` unchanged, then posts the assertion as `{ response }`. The
server binds `payload_hash` into the challenge. `sign` does both calls when the page already shows the
request's `payload_hash`.

## Adding a key

`addKey(name?)` posts `{ name }` (or `{}`), passes the answer's `public_key` (the creation options
object itself) to `platform.passkeys.startRegistration` unchanged, then posts `{ name?, response }` and
answers the new key (201). The user id in the options is already base64url and is not re-encoded.

## Ceremony failures

Before any request, without `platform.passkeys` (a native platform without passkeys) `finishSign`,
`sign` and `addKey` reject with `Error('Passkeys are not supported on this platform')`. When the
ceremony returns nothing, they reject with `Error('Security key signature was not completed')` or
`Error('Security key registration was not completed')` and send no complete. When the ceremony
rejects (the user cancels), that rejection reaches the caller and no complete is sent.

## Origin

The browser sets `Origin` on these requests; the server checks it on sign start and key add start. The
SDK never sets or strips it. An origin the server does not allow answers 400
`error.banklock.origin.not_allowed` (`BANK_LOCK_ORIGIN_NOT_ALLOWED_ERROR_ID`): send the user to the
request's `approval_url`.

## Errors

Every error is a `PassflowError` with the server's `id` and `status`, except the step-up answers:

| Answer | Rejects with |
|---|---|
| `veto` below level 2: 401, empty body, `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="2"` | `PassflowBankLockStepUpRequiredError`, id `error.http.401`, status 401, `challenge` from the header, else `{ acrValues: '2', requiredLevel: 2, status: 401 }` |
| key add without a level-2 sign-in in the last 10 minutes: 403 `error.banklock.key.step_up_required` (`BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID`), `acr_values="2", max_age=600` | `PassflowBankLockStepUpRequiredError`, the server's id, status 403, `challenge` from the header, else `{ acrValues: '2', requiredLevel: 2, maxAge: 600, status: 403 }` |
| a 401 with a JSON error (an expired or bad token) | `PassflowError` with that id, not the step-up error |
| 400 `error.banklock.origin.not_allowed` | `PassflowError` |
| 400 `error.banklock.signature.invalid`, `key.invalid`, `key.not_attested`, `key.not_certified`, `key.not_hardware`, `key.uv_required` | `PassflowError` |
| 403 `error.banklock.not_approver`, `no_key`, `cancel.not_allowed`, `veto.not_allowed`, `key.not_certified` | `PassflowError` |
| 404 `error.banklock.request.not_found`, `key.not_found` | `PassflowError` |
| 409 `error.banklock.request.closed`, `already_signed`, `request.corrupt`, `request.changed`, `veto.already`, `key.limit`, `key.exists` | `PassflowError` |
| 410 `error.banklock.request.expired` | `PassflowError` |
| 501 `error.banklock.not_configured` | `PassflowError` |
| 503 `error.banklock.mds.unavailable` | `PassflowError` |

```typescript
try {
  await passflow.bankLock.veto(tenantId, requestId);
} catch (e) {
  if (e instanceof PassflowBankLockStepUpRequiredError) {
    reauthenticate({ acr_values: e.challenge.acrValues, max_age: e.challenge.maxAge });
  } else if (e instanceof PassflowError && e.id === BANK_LOCK_ORIGIN_NOT_ALLOWED_ERROR_ID) {
    showApprovalLink(request.approval_url);
  }
}
```

### Step-up

With `passflow.upgrade.enable(...)`, a readable bank-lock challenge opens the app's step-up prompt and
the request is sent once more, as for recovery codes; on decline or cancel the caller gets the
step-up's own error. Without it, `PassflowBankLockStepUpRequiredError` reaches the caller. An emailed
code can satisfy the prompt while the key add still refuses (its 10-minute rule ignores emailed
codes); handle both errors.

In BFF mode (`passflow.getDeliveryMode() === TokenDeliveryMode.BFF`) the step-up cannot run in place.
Pass the challenge to a redirect sign-in instead:
`passflow.authRedirect({ acrValues: e.challenge.acrValues, maxAge: e.challenge.maxAge, redirectUrl })`.
See "Step-up in BFF mode" in `docs/pkce-sign-in.md`.

The veto's 401 with a readable challenge does not mark the session invalid and does not refresh it.

### CORS

The app API exposes `WWW-Authenticate`, so in a browser the SDK reads `acr_values="2"` and
`max_age=600` from the header. When a proxy strips it, the defaults in the table give the same values.

## Empty error bodies

Any error answer with an empty body, on any route, rejects with `PassflowError` `error.http.<status>`
(apart from the bank-lock 401 above, and a 502, 503 or 504, which is `error.service.unavailable`).
