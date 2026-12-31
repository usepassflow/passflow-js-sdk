# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Keep it simple, even when it hurts UX

A failure that happens about once in 1000 times gets the shortest code that handles it: show an error and ask the user to try again later, or sign the user out. Don't write automatic recovery, idempotency or race-condition handling for it.

Reason: machinery for rare cases (leases, repair paths, fencing, confirmation probes) is where the bugs end up, and it costs more than the failure it handles.

## Development Commands

### Package Management
- pnpm 12, pinned by `packageManager`; dependency age policy in `pnpm-workspace.yaml` (see CONTRIBUTING.md)
- `pnpm install` - Install dependencies

### Build and Development
- `pnpm build` - Full production build (clean + vite build + TypeScript declarations)
- `pnpm watch` - Watch mode for development
- `pnpm dev` - Development server
- `pnpm clean` - Remove build artifacts

### Testing
- `pnpm test` - Run all tests with vitest
- `pnpm test:services` - Run only service tests
- `pnpm test:coverage` - Run tests with coverage report
- `pnpm test:ui` - Run tests with vitest UI

### Code Quality
- `pnpm lint` - Check code with Biome linter
- `pnpm lint:fix` - Fix linting issues
- `pnpm format` - Format code with Biome
- `pnpm lint:format:fix` - Fix linting and formatting
- `pnpm ci` - Run CI checks (lint + format check)

## Architecture Overview

### Core Structure
The SDK is organized around a main `Passflow` class that orchestrates multiple specialized services:

- **Main Entry Point**: `lib/passflow.ts` - Main SDK class that coordinates all functionality
- **API Layer**: `lib/api/` - HTTP client wrappers for different API endpoints (auth, user, tenant, etc.)
- **Services Layer**: `lib/services/` - Business logic services that handle specific domains
- **Storage**: `lib/storage-manager/` - Token and data persistence
- **Event System**: `lib/store.ts` - Event subscription and notification system

### Key Services
- `AuthService` - Authentication flows, session management
- `UserService` - User operations, passkey management
- `TenantService` - Multi-tenant operations
- `InvitationService` - User invitation workflows
- `TokenCacheService` - Token caching, refresh, and validation
- `DeviceService` - Device identification for security

### Token Management
- Tokens are cached in memory via `TokenCacheService`
- Persistent storage handled by `StorageManager` (localStorage)
- JWT parsing and validation in `token-service/`
- Every refresh goes through ONE refresh controller per `Passflow` instance (`lib/refresh/`, created
  by `AuthService` as `authService.refresh`): `refreshToken()`, `getTokens(true)`,
  `getTokensWithRefresh()`, the axios pre-request refresh (`AxiosClient.setRefreshHandler`) and the
  upgrade commit. Nothing else may call `/auth/refresh`.
  - `controller.ts` state machine (single flight, joiners, retry schedule, strikes, blocked wait);
    `fence.ts` every storage read/write of the refresh path (compare-and-set save, forward-only
    adoption by refresh JWT `sub`/`sid`/`iat`); `coordinator.ts` Web Lock `passflow-refresh` +
    BroadcastChannel `passflow-auth` (or local); `classify.ts` error id first, status fallback;
    `resolve.ts` picks `refreshCoordination` (`'web-locks'` default, `'none'`, custom).
  - Failures: transient (network, 429, 5xx) keeps tokens and retries 1/3/10/30 s then every 60 s
    (+ `floor(step × 0.2 × random)`, ≥ Retry-After); auth ids strike, `refreshStrikes` (3) ends the
    session; `error.token.access_ended` and `error.device.*` end it on the first answer; `error.token.blocked`
    ends it at once with the refresh lock; without the lock, 20 s successor wait, then this tab only.
  - Events: `Refresh.source`, `RefreshFailing`/`RefreshRecovered` once per episode, one `Error`
    per failure (dedupe in `lib/error-report.ts`, `operation` always set), one `SignOut`.
  - Contract and exact schedule: `docs/token-refresh.md`. Real-SDK multi-tab tests run N `Passflow`
    instances over the fakes in `tests/refresh/fakes.ts` via `tests/refresh/sdk-tabs.ts`.
- Wording for new tokens in code, tests and docs: "issue", "issued" or "new token pair" only (a
  release check greps for the alternative).

### Anti-bot
- `lib/anti-bot/`: on a `human_only` app the auth client's request interceptor adds `X-Passflow-Anti-Bot`
  to covered sign-in calls (built-in proof of work, solved in `dist/anti-bot-worker.js` or on the main
  thread, or a token from `setAntiBotTokenProvider`). A bot-friendly or unknown bot mode sends the same
  requests as before. Contract: `docs/anti-bot.md`.

### Attack protection
- A covered call answered 403 `anti_bot.required`/`failed` with an `anti_bot` body (any bot mode) is sent once
  more with a value for the check it names (`mark.settings` in `lib/anti-bot/markers.ts`, shared `retried`); a
  second one rejects with `PassflowAntiBotChallengeError` (`.antiBot`). `lib/attack-protection/risk-ids.ts`:
  with `attack_protection` in the app settings, `signIn`/`signUp` carry `X-Passflow-Fingerprint-Event` /
  `X-Passflow-Stytch-Telemetry` from `setRiskIdProvider` (missing or failing → no header, warning, sign-in goes
  on). Contracts: `docs/anti-bot.md` (Forced challenge), `docs/risk-provider-ids.md`.

### Device keys
- `lib/device-key/`: with `deviceKey: true` (never in BFF mode) a non-extractable ES256 key in IndexedDB
  signs `X-Passflow-Device-Proof` on sign-in and on every refresh attempt (counter from one atomic
  IndexedDB transaction); enrolment after a second factor; `/auth/refresh` goes with credentials. Any
  `error.device.*` at refresh deletes the key and ends the session (`classify` row 0). Option off: no
  IndexedDB, no header, `/auth/refresh` unchanged. Contract: `docs/device-key.md`.

### Hosted session
- `lib/hosted-session/`: with `hostedSession: true` (only the login page on the Passflow server's own origin) the
  session is an HttpOnly cookie and the SDK holds no app token. `session.ts` the state, `refresh()`
  (`POST /auth/session/info`) and the ONE 401 rule (`onUnauthorized`); `requests.ts` cookie headers for the axios
  clients and helpers; `storage.ts` lets only the device id through. The mode starts no refresh.
- `hosted_session: true` completes a sign-in (info read, then `SignIn`); a token in an answer rejects.
  `upgrade === hostedUpgrade`, one facade. Only `completeFederatedLanding()` takes a landing. Option off: nothing
  changes. Contract: `docs/hosted-session.md`.

### Bank lock
- `lib/api/bank-lock.ts` (`BankLockAPI`, types) and `lib/services/bank-lock-service.ts` (`passflow.bankLock`):
  a tenant's held requests (list, read, cancel, security-key sign, veto) and the user's bank-lock keys. The
  ceremonies pass the server's `public_key` to `platform.passkeys` unchanged; `payload_hash` is never
  recomputed. Veto 401 (empty body) and key add 403 `error.banklock.key.step_up_required` →
  `PassflowBankLockStepUpRequiredError` (`challenge`). Contract: `docs/bank-lock.md`.
- Held writes: the 17 tenant and invite writes the lock can hold resolve with `BankLockHoldable<usual answer>`
  (a 202 body `{ bank_lock_request }`, no runtime special case); `isBankLockHeld()` tells them apart.
- Step-up by redirect: `authRedirect({ acrValues, maxAge })` (SDK mode only) adds `acr_values`/`max_age` to
  `/oidc/authorize`; in BFF mode that is the step-up (landing → `callbackUrl`). Contract: `docs/pkce-sign-in.md`.

### Security keys
- Identifier-first WebAuthn next to passkeys, never mixed with them: `securityKeyRegister` /
  `securityKeyAuthenticate` (`AuthService`, `/auth/webauthn/*`, exactly one of email/phone/username, or
  `user_id` on sign-in) and the user's keys (`UserService`, `/user/webauthn`, rename is PUT). Completes
  send `webauthn_data`; both starts carry anti-bot operations `security-key.*`; sign-in complete takes the
  device proof. `AppSettings.security_keys` gates them server-side. Contract: `docs/security-keys.md`.

### SSO
- A sign-in method of its own, not a federated provider: `AppSettings.sso` (`enabled`, `only`, `connections`),
  `ssoLoginPage(connectionId)` (`GET /auth/sso/login-page`, not anti-bot covered) and `ssoWithRedirect`
  (`POST /auth/sso/start` on every app, anti-bot operation `sso.start`, no popup). It goes to `auth_url` as
  answered, never fetches it. A failed start is one `Error` with operation `sso.redirect`.
- `ssoCompanyLogin(email)` (`POST /auth/sso/company-login`): the email goes in the body only, never in an
  address, a log, an event or an error.
- `AuthService.redirectToSignIn` is shared with `federatedAuthWithRedirect`: PKCE pair, federated slot (provider
  `sso`), navigation. The landing is the federated one. Contract: `docs/sso.md`.
- `authRedirect({ connection })` sends `connection` to `/oidc/authorize`: hosted sign-in through that connection.

### Event System
- Centralized event notifications via `PassflowStore`
- Events: signin, signout, register, error, refresh
- Subscribers can listen to all or specific events

### Configuration
- Main config passed to `Passflow` constructor
- Default scopes: `['openid', 'offline', 'email', 'profile', 'tenant:all']`
- Supports custom Passflow server URLs (defaults to passflow.cloud)

### Testing Strategy
- Unit tests for services in `tests/services/`
- Integration tests in `tests/integration/`
- Uses vitest with jsdom environment
- Coverage focused on services layer
- Fake storage implementation for testing

### Build System
- TypeScript declarations are emitted by `tsc` to `dist/.tsc` and bundled by rolldown-plugin-dts into `dist/index.d.ts` + `dist/index.d.cts` (`rolldown.dts.config.mjs`); `dist/.tsc` is removed after bundling
- Vite for bundling (both ESM and CJS outputs)
- Biome for linting and formatting
- Supports both import and require usage