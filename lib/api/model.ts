import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/browser';
import type { AxiosRequestConfig } from 'axios';

import type { PlatformAdapter } from '../platform';
import type { RefreshCoordination } from '../refresh/types';
import type { Tokens } from '../types';
import type { UpgradeChallenge } from '../upgrade/challenge';
import type { UpgradeAssertion, UpgradeFactor } from '../upgrade/factors';

export type RequestOptions<D> = {
  data?: D;
  config?: AxiosRequestConfig;
};

export enum RequestMethod {
  GET = 'get',
  POST = 'post',
  PUT = 'put',
  PATCH = 'patch',
  DELETE = 'delete',
}

export enum PassflowEndpointPaths {
  signin = '/auth/login',
  signup = '/auth/register',
  pkceExchange = '/auth/pkce_exchange',
  redirectCheck = '/auth/redirect/check',
  signInWithProvider = '/auth/federated/start/',
  federatedNativeStart = '/auth/federated/native/start/',
  federatedNativeComplete = '/auth/federated/native/complete/',
  passwordless = '/auth/passwordless/start',
  passwordlessComplete = '/auth/passwordless/complete',
  passwordlessStatus = '/auth/passwordless/status',
  passwordlessApprovalInfo = '/auth/passwordless/approval/info',
  passwordlessApprovalDecide = '/auth/passwordless/approval/decide',
  logout = '/user/logout',
  cookieLogout = '/auth/logout',
  revoke = '/oidc/revoke',
  refresh = '/auth/refresh',
  validateSession = '/user/me',
  sendPasswordResetEmail = '/auth/password/reset',
  resetPassword = '/auth/password/change',
  // Account recovery. Start, verify and admin-request carry no bearer, the others the recovery session.
  recoveryStart = '/auth/recovery/start',
  recoveryVerify = '/auth/recovery/verify',
  recoveryAdminRequest = '/auth/recovery/admin-request',
  recoverySecondFactorSend = '/auth/recovery/second-factor/send',
  recoverySecondFactorVerify = '/auth/recovery/second-factor/verify',
  recoveryPasskeyStart = '/auth/recovery/passkey/start',
  recoveryPasskeyComplete = '/auth/recovery/passkey/complete',
  recoveryPassword = '/auth/recovery/password',
  appSettings = '/app/settings',
  passkeyRegisterStart = '/auth/passkey/register/start',
  passkeyRegisterComplete = '/auth/passkey/register/complete',
  passkeyAuthenticateStart = '/auth/passkey/authenticate/start',
  passkeyAuthenticateComplete = '/auth/passkey/authenticate/complete',
  passkeyValidate = '/auth/validate',
  settingsAll = '/settings',
  settingsPasswordPolicy = '/settings/password',
  settingsPasskey = '/settings/passkey',
  userPasskey = '/user/passkey',
  addUserPasskey = `${PassflowEndpointPaths.userPasskey}/add/start`,
  completeAddUserPasskey = `${PassflowEndpointPaths.userPasskey}/add/complete`,
  securityKeyRegisterStart = '/auth/webauthn/register/start',
  securityKeyRegisterComplete = '/auth/webauthn/register/complete',
  securityKeyAuthenticateStart = '/auth/webauthn/authenticate/start',
  securityKeyAuthenticateComplete = '/auth/webauthn/authenticate/complete',
  userSecurityKey = '/user/webauthn',
  addUserSecurityKey = `${PassflowEndpointPaths.userSecurityKey}/add/start`,
  completeAddUserSecurityKey = `${PassflowEndpointPaths.userSecurityKey}/add/complete`,
  userSessions = '/user/sessions',
  userSessionsRevokeOthers = `${PassflowEndpointPaths.userSessions}/revoke-others`,
  userProfile = '/user/profile',
  AddressChangeProof = '/v2/user/address-change/proof',
  joinInvitation = '/user/tenant/join',
  tenantPath = '/user/tenant',
  invitationsPath = '/user/tenant/:tenantID/invitations',
  requestInvitation = '/user/invite',
  invitationDelete = '/user/invite/:invitationID',
  invitationResend = '/user/invite/:invitationID/resend',
  invitationGetLink = '/user/invite/:invitationID/link',
  twoFactor = '/user/2fa',
  twoFactorStatus = '/user/2fa/status',
  twoFactorSetupBegin = '/user/2fa/setup/begin',
  twoFactorSetupConfirm = '/user/2fa/setup/confirm',
  twoFactorVerify = '/auth/2fa/verify',
  twoFactorRecovery = '/auth/2fa/recovery',
  twoFactorRegenerateCodes = '/user/2fa/recovery-codes/regenerate',
  twoFactorSetupMagicLink = '/auth/2fa-setup', // :token param appended in API call
  // Enrolment while a sign-in waits on its second factor; all take the tfa_token as the bearer
  twoFactorEnrollment = '/auth/2fa/enrollment',
  twoFactorEnrollmentEmailLink = '/auth/2fa/enrollment/email-link',
  twoFactorEnrollmentBegin = '/auth/2fa/setup/begin',
  twoFactorEnrollmentConfirm = '/auth/2fa/setup/confirm',
  // v2 2FA endpoints
  TwoFactorMethodsAvailable = '/v2/user/2fa/methods/available',
  TwoFactorMethodsRegistered = '/v2/user/2fa/methods',
  TwoFactorSetupStart = '/v2/user/2fa/setup/start',
  TwoFactorSetupComplete = '/v2/user/2fa/setup/complete',
  TwoFactorMethodRemove = '/v2/user/2fa/methods/:id',
  TwoFactorChallenge = '/v2/auth/2fa/challenge',
  TwoFactorVerifyV2 = '/v2/auth/2fa/verify',
  TwoFactorAlternative = '/v2/auth/2fa/alternative',
  TwoFactorPushStatus = '/v2/auth/2fa/push/status',
  TwoFactorTrustedDevices = '/v2/user/2fa/trusted-devices',
  TwoFactorTrustedDeviceRevoke = '/v2/user/2fa/trusted-devices/:id',
  TwoFactorTrustedDevicePushRemove = '/v2/user/2fa/trusted-devices/:id/push',
  TwoFactorPreferredMethod = '/v2/user/2fa/preferred-method',
  // CLI Auth endpoints
  cliAuthStatus = '/cli/auth/status/:sessionId',
  cliAuthComplete = '/cli/auth/complete',
  // Assurance upgrade (step-up) endpoints. The commit round reuses `refresh`.
  upgradeStart = '/auth/upgrade/start',
  // Step-up of the hosted sign-in session, authenticated by its cookie alone.
  hostedUpgradeStart = '/auth/session/upgrade/start',
  hostedUpgrade = '/auth/session/upgrade',
  // Who the hosted sign-in session belongs to, read with its cookie.
  hostedSessionInfo = '/auth/session/info',
  // Anti-bot proof-of-work challenges: the app's own, and the device verification page's.
  antiBotChallenge = '/auth/anti-bot/challenge',
  deviceAntiBotChallenge = '/oidc/device/anti-bot/challenge',
  // SSO: whether an email belongs to a company, a connection's own login page, and the start of a sign-in.
  ssoCompanyLogin = '/auth/sso/company-login',
  ssoLoginPage = '/auth/sso/login-page',
  ssoStart = '/auth/sso/start',
  // Device keys: a one-use challenge for an enrol or sign-in proof, and the enrolment itself.
  deviceChallenge = '/auth/device/challenge',
  userDeviceKey = '/user/device/key',
  // Bank lock: a tenant's held requests, their signatures and vetoes, and the user's own bank-lock keys.
  bankLockRequests = '/user/bank-lock/tenants/:tenantID/requests',
  bankLockRequest = '/user/bank-lock/tenants/:tenantID/requests/:requestID',
  bankLockRequestCancel = '/user/bank-lock/tenants/:tenantID/requests/:requestID/cancel',
  bankLockSignStart = '/user/bank-lock/tenants/:tenantID/requests/:requestID/sign/start',
  bankLockSignComplete = '/user/bank-lock/tenants/:tenantID/requests/:requestID/sign/complete',
  bankLockVeto = '/user/bank-lock/tenants/:tenantID/requests/:requestID/veto',
  bankLockKeys = '/user/bank-lock/keys',
  bankLockKeyAddStart = '/user/bank-lock/keys/add/start',
  bankLockKeyAddComplete = '/user/bank-lock/keys/add/complete',
  bankLockKey = '/user/bank-lock/keys/:keyID',
}

export enum PassflowAdminEndpointPaths {
  passkeyRegisterStart = '/admin/auth/passkey/register/start',
  passkeyRegisterComplete = '/admin/auth/passkey/register/complete',
  passkeyAuthenticateStart = '/admin/auth/passkey/authenticate/start',
  passkeyAuthenticateComplete = '/admin/auth/passkey/authenticate/complete',
  passkeyValidate = '/admin/auth/validate',
  logout = '/admin/auth/logout',
}

/**
 * BFF (Backend-for-Frontend) configuration for secure token storage.
 * When enabled, the browser forwards every new token pair to the BFF server, which stores it in
 * httpOnly cookies. The browser keeps only the ID token.
 */
export type TokenExchangeConfig = {
  /**
   * Enable token exchange mode. When true, every sign-in (the SDK-mode landing included, where the
   * browser redeems the code with PKCE) ends by forwarding the new token pair to `callbackUrl`
   * instead of storing it in the browser.
   */
  enabled: boolean;
  /**
   * URL the new token pair is sent to: `POST` with `credentials: 'include'` and the JSON body
   * `{ access_token, refresh_token, id_token, expires_in }`. No authorization code is sent. Your
   * server stores the tokens in httpOnly cookies, replacing any it held.
   * @example '/api/auth/callback'
   */
  callbackUrl: string;
  /**
   * URL to call for token refresh. BFF reads refresh_token from httpOnly cookie
   * and returns new tokens (also stored in cookies).
   * @example '/api/auth/refresh'
   */
  refreshUrl?: string;
  /**
   * URL to call for logout. BFF clears httpOnly cookies.
   * @example '/api/auth/logout'
   */
  logoutUrl?: string;
  /**
   * URL to check authentication status (whether httpOnly cookies are valid). For a live session it
   * answers 2xx with `{ authenticated: true }`. Only a 401, or a 2xx that does not confirm the
   * session, ends it in the SDK; any other answer says nothing about it. A BFF should
   * return the user's id as `sub`; optional. Another user than the stored ID token's ends the session.
   * @example '/api/auth/status'
   */
  statusUrl?: string;
};

/** @deprecated Use TokenExchangeConfig instead */
export type BFFConfig = TokenExchangeConfig;

/** What a click on a Google button does: `PassflowConfig.federatedSignInMode`. */
export type FederatedSignInMode = 'native' | 'redirect' | 'native-then-redirect';

export type PassflowConfig = {
  url?: string;
  appId?: string;
  scopes?: string[];
  createTenantForNewUser?: boolean;
  parseQueryParams?: boolean;
  /**
   * Leaves a federated `?code=` landing alone in the constructor and in `handleTokensRedirect`,
   * so that only `completeFederatedLanding()` takes it. For hosts that build the instance during
   * render and may discard it. Token and `#tfa_token` landings are not affected.
   */
  deferFederatedLanding?: boolean;
  keyStoragePrefix?: string;
  /**
   * Token exchange configuration for secure server-side token handling.
   * When enabled, authorization code is sent to your server which exchanges it
   * for tokens and stores them in httpOnly cookies. Tokens never touch the browser.
   */
  tokenExchange?: TokenExchangeConfig;
  /**
   * Platform adapter for cross-platform compatibility.
   * Defaults to WebAdapter (browser APIs) if not provided.
   * Pass a custom adapter to support React Native or other platforms.
   */
  platform?: PlatformAdapter;
  /**
   * Assurance upgrade (step-up) configuration. Construction-time only: the
   * prompt handler is deliberately NOT here, because it is a lifetime-scoped
   * resource that has to be torn down, which configuration cannot express.
   */
  upgrade?: PassflowUpgradeConfig;
  /**
   * How tabs of this origin coordinate token refresh.
   * - `'web-locks'` (default): a Web Lock plus a BroadcastChannel, on a browser page whose
   *   `platform.storage` is shared by every tab (the default web adapter's localStorage) and that
   *   has `navigator.locks` and `BroadcastChannel`. Elsewhere it falls back to `'none'`; on a
   *   browser page with shared storage the fallback writes one `[passflow]` warning, at the first
   *   refresh.
   * - `'none'`: no cross-tab coordination. Single flight within this instance, compare-and-set
   *   save, per-instance retries.
   * - a `RefreshCoordinator` object: the same protocol as `'web-locks'` over the transports
   *   you supply (tests, Electron, custom hosts). Never falls back.
   */
  refreshCoordination?: RefreshCoordination;
  /**
   * Authentication failures of `/auth/refresh` counted since the last successful refresh or
   * adoption, after which the session ends. Transient failures in between neither add a strike nor
   * reset the count. A terminal failure (`error.token.access_ended`, `error.api.login_gate.refused`, or
   * a device-key error) ends the session at once, whatever the count. Default 3. A non-integer is
   * floored; a value below 1 or not a finite number uses the default.
   */
  refreshStrikes?: number;
  /**
   * Same-origin URL of the anti-bot worker script shipped as `@passflow/core/anti-bot-worker.js`,
   * for example `'/anti-bot-worker.js'`. Used only by apps in `human_only` bot mode with the
   * built-in check. Without it the proof of work runs on the main thread.
   */
  antiBotWorkerUrl?: string;
  /**
   * Device-key proofs at sign-in and refresh. The browser keeps a non-extractable ES256 key in
   * IndexedDB, enrols it after a second factor, and signs `X-Passflow-Device-Proof` with it;
   * `/auth/refresh` is sent with credentials. Default false. Ignored in BFF mode (`tokenExchange`).
   * Needs Passflow server v0.137.0 or later. See `docs/device-key.md`.
   */
  deviceKey?: boolean;
  /**
   * This page is the Passflow server's own hosted login: its session is an HttpOnly cookie and the
   * SDK holds no app tokens. `passflow.hostedSession` reads that session. Default false. Read once,
   * in the constructor; `tokenExchange` and `refreshCoordination` are ignored with it.
   */
  hostedSession?: boolean;
  /**
   * How a federated sign-in runs where the browser has its own account picker. Today only Google has one.
   * - `'native'` (default): every click opens the picker, also after the user closed it.
   * - `'redirect'`: every click redirects, and nothing opens when the page opens.
   * - `'native-then-redirect'`: a click opens the picker until one click's picker gave no token; later
   *   clicks redirect. The memory is per `Passflow` instance and ends with a page load.
   *
   * `Passflow.googleSignInMethod` answers what to do now.
   */
  federatedSignInMode?: FederatedSignInMode;
};

export type PassflowUpgradeConfig = {
  /** Relying-party id forwarded verbatim to `POST /auth/upgrade/start` for passkey upgrades. */
  relyingPartyId?: string;
  /** Overrides the factor set offered during an upgrade. Defaults to what this SDK can complete. */
  factors?: readonly UpgradeFactor[];
};

/**
 * Passflow's own API, as an interception scope — "domain 1".
 *
 * A challenge arriving from here is handled with zero configuration, because
 * `url` is an input the SDK already takes and whatever it points at is
 * unambiguously ours.
 */
export type UpgradeDomain = {
  /** The API origin, e.g. `https://api.passflow.dev`. */
  origin: string;
  /** The path prefix when `url` carries one, normalised without a trailing slash. */
  pathPrefix?: string;
};

/**
 * Resolves domain 1 from `PassflowConfig.url`.
 *
 * `url` is OPTIONAL, and the absent case is specified rather than guessed: the
 * domain is EMPTY (`null`), and nothing throws. Throwing would break apps that
 * never enabled step-up, and substituting a default origin — `PASSFLOW_CLOUD_URL`,
 * the document origin, the origin the first 401 came from — would be the SDK
 * inferring a trust boundary it has no information about. An empty domain is not
 * silent: the first parseable challenge on an attached surface must raise a
 * diagnostic naming `url` as the fix.
 *
 * Note this deliberately does NOT mirror `AxiosClient`'s `url || PASSFLOW_CLOUD_URL`
 * fallback. That fallback decides where to send our own traffic; this decides
 * whose 401s may drive a security prompt, and the two questions do not share an
 * answer.
 */
export const resolveUpgradeDomain = (url?: string): UpgradeDomain | null => {
  if (!url) {
    return null;
  }
  try {
    const parsed = new URL(url);
    const prefix = parsed.pathname.replace(/\/+$/, '');
    return { origin: parsed.origin, pathPrefix: prefix === '' ? undefined : prefix };
  } catch {
    // A `url` the platform's own URL parser rejects cannot be matched against a
    // response URL either. Same treatment as absent: empty, and never a throw.
    return null;
  }
};

/** The raw `POST /auth/upgrade/start` body, snake_case exactly as the server sends it. */
export type UpgradeStartWire = {
  challenge_id: string;
  method: string;
  /** RFC 3339. The server enforces the TTL; the SDK carries this for display only. */
  expires_at: string;
  /** WebAuthn assertion options, present only for a passkey upgrade. */
  webauthn?: PublicKeyCredentialRequestOptionsJSON;
  /** Masked delivery target (`j***@x.com`), present only for email / SMS OTP. */
  code_sent_to?: string;
  /** Digits in the sent code, 4 to 8. Emailed and texted codes only; absent means six. */
  code_digits?: number;
};

/**
 * The `upgrade` field of `POST /auth/refresh` — the commit round.
 * Also the whole body of `POST /auth/session/upgrade`.
 *
 * The server types `assertion` as `json.RawMessage`, so a new factor can extend
 * the payload without a wire-format change.
 */
export type UpgradeRefreshField = {
  type: string;
  assertion: UpgradeAssertion;
};

/** What a sign-in answers on the hosted login page (`PassflowConfig.hostedSession`) in place of tokens. */
type HostedSignInAnswer = {
  /** The server signed this page in with its session cookie. */
  hosted_session?: true;
  /** How the user signed in, e.g. `password`. A native sign-in under an OIDC parent sets it too. */
  sign_in_method?: string;
};

export type PassflowAuthorizationResponse = Tokens &
  HostedSignInAnswer & {
    /** On a password reset that only changed the password: no tokens come with it. See `isPasswordChanged`. */
    status?: 'password_changed';
    /**
     * The authorization code a PKCE app answers with in place of tokens. The SDK
     * redeems it, so a response handed back to a caller never carries one.
     */
    code?: string;
    /** Where the server sends the user next; a password reset answers with its link's redirect. */
    redirect_url?: string;
    challenge_id?: string;
    tfa_token?: string;
    token_delivery?: 'json_body' | 'cookie' | 'mobile';
    /** With cookie delivery, the names of the cookies the answer set. Empty: the sign-in still owes a step. */
    cookies?: string[];
    /** Seconds until the access token ends. */
    expires_in?: number;
    csrf_token?: string;
    /** `true` when the server needs the email proven before this sign-in finishes. No tokens come with it. */
    email_verification_required?: boolean;
    /** Human-readable text from the server, e.g. "We sent a code to a***@example.com." */
    message?: string;
    /** Base64url (no padding) SHA-256 of the refresh token issued with this answer. */
    refresh_challenge?: string;
    /** A sign-in under an OIDC parent that continues with `response_mode=form_post`: post these fields. */
    form_post?: TwoFactorParentAnswer['form_post'];
    /** The tenant an invitation join added the user to. */
    tenant_id?: string;
  };

/**
 * A sign-up, sign-in or password change that waits for the email to be proven.
 * With `challenge_id`: a code was emailed, finish with `Passflow.verifyEmailCode`.
 * Without: the code budget is spent and a link was emailed instead.
 * `message` is what the server sent; a malformed answer may leave it out.
 */
export type PassflowEmailVerificationStep = {
  email_verification_required: true;
  message: string;
  challenge_id?: string;
};

/** The emailed code for a `PassflowEmailVerificationStep` that carried a `challenge_id`. */
export type PassflowEmailCodePayload = {
  challenge_id: string;
  otp: string;
};

/**
 * Whether an auth answer is an email verification step rather than a session. Only the
 * `email_verification_required` flag is checked, so an answer with the flag is never taken
 * for a session.
 */
export const isEmailVerificationStep = (response: unknown): response is PassflowEmailVerificationStep =>
  typeof response === 'object' &&
  response !== null &&
  (response as { email_verification_required?: unknown }).email_verification_required === true;

/** The answer of `resetPassword` when the password is changed and nobody is signed in. */
export type PassflowPasswordChanged = {
  status: 'password_changed';
  /** Where the reset link leads: the place to go after the login that follows. The SDK does not go there. */
  redirect_url?: string;
};

/** Whether `resetPassword` only changed the password. The user then signs in with the new one. */
export const isPasswordChanged = (answer: unknown): answer is PassflowPasswordChanged =>
  typeof answer === 'object' && answer !== null && (answer as { status?: unknown }).status === 'password_changed';

export type PassflowValidationResponse = Tokens &
  HostedSignInAnswer & {
    redirect_url: string;
    challenge_id?: string;
    tfa_token?: string;
    /** PKCE app: the code to redeem with the verifier, in place of tokens. */
    code?: string;
  };

export type PassflowSuccessResponse = {
  result: 'ok';
};

export type PassflowLogoutResponse = {
  status: 'ok';
  /**
   * Where the browser goes to end the user's session at the SAML identity provider: set for a
   * session from a SAML connection with SP-initiated logout.
   */
  saml_logout_url?: string;
};

/** The signed-in user, as `GET /user/me` answers: the user object itself. */
export interface PassflowSessionUser {
  id: string;
  email?: string;
  username?: string;
  [key: string]: unknown;
}

export type PassflowResponseError = {
  error: {
    id: string;
    message: string;
    status: number;
    location: string;
    time: string;
    /** The SSO connection to sign in with instead, as on `error.company.login_required`. */
    connection_id?: string;
  };
};

/** Id of the error a call rejects with when the Passflow API cannot be reached or its gateway answers 502, 503 or 504. */
export const SERVICE_UNAVAILABLE_ERROR_ID = 'error.service.unavailable';

/** Message of the {@link SERVICE_UNAVAILABLE_ERROR_ID} error. */
export const SERVICE_UNAVAILABLE_MESSAGE = 'Passflow is temporarily unavailable. Please try again in a moment.';

export class PassflowError extends Error {
  id: string;
  message: string;
  status: number;
  location: string;
  time: string;
  /**
   * The SSO connection to sign in with instead, when the server's answer names one, as
   * `COMPANY_LOGIN_REQUIRED_ERROR_ID` can. Start it with `ssoWithRedirect`.
   */
  connection_id?: string;
  /**
   * Seconds to wait, from the answer's `Retry-After`, when the page can read it. Set on an error with the
   * server's own id that has no class of its own, on `SERVICE_UNAVAILABLE_ERROR_ID` and `error.http.*`, on a
   * failed BFF refresh, and on a 429 of the calls that reject it as a `PassflowError`, as `ssoCompanyLogin`.
   */
  retryAfter?: number;
  /** Declared here rather than inherited: `Error.cause` is ES2022 and this build targets ES2021 libs. */
  readonly cause?: unknown;

  constructor(error: PassflowResponseError['error'], options?: { cause?: unknown }) {
    super();
    this.name = 'PassflowError';
    this.id = error?.id ?? 'unknown';
    this.message = error?.message ?? error ?? 'Something went wrong';
    this.status = error?.status ?? 500;
    this.location = error?.location ?? 'unknown';
    this.time = error?.time ?? new Date().toISOString();
    if (typeof error?.connection_id === 'string') this.connection_id = error.connection_id;
    if (options?.cause !== undefined) this.cause = options.cause;
  }
}

/** Id of the 403 a password sign-in answers with when the user must change the password first. */
export const PASSWORD_CHANGE_REQUIRED_ERROR_ID = 'error.api.password.change.required';

/** The reset saved the new password, and the user must sign in with it (403). */
export const PASSWORD_SAVED_SIGN_IN_AGAIN_ERROR_ID = 'error.reset.password_saved.sign_in_again';

/** This app does not offer this way to recover an account (400). */
export const ACCOUNT_RECOVERY_NOT_OFFERED_ERROR_ID = 'error.recovery.not_offered';
/** The new passkey did not check the person's fingerprint, face or PIN (400). The recovery goes on. */
export const ACCOUNT_RECOVERY_PASSKEY_NOT_VERIFIED_ERROR_ID = 'error.recovery.passkey_not_verified';
/** The code or token is wrong or no longer works (401). */
export const ACCOUNT_RECOVERY_PROOF_INVALID_ERROR_ID = 'error.recovery.proof.invalid';
/** There is no recovery to go on with: its time is over, or it is finished (401). Start again. */
export const ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID = 'error.recovery.session.ended';
/** Too many tries (429, `PassflowError.retryAfter`). */
export const ACCOUNT_RECOVERY_RATE_LIMITED_ERROR_ID = 'error.recovery.rate_limited';
/** The new login is saved, but an old one may still work (500). The recovery is over. */
export const ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID = 'error.recovery.incomplete';

/** The covered request carried no `X-Passflow-Anti-Bot` header on a `human_only` app (403). */
export const ANTI_BOT_REQUIRED_ERROR_ID = 'error.api.anti_bot.required';
/** The anti-bot value was wrong, expired or used before (403). The built-in check is resent once. */
export const ANTI_BOT_FAILED_ERROR_ID = 'error.api.anti_bot.failed';
/** Attack protection refused the sign-in before the credential was checked (403). Not resent. */
export const SIGN_IN_REFUSED_ERROR_ID = 'error.api.sign_in.refused';
/** The server could not check the anti-bot value right now (503, `Retry-After`). */
export const ANTI_BOT_UNAVAILABLE_ERROR_ID = 'error.api.anti_bot.unavailable';
/** A `human_only` app uses its own provider and `setAntiBotTokenProvider()` was not called. */
export const ANTI_BOT_PROVIDER_MISSING_ERROR_ID = 'error.anti_bot.provider_missing';
/** The token provider rejected or returned an empty string. */
export const ANTI_BOT_PROVIDER_FAILED_ERROR_ID = 'error.anti_bot.provider_failed';
/** The built-in proof of work could not be solved: no Web Crypto, a worker error, or no number found. */
export const ANTI_BOT_SOLVE_FAILED_ERROR_ID = 'error.anti_bot.solve_failed';

/** The connection has no login page to show, whatever the reason (`ssoLoginPage`, 404). */
export const SSO_LOGIN_PAGE_NOT_FOUND_ERROR_ID = 'error.sso.login_page.not_found';
/** The connection cannot be used: the SSO start's 400, or `?error=` at `redirect_url`. */
export const SSO_CONNECTION_UNAVAILABLE_ERROR_ID = 'error.sso.unavailable';
/** The app allows SSO only, and another sign-in was tried (403). */
export const SSO_CONNECTION_REQUIRED_ERROR_ID = 'error.auth.flow.connection.required';
/** An account with this email exists and is not connected: `?error=` at `redirect_url`. */
export const SSO_EMAIL_TAKEN_ERROR_ID = 'error.sso.email.taken';
/**
 * The address belongs to a company: a new account with it is made only through the company's login, and
 * the company can require that login for every sign-in (403, and `?error=` at `redirect_url`).
 * `PassflowError.connection_id` names the connection; it can be missing.
 */
export const COMPANY_LOGIN_REQUIRED_ERROR_ID = 'error.company.login_required';

/** The sign-in was refused until the user changes the password; no token comes with it. */
export class PassflowPasswordChangeRequiredError extends PassflowError {
  constructor(error: PassflowResponseError['error'], options?: { cause?: unknown }) {
    super(error, options);
    this.name = 'PassflowPasswordChangeRequiredError';
  }
}

/** Id of the 429 a code send answers with when the user's monthly text quota is spent. */
export const TWO_FACTOR_SMS_QUOTA_EXCEEDED_ERROR_ID = 'error.2fa.sms.quota.exceeded';
/** Id of the 429 a code send answers with when the app's send limit or the challenge budget is spent. */
export const TWO_FACTOR_SEND_LIMIT_ERROR_ID = 'error.2fa.rate_limit_exceeded';
/** Id of the 403 recovery-code setup answers with below level 2. */
export const RECOVERY_CODES_STEP_UP_REQUIRED_ERROR_ID = 'error.2fa.recovery_codes.step_up_required';
/** Id of the 403 a profile save answers with when a change of email or phone number needs a proof. */
export const ADDRESS_CHANGE_PROOF_REQUIRED_ERROR_ID = 'error.user.address.change.proof.required';

/**
 * What a refused login-code send answers beside the error: the challenge the sign-in goes on with
 * (the live code, if one was sent before), the method to suggest, and the methods to switch to. The
 * refused method is never among `alternative_methods`, which is absent when there are none.
 */
export type TwoFactorSendRefusalChallenge = {
  challenge_id: string;
  suggested_method?: TwoFactorMethod;
  alternative_methods?: TwoFactorMethod[];
};

/**
 * No code was sent: the user's monthly text quota is spent (429). Use another method or try again
 * next month.
 */
export class PassflowSmsQuotaExceededError extends PassflowError {
  /** The sign-in's challenge to go on with; undefined when the answer carried no `challenge_id`. */
  readonly challenge?: TwoFactorSendRefusalChallenge;

  constructor(error: PassflowResponseError['error'], options?: { cause?: unknown; challenge?: TwoFactorSendRefusalChallenge }) {
    super(error, options);
    this.name = 'PassflowSmsQuotaExceededError';
    this.challenge = options?.challenge;
  }
}

/**
 * No code was sent: the app's send limit or the challenge budget is spent (429). On `updateProfile`
 * it can also come from the proof check: too many wrong codes, not a spent send limit.
 */
export class PassflowSendLimitError extends PassflowError {
  /** Seconds to wait, from `Retry-After`; undefined when the server sent none. */
  readonly retryAfter?: number;
  /** The sign-in's challenge to go on with; undefined when the answer carried no `challenge_id`. */
  readonly challenge?: TwoFactorSendRefusalChallenge;

  constructor(
    error: PassflowResponseError['error'],
    retryAfter?: number,
    options?: { cause?: unknown; challenge?: TwoFactorSendRefusalChallenge },
  ) {
    super(error, options);
    this.name = 'PassflowSendLimitError';
    this.retryAfter = retryAfter;
    this.challenge = options?.challenge;
  }
}

/**
 * No code was sent, for any reason other than the two above (402 no text credit, 403 a country not
 * allowed, 400 a number that cannot take texts, 429 a spend or daily cap, 503 the limit could not be
 * counted, and so on): the answer carried a `challenge_id`, so the sign-in goes on with `challenge`.
 * `id`, `status` and `message` are the server's.
 */
export class PassflowSendRefusedError extends PassflowError {
  /** The sign-in's challenge to go on with. */
  readonly challenge: TwoFactorSendRefusalChallenge;

  constructor(error: PassflowResponseError['error'], challenge: TwoFactorSendRefusalChallenge, options?: { cause?: unknown }) {
    super(error, options);
    this.name = 'PassflowSendRefusedError';
    this.challenge = challenge;
  }
}

/**
 * Recovery codes need a session at level 2 (403). Step up to `challenge`, or sign in again, then
 * repeat the call.
 */
export class PassflowRecoveryCodesStepUpRequiredError extends PassflowError {
  /** The RFC 9470 challenge; at least `{ acrValues: '2', requiredLevel: 2, status: 403 }`. */
  readonly challenge: UpgradeChallenge;

  constructor(error: PassflowResponseError['error'], challenge: UpgradeChallenge, options?: { cause?: unknown }) {
    super(error, options);
    this.name = 'PassflowRecoveryCodesStepUpRequiredError';
    this.challenge = challenge;
  }
}

/** Id of the 403 a bank-lock key add answers with when the session did not reach level 2 in the last 10 minutes. */
export const BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID = 'error.banklock.key.step_up_required';
/** Id of the 400 a bank-lock sign or key add answers with when the page's origin may not run the ceremony: show `approval_url`. */
export const BANK_LOCK_ORIGIN_NOT_ALLOWED_ERROR_ID = 'error.banklock.origin.not_allowed';
/** Id of the 501 every bank-lock call answers with when the server runs no bank-lock service. */
export const BANK_LOCK_NOT_CONFIGURED_ERROR_ID = 'error.banklock.not_configured';

/**
 * A bank-lock call needs a stronger or fresher sign-in: the key add's 403
 * `error.banklock.key.step_up_required` and the veto's 401. Step up to `challenge`, or sign in again,
 * then repeat the call.
 */
export class PassflowBankLockStepUpRequiredError extends PassflowError {
  /** The RFC 9470 challenge: `acrValues` '2' and `requiredLevel` 2; on the key add also `maxAge` 600. */
  readonly challenge: UpgradeChallenge;

  constructor(error: PassflowResponseError['error'], challenge: UpgradeChallenge, options?: { cause?: unknown }) {
    super(error, options);
    this.name = 'PassflowBankLockStepUpRequiredError';
    this.challenge = challenge;
  }
}

/**
 * A 403 `error.api.anti_bot.required` or `error.api.anti_bot.failed` that names the check to pass:
 * the server's attack protection asked for it, also on a `bot_friendly` app. The SDK resends a
 * covered call once with a value for that check; this error is what a second refusal, or a request
 * the SDK does not send itself, rejects with. To answer it yourself, pass `antiBot` to
 * `antiBotToken({ operation, settings: { bot_mode: 'human_only', anti_bot: antiBot } })`.
 */
export class PassflowAntiBotChallengeError extends PassflowError {
  /** The check the server asks for: its provider and, for the customer's own provider, the site key. */
  readonly antiBot: AntiBotSettings;

  constructor(error: PassflowResponseError['error'], antiBot: AntiBotSettings, options?: { cause?: unknown }) {
    super(error, options);
    this.name = 'PassflowAntiBotChallengeError';
    this.antiBot = antiBot;
  }
}

/** A change of email or phone number needs a proof the save did not carry (403). */
export class PassflowAddressChangeProofRequiredError extends PassflowError {
  constructor(error: PassflowResponseError['error'], options?: { cause?: unknown }) {
    super(error, options);
    this.name = 'PassflowAddressChangeProofRequiredError';
  }
}

export type PassflowSignInPayload = {
  password: string;
  scopes?: string[];
  invite_token?: string;
  code_challenge?: string;
} & (
  | { email: string; phone?: never; username?: never }
  | { phone: string; email?: never; username?: never }
  | { username: string; email?: never; phone?: never }
);

export type PassflowSignInExtendedPayload = PassflowSignInPayload & {
  device: string;
  os: OS;
};

export type PassflowAddressPayload = {
  formatted?: string;
  street_address?: string;
  locality?: string;
  region?: string;
  postal_code?: string;
  country?: string;
};

export type PassflowUserPayload = {
  password: string;
  username?: string;
  email?: string;
  given_name?: string;
  family_name?: string;
  middle_name?: string;
  nickname?: string;
  preferred_username?: string;
  phone_number?: string;
  profile?: string;
  picture?: string;
  website?: string;
  gender?: string;
  birthday?: Date;
  timezone?: string;
  locale?: string;
  addresses?: PassflowAddressPayload;
} & ({ email: string } | { phone_number: string } | { username: string });

export type PassflowSignUpPayload = {
  user: PassflowUserPayload;
  scopes?: string[];
  create_tenant?: boolean;
  anonymous?: boolean;
  invite_token?: string;
  code_challenge?: string;
};

export type PassflowPasswordlessSignInPayload = {
  challenge_type: InternalStrategyChallenge;
  redirect_url: string;
  scopes?: string[];
  create_tenant?: boolean;
  invite_token?: string;
  code_challenge?: string;
} & ({ email: string; phone?: never } | { phone: string; email?: never });

export type PassflowPasswordlessResponse = {
  challenge_id: string;
  expires_at: Date | string;
  /** The code the user types on the approving device. Only on a row that can be approved from another device. */
  match_code?: string;
};

export type PassflowPasswordlessSignInExtendedPayload = PassflowPasswordlessSignInPayload & {
  device: string;
  os: OS;
};

export type PassflowPasswordlessSignInCompletePayload = {
  challenge_id: string;
  otp: string;
  device?: string;
  scopes?: string[];
  challenge_type?: InternalStrategyChallenge;
};

export type PassflowPasswordlessStatusPayload = {
  challenge_id: string;
  code_challenge: string;
};

export type PassflowPasswordlessStatusResponse =
  | { status: 'pending' | 'denied' | 'expired' | 'completed' }
  | { status: 'approved'; code: string }
  /**
   * A sign-in under an OIDC parent ends where every parent sign-in ends: with the relying party's
   * `redirect_url` or `form_post`, or with a `tfa_token` when a second factor is owed. Under a
   * device-authorization parent it can be `hosted_session`.
   */
  | ({
      status?: undefined;
      redirect_url?: string;
      form_post?: TwoFactorParentAnswer['form_post'];
      tfa_token?: string;
      challenge_id?: string;
    } & HostedSignInAnswer);

export type PassflowPasswordlessApprovalInfoPayload = {
  challenge_id: string;
};

export type PassflowPasswordlessApprovalDecidePayload = {
  challenge_id: string;
  otp: string;
  approve: boolean;
  match_code?: string;
};

export type PassflowPasswordlessApprovalDecideResponse = {
  state: 'approved' | 'denied';
};

/**
 * How a passwordless wait ended. Under an OIDC parent, `signed-in` carries only `redirect_url`
 * (the relying party's address with its code) or `form_post` (the form to post there) in `tokens`, and
 * no tokens.
 */
export type PasswordlessWaitResult =
  | { status: 'signed-in'; tokens: PassflowAuthorizationResponse }
  | { status: 'second-factor-required' | 'denied' | 'expired' | 'completed' };

export type PasswordlessApprovalInfo = {
  state: 'pending' | 'approved' | 'denied' | 'expired' | 'completed';
  app_name: string;
  requested_at: string;
  expires_at: string;
  browser: string;
  os: string;
  location: { city: string; country: string } | null;
  attempts_left: number;
  /** `true` when approving takes one click and no number is typed. */
  one_click?: boolean;
};

export enum Providers {
  google = 'google',
  facebook = 'facebook',
}

export type FimStrategy = {
  fim_type: Providers;
};

export type InternalStrategyIdentity = 'id' | 'email' | 'phone' | 'username' | 'anonymous' | 'none';
export type InternalStrategyChallenge = 'password' | 'otp' | 'magic_link' | 'recovery_codes' | 'guardian' | 'none';
export type InternalStrategyTransport = 'email' | 'sms' | 'push' | 'socket' | 'authenticator' | 'none';

export type InternalStrategy = {
  identity: InternalStrategyIdentity;
  challenge: InternalStrategyChallenge;
  transport: InternalStrategyTransport;
};

export type OtherStrategy = Record<string, never>;

export type AuthTypeStrategy = 'internal' | 'passkey' | 'webauthn' | 'fim' | 'pkce' | 'anonymous';

export type AuthStrategies =
  | { type: Extract<AuthTypeStrategy, 'internal'>; strategy: InternalStrategy }
  | { type: Extract<AuthTypeStrategy, 'fim'>; strategy: FimStrategy }
  | {
      type: Exclude<AuthTypeStrategy, 'internal' | 'fim'>;
      strategy: OtherStrategy;
    };

export type AppType = 'web' | 'spa' | 'bff' | 'android' | 'ios' | 'desktop' | 'm2m' | 'other';

export type TokenDeliveryMethod = 'json_body' | 'cookie' | '';

/** One SSO connection a sign-in page shows a button for. */
export type AppSettingsSsoConnection = {
  /** The `connection_id` of `ssoWithRedirect`. */
  id: string;
  /** What the sign-in button shows. */
  name: string;
  /** The identity provider's kind. */
  provider: string;
};

/** Single sign-on, as the app's sign-in page shows it. */
export type AppSettingsSso = {
  /** `false`: show nothing about SSO. */
  enabled: boolean;
  /**
   * `true`: the server refuses every other sign-in. `enabled` is then always `true` and `connections`
   * holds exactly one connection: show only its button.
   *
   * `false`: `auth_strategies` decides which other ways to show. An app that takes only SSO has `false`
   * here and an empty `auth_strategies`: show nothing but SSO.
   */
  only: boolean;
  /**
   * The connections of the whole service; a company's own connection is never listed. Start one with
   * `ssoWithRedirect` directly: `ssoLoginPage` can answer 404 for a listed connection.
   */
  connections: AppSettingsSsoConnection[];
};

/**
 * The public app-settings read (`GET /app/settings`) sends only `id`, `name`, `description`,
 * `offline`, `type`, `custom_email_templates`, `auth_strategies`, the four registration and
 * merge flags, `registration_requires_proven_email`, `force_passwordless_login`, `login_app_theme`, `pkce_enabled`, `public_client`,
 * `defaults`, `google`, `security_keys`, `recovery`, `sso` and `token_delivery` when the server has them; the rest come
 * with admin reads.
 */
export type AppSettings = {
  id: string;
  secret?: string;
  active?: boolean;
  name: string;
  description: string;
  offline: boolean;
  type: AppType;
  redirect_urls?: string[] | null;
  origins?: string[] | null;
  custom_email_templates: boolean;
  auth_strategies: AuthStrategies[];
  force_passwordless_login: boolean;
  /**
   * `true`: the app's own sign-in form uses PKCE (SDK mode). `authRedirect()` uses PKCE in either mode.
   * `false`: that form uses none, and a federated sign-in returns tokens in the URL (Simple mode).
   */
  pkce_enabled: boolean;
  /**
   * `true` when the app is a public client (no secret), so a browser can redeem its code. Absent
   * on servers that do not report it.
   */
  public_client?: boolean;
  /** Single sign-on. Absent on a server without SSO support. */
  sso?: AppSettingsSso;
  custom_sms_messages?: boolean;
  registration_allowed: boolean;
  invite_only_registration?: boolean;
  /**
   * `true`: a passkey or security-key sign-up on this app needs an email, except a passkey sign-up
   * with an invitation emailed to its address. It says nothing about other sign-ups. Absent on
   * servers that do not report it.
   */
  registration_requires_proven_email?: boolean;
  passwordless_registration_allowed: boolean;
  anonymous_registration_allowed: boolean;
  create_tenant_on_registration?: 'never' | 'always' | 'optional';
  fim_merge_by_email_allowed: boolean;
  debug_otp_code_allowed?: boolean;
  /**
   * WRITE-ONLY. Every read and write answer returns it as an empty string; the stored code is
   * never echoed. On write, a blank or absent value keeps the stored code and a non-blank value
   * replaces it. The only way to clear it is
   * `DELETE /admin/apps/{id}/secrets/debug_otp_code_for_registration` (see `AppSecretName`).
   * Use `debug_otp_code_set` to tell whether a code is stored.
   */
  debug_otp_code_for_registration?: string;
  /** READ-ONLY. `true` when a `debug_otp_code_for_registration` is stored. Ignored on write. */
  debug_otp_code_set?: boolean;
  defaults?: DefaultAppSettings;
  login_app_theme: LoginWebAppTheme;
  login_app_settings?: unknown;
  /** The stored setting. An app type that cannot deliver by cookie may store `cookie` too: read `token_delivery`. */
  token_delivery_method?: TokenDeliveryMethod;
  /** How the server delivers this app's tokens. Absent on servers that do not report it. */
  token_delivery?: 'cookie' | 'json_body';
  /** Absent on servers that do not report it, which means `bot_friendly`. */
  bot_mode?: BotMode;
  /** Only when `human_only`. Absent on a `human_only` app means the built-in check. */
  anti_bot?: AntiBotSettings;
  /**
   * Present only when the app offers Google and the server can verify Google ID tokens itself, so
   * the browser's own Google sign-in (FedCM) may be used. Absent means it is not available.
   */
  google?: AppSettingsGoogle;
  /**
   * Present when a browser risk provider is on (with its public values) or the app's attack
   * protection may ask for a challenge; absent otherwise.
   */
  attack_protection?: AttackProtectionSettings;
  /**
   * What a security key may do on this app. `sign_in`: sign up and sign in with one
   * (`securityKeyRegister`, `securityKeyAuthenticate`), and add one. `second_factor`: a signed-in user
   * may add one. `off`: neither. Absent on servers that do not report it, which means `second_factor`.
   */
  security_keys?: SecurityKeysSetting;
  /** The ways to recover an account on this app. Absent when it offers none. */
  recovery?: AppSettingsRecovery;
};

/** `AppSettings.recovery`: a code by email, a saved recovery code, and a request to the administrator. */
export type AppSettingsRecovery = {
  methods: ('email_code' | 'recovery_code' | 'admin_request')[];
};

/** `AppSettings.security_keys`. */
export type SecurityKeysSetting = 'off' | 'second_factor' | 'sign_in';

/** `AppSettings.google`: what the browser's own Google sign-in needs. Every value is public. */
export type AppSettingsGoogle = {
  /** The app's Google OAuth client ID. */
  client_id: string;
  /** The FedCM config URL for a sign-in the user started (a click). */
  fedcm_active_config_url: string;
  /** The FedCM config URL for a sign-in offered when the page opens. */
  fedcm_passive_config_url: string;
  /** How this app receives its tokens. */
  token_delivery: 'json_body' | 'cookie' | 'mobile';
};

/**
 * The browser risk providers whose ids `POST /auth/login` and `POST /auth/register` carry. Each key
 * is present only when that provider is on; `region` may be empty.
 */
export type AttackProtectionSettings = {
  fingerprint?: { public_key: string; region: string };
  stytch?: { public_token: string };
  castle?: { publishable_key: string };
  /** true when the app's attack protection may ask for a challenge; federated starts then go out as a POST. */
  challenge?: boolean;
};

/** `human_only`: every sign-in start must carry an anti-bot value in `X-Passflow-Anti-Bot`. */
export type BotMode = 'bot_friendly' | 'human_only';

/** `builtin` is Passflow's proof of work; the others are the customer's own provider. */
export type AntiBotProviderName = 'builtin' | 'turnstile' | 'hcaptcha' | 'recaptcha';

export type AntiBotSettings = {
  provider: AntiBotProviderName;
  /** The provider's public site key, for a widget. Absent for `builtin`. */
  site_key?: string;
};

/**
 * `POST /auth/anti-bot/challenge` and `POST /oidc/device/anti-bot/challenge`. The answer is the
 * integer `number` in `[0, max]` with `hex(SHA-256(salt + ":" + number)) === challenge`.
 */
/** `POST /auth/device/challenge`: a one-use challenge for an enrol or sign-in device proof. */
export type DeviceChallengeResponse = {
  challenge: string;
  /** Seconds the challenge stays valid. */
  expires_in: number;
};

export type AntiBotChallenge = {
  algorithm: 'SHA-256';
  app: string;
  exp: number;
  max: number;
  salt: string;
  challenge: string;
  signature: string;
};

/** The decoded `X-Passflow-Anti-Bot` value of the built-in check. */
export type AntiBotSolution = Omit<AntiBotChallenge, 'algorithm'> & { number: number };

/** Options of one sign-in call. */
export type PassflowAuthOptions = {
  /**
   * Sends `X-Passflow-Agent-Tool: 1`. Set only by agent tool actions; the server then refuses a
   * device parent. A federated start with it is sent as a POST, because a header cannot ride a
   * navigation. The PKCE code exchange made in the same call sends the header too; a later step
   * sends it only when its own call gets the option.
   */
  agentTool?: boolean;
};

/** `POST /auth/federated/start/{provider}`: the same fields the GET start takes as query parameters. */
export type PassflowFederatedStartBody = {
  device?: string;
  redirect_url: string;
  scopes: string[];
  create_tenant?: boolean;
  invite_token?: string;
  parent_challenge_id?: string;
  code_challenge?: string;
  code_challenge_method?: 'S256';
  state?: string;
};

export type PassflowFederatedStartResponse = {
  auth_url: string;
};

/**
 * `Passflow.googleNativeSignIn`: a Google sign-in through the browser's own account picker (FedCM).
 *
 * The call has one cut point: the moment Google hands over the ID token. Before it, `signal` stops
 * the sign-in and nothing is sent to the server's complete route. From it on, the sign-in runs to
 * the server's answer and `signal` is ignored.
 */
export type PassflowGoogleNativePayload = {
  /** `active`: the user clicked a button. `passive`: offered when the page opens. */
  mode: 'active' | 'passive';
  /** Where the sign-in continues. Empty means nothing redirects. */
  redirect_url?: string;
  scopes?: string[];
  create_tenant?: boolean;
  invite_token?: string;
  /** The OIDC sign-in this one continues (the hosted login). */
  parent_challenge_id?: string;
  /**
   * Honoured until the ID token is in hand: an abort then rejects the call, posts nothing to the
   * complete route and emits no event. Ignored once the token is in hand.
   */
  signal?: AbortSignal;
  /**
   * Called exactly once, when the ID token is in hand and the signal is not aborted, right before
   * the complete request. From here the call no longer honours `signal`.
   */
  onToken?: () => void;
};

/** `POST /auth/federated/native/start/{provider}`. */
export type PassflowFederatedNativeStartBody = {
  device: string;
  mode: 'active' | 'passive';
  redirect_url?: string;
  scopes: string[];
  create_tenant?: boolean;
  invite_token?: string;
  parent_challenge_id?: string;
  code_challenge?: string;
  code_challenge_method?: 'S256';
};

/** The answer of `POST /auth/federated/native/start/{provider}`. */
export type PassflowFederatedNativeStartResponse = {
  challenge_id: string;
  /** The nonce the provider must put in the ID token. */
  nonce: string;
  /** Seconds the challenge stays valid. */
  expires_in: number;
};

/** `POST /auth/federated/native/complete/{provider}`. */
export type PassflowFederatedNativeCompleteBody = {
  challenge_id: string;
  id_token: string;
};

/** `POST /auth/sso/start`: the federated start's fields plus the connection. */
export type PassflowSsoStartBody = PassflowFederatedStartBody & {
  connection_id: string;
  login_hint?: string;
};

/**
 * `Passflow.ssoCompanyLogin`: whether to offer the company's login for an email.
 *
 * - `none`: go on as usual.
 * - `possible`: offer it beside the other ways.
 * - `required`: open the connection at once.
 */
export type PassflowSsoCompanyLogin =
  | { company_login: 'none' }
  | { company_login: 'possible' | 'required'; connection_id: string };

/** `Passflow.ssoLoginPage`: what a connection's own login page shows. */
export type PassflowSsoLoginPage = {
  /** The company's name. Absent for a connection of the whole service. */
  company?: string;
  connection: AppSettingsSsoConnection;
};

/**
 * A write-only app secret that the admin API clears by name with
 * `DELETE /admin/apps/{id}/secrets/{name}`. The SDK has no admin client, so this route is not
 * wrapped; the names are exported for admin UIs that call it themselves.
 *
 * - `debug_otp_code_for_registration`: an `AppSettings` field. Answers return it as an empty
 *   string; `AppSettings.debug_otp_code_set` tells whether one is stored.
 * - `webpush_vapid_private_key`: a push setting in the app's `two_factor_settings`. It is
 *   absent from every answer; `webpush_vapid_public_key` is still returned.
 *
 * On write, a blank or absent value keeps the stored secret and a non-blank value replaces it.
 * DELETE is the only way to clear one. See docs/admin-secrets.md.
 */
export type AppSecretName = 'debug_otp_code_for_registration' | 'webpush_vapid_private_key';

/** Every `AppSecretName`, in the order the type lists them. */
export const APP_SECRET_NAMES: readonly AppSecretName[] = Object.freeze([
  'debug_otp_code_for_registration',
  'webpush_vapid_private_key',
]);

/**
 * A secret in the server settings (`GET`/`PUT /admin/settings`) as the admin API returns it.
 *
 * - Secrets come back as `mask://********`.
 * - Connection strings, dynamo/s3/ssm endpoints, plugin address/cmd, activity-logger endpoints
 *   and management_keys come back as `mask://********` followed by `/` and 16 lowercase
 *   hex characters (e.g. a `/0123456789abcdef` suffix); the suffix tells values apart without
 *   revealing them. (Written in two parts because the full form would end this comment.)
 *
 * On `PUT`: echo the masked value unchanged to keep the stored one, send a plain value to
 * replace it, send an empty string to clear it. A stale or edited masked value fails with
 * HTTP 400 and id `SETTINGS_MASKED_VALUE_UNKNOWN_ERROR_ID`. See docs/admin-secrets.md.
 */
export type MaskedSecret = string;

/** The prefix every `MaskedSecret` starts with. */
export const MASKED_SECRET_PREFIX = 'mask://';

/**
 * Error id of the HTTP 400 that `PUT /admin/settings` returns for a masked value the server did
 * not issue for the stored one (stale or edited).
 */
export const SETTINGS_MASKED_VALUE_UNKNOWN_ERROR_ID = 'error.server.update.settings.masked.value.unknown';

/**
 * Whether a server settings value is a masked secret rather than a plain value: any string that
 * starts with `MASKED_SECRET_PREFIX`. It does not check that the server would accept it.
 */
export const isMaskedSecret = (value: unknown): value is MaskedSecret =>
  typeof value === 'string' && value.startsWith(MASKED_SECRET_PREFIX);

export type DefaultAppSettings = {
  app_id: string;
  redirect: string;
  scopes: string[];
  create_tenant_for_new_user: boolean;
};

export enum OS {
  web = 'web',
  ios = 'ios',
  android = 'android',
}

/**
 * Maps platform.getDeviceType() return values to the OS enum.
 * The OS enum values match the getDeviceType() strings exactly,
 * so this is a safe cast.
 */
export function getOSFromDeviceType(deviceType: 'web' | 'ios' | 'android'): OS {
  // OS enum values happen to match getDeviceType() string values exactly
  return deviceType as OS;
}

export type PassflowPasskeyRegisterStartPayload = {
  passkey_display_name?: string;
  passkey_username?: string;
  /**
   * The email of the new account. The server may answer with the email code step on any app. Servers before
   * v0.183.0 ignore it and create the account without an email.
   */
  email?: string;
  invite_token?: string;

  scopes: string[];
  create_tenant?: boolean;

  relying_party_id: string;
  /**
   * Must exactly match one of the app's registered redirect URLs: scheme and host are compared
   * case-insensitively, path and query exactly. Empty is allowed. Otherwise the server refuses
   * with 400 `error.app.redirect.url.not.registered`.
   */
  redirect_url: string;
  code_challenge?: string;
};

export type PassflowPasskeyRegisterStartExtendedPayload = PassflowPasskeyRegisterStartPayload & {
  device: string;
  os: OS;
};

export type PassflowPasskeyStart = {
  challenge_id: string;
  publicKey: PublicKeyCredentialCreationOptionsJSON;
};

export type PassflowPasskeyCompleteMessageWithTokens = Tokens;

export type PassflowPasskeyPayload = {
  device: string;
  challenge_id: string;
};

export type PassflowPasskeyRegisterPayload = PassflowPasskeyPayload & {
  passkey_data: RegistrationResponseJSON;
};

export type PassflowPasskeyAuthenticatePayload = PassflowPasskeyPayload & {
  passkey_data: AuthenticationResponseJSON;
};

export type PassflowPasskeyAuthenticateStartPayload = {
  relying_party_id: string;
  scopes?: string[];
  user_id?: string;
  invite_token?: string;
  code_challenge?: string;
};

export type PassflowPasskeyAuthenticateStartExtendedPayload = PassflowPasskeyAuthenticateStartPayload & {
  device: string;
  os: OS;
};

/** Who signs up with a security key: exactly one of email, phone or username. */
export type PassflowSecurityKeyIdentifier =
  | { email: string; phone?: never; username?: never }
  | { phone: string; email?: never; username?: never }
  | { username: string; email?: never; phone?: never };

/** Who signs in with a security key: an identifier the user typed, or a known user id. */
export type PassflowSecurityKeySignInIdentifier =
  | (PassflowSecurityKeyIdentifier & { user_id?: never })
  | { user_id: string; email?: never; phone?: never; username?: never };

/** `securityKeyRegister`: the passkey sign-up fields plus the identifier. */
export type PassflowSecurityKeyRegisterStartPayload = PassflowSecurityKeyIdentifier &
  PassflowPasskeyRegisterStartPayload & {
    /** The hosted login's OIDC sign-in this one continues. */
    parent_challenge_id?: string;
  };

/** `securityKeyAuthenticate`. */
export type PassflowSecurityKeyAuthenticateStartPayload = PassflowSecurityKeySignInIdentifier & {
  relying_party_id: string;
  scopes?: string[];
  /** Same rule as the passkey `redirect_url`: a registered redirect URL, or empty. */
  redirect_url?: string;
  invite_token?: string;
  code_challenge?: string;
  /** The hosted login's OIDC sign-in this one continues. */
  parent_challenge_id?: string;
};

/** The security-key sign-up start body: the payload plus `device` and `os` (the SDK adds them). */
export type PassflowSecurityKeyRegisterStartExtendedPayload = PassflowSecurityKeyRegisterStartPayload & {
  device: string;
  os: OS;
};

/** The security-key sign-in start body: the payload plus `device` and `os` (the SDK adds them). */
export type PassflowSecurityKeyAuthenticateStartExtendedPayload = PassflowSecurityKeyAuthenticateStartPayload & {
  device: string;
  os: OS;
};

/** The security-key sign-up complete body: the credential goes as `webauthn_data`. */
export type PassflowSecurityKeyRegisterPayload = PassflowPasskeyPayload & {
  webauthn_data: RegistrationResponseJSON;
};

/** The security-key sign-in complete body: the credential goes as `webauthn_data`. */
export type PassflowSecurityKeyAuthenticatePayload = PassflowPasskeyPayload & {
  webauthn_data: AuthenticationResponseJSON;
};

export type PassflowFederatedAuthPayload = {
  /** A social provider. An SSO connection starts with `ssoWithRedirect`. */
  provider: Providers;
  redirect_url: string;
  scopes?: string[];
  invite_token?: string;
  create_tenant?: boolean;
  code_challenge?: string;
  code_challenge_method?: 'S256';
  /** Echoed back on a Simple-mode landing, so the app can match the return to its start. */
  state?: string;
  /** The hosted login's OIDC parent sign-in, when the federated sign-in runs under one. */
  parent_challenge_id?: string;
};

export type PassflowFederatedAuthExtendedPayload = PassflowFederatedAuthPayload & {
  device?: string;
};

/**
 * `Passflow.ssoWithRedirect`: the federated payload with a connection instead of a provider. With
 * `parent_challenge_id` the server ignores `redirect_url` and `state`.
 */
export type PassflowSsoAuthPayload = Omit<
  PassflowFederatedAuthPayload,
  'provider' | 'code_challenge' | 'code_challenge_method'
> & {
  /** `AppSettingsSsoConnection.id`. */
  connection_id: string;
  /** The user's email, passed to the identity provider so it need not ask again. */
  login_hint?: string;
};

export type PassflowValidatePayload = {
  otp: string;
  device: string;
  challenge_id: string;
};

// SETTINGS
export type PassflowPasskeyProviderOption = 'none' | 'required' | 'preferred' | 'discouraged';

export type PassflowSettingsAll = {
  password_policy: PassflowPasswordPolicySettings;
  passkey_provider: PassflowPasskeySettings;
};

export type PassflowPasswordPolicySettings = {
  min_password_length: number;
  reject_compromised: boolean;
  require_lowercase: boolean;
  require_uppercase: boolean;
  require_number: boolean;
  require_symbol: boolean;
};

export type PassflowPasskeySettings = {
  // name: string;
  id: string;
  display_name: string;
  // id_field: 'email' | 'phone' | 'username';
  // validation: InternalStrategyChallenge;
  registration?: {
    user_verification: PassflowPasskeyProviderOption;
    authenticator_attachment: 'platform' | 'cross-platform' | 'any';
    extensions: unknown;
  };
  authentication?: {
    user_verification: PassflowPasskeyProviderOption;
    extensions: unknown;
  };
};

type PassflowCredentialFlags = {
  user_present: boolean;
  user_verified: boolean;
  backup_eligible: boolean;
  backup_state: boolean;
};

type PassflowEnrolmentAuthenticator = {
  aaguid: string;
  sign_count: number;
  clone_warning: boolean;
  attachment: 'platform' | 'cross-platform';
};

export type PassflowUserPasskey = {
  id: string;
  user_id: string;
  name: string;
  strategy: InternalStrategy;
  challenge_type: InternalStrategyChallenge;
  strategy_hash: string;
  enrolled_at: Date | string;
  enrollment_challenge_id: string;
  confirmed_at: Date | string;
  last_auth_at: Date | string;
  public_key: string;
  attestation_type: string;
  transport: string[];
  flags: PassflowCredentialFlags;
  authenticator: PassflowEnrolmentAuthenticator;
  archived: boolean;
  archived_at: Date | string;
  count?: number;
  enrolled_with_app_id?: string;
};

/** The device a session was signed in from, as the server recorded it. */
export type PassflowSessionDevice = {
  name?: string;
  /**
   * App type the session was signed in with. Known values: `web`, `spa`, `bff`, `android`, `ios`,
   * `desktop`, `cli`, `m2m`, `other`, `undefined`. The server may add more.
   */
  type?: string;
  user_agent?: string;
  ip?: string;
  location?: string;
  /**
   * RFC 3339 time of the last request from this device. The server reads it from the device, so
   * every session of the same device shows the same time.
   */
  last_seen?: string;
};

/** One signed-in session of the current user. */
export type PassflowUserSession = {
  id: string;
  app_id: string;
  /** RFC 3339 */
  created_at: string;
  /** RFC 3339 time of the sign-in this session started with. */
  auth_time: string;
  /** RFC 3339; absent when the session has no end. */
  expires_at?: string;
  /** `true` for the session that made the request. */
  current: boolean;
  device?: PassflowSessionDevice;
};

export type PassflowUserSessionList = {
  sessions: PassflowUserSession[];
};

export type PassflowRevokeOtherSessionsResponse = {
  /** How many sessions were ended. */
  revoked: number;
};

export type PassflowSendPasswordResetEmailPayload = {
  reset_page_url?: string;
  redirect_url?: string;
} & (
  | { email: string; phone?: never; username?: never }
  | { phone: string; email?: never; username?: never }
  | { username: string; email?: never; phone?: never }
);

export type PassflowInviteResponse = {
  link: string;
};

export type PassflowInvitePayload = {
  invite_token: string;
  scopes: string[];
  code_challenge?: string;
};

/**
 * One member of a tenant group, as listed in `PassflowTenantResponse.users_in_groups`:
 * the user's profile fields plus the roles the user holds in that group.
 */
export type PassflowUserWithRoles = {
  id: string;
  username?: string;
  email?: string;
  /** Always present; an empty string when the user has no phone number. */
  phone?: string;
  preferred_username?: string;
  given_name?: string;
  middle_name?: string;
  family_name?: string;
  nickname?: string;
  picture?: string;
  email_verified?: boolean;
  phone_verified?: boolean;
  /** Maps role id to role name. Absent when the user has no role in the group. */
  roles?: {
    [role_id: string]: string;
  };
  /** How the user entered the tenant, e.g. `owner`, `invite`, `auto_join`. Absent for older memberships. */
  joined_via?: string;
};

export type PassflowGroup = {
  id: string;
  name: string;
  /** True for the tenant's default group. Absent when false. */
  default?: boolean;
  updated_at: string;
  created_at: string;
};

export type PassflowRole = {
  id: string;
  tenant_id: string;
  name: string;
};

export type PassflowTenantResponse = {
  tenant_id: string;
  tenant_name: string;
  /** Maps group id to the members of that group. Absent when the tenant has no members. */
  users_in_groups?: Record<string, PassflowUserWithRoles[]>;
  groups?: PassflowGroup[];
  roles?: PassflowRole[];
};

/**
 * @deprecated The server never sends this shape: `users_in_groups` maps a group id to
 * `PassflowUserWithRoles[]`.
 */
export type PassflowUserInGroup = {
  user: {
    id: string;
    name?: string | null;
    email?: string | null;
    phone?: string | null;
  };
  group_id: string;
  roles?: {
    id: string;
  }[];
};

export type PassflowCreateTenantPayload = {
  name: string;
};

export type LoginWebAppTemplateType = 'default' | 'simple' | 'extendable';

export type LoginWebAppTemplateColorScheme = 'system' | 'light' | 'dark';

export type LoginWebAppStyle = {
  primary_color: string;
  text_color: string;
  secondary_text_color: string;
  background_color: string;
  card_color: string;
  input_background_color: string;
  input_border_color: string;
  button_text_color: string;
  divider_color: string;
  federated_button_background_color: string;
  federated_button_text_color: string;
  logo_url: string;
  passkey_button_background_color: string;
  passkey_button_text_color: string;
  background_image: string;
  custom_css: string;
};

export type LoginWebAppTheme = {
  template_type: LoginWebAppTemplateType;
  application_name: string;
  remove_passflow_logo: boolean;
  description: string;
  color_scheme: LoginWebAppTemplateColorScheme;
  light_style: LoginWebAppStyle;
  dark_style: LoginWebAppStyle;
};

export type PassflowCreateTokenResponse = PassflowTenantResponse;

// Helper function to create paths with parameters
export function pathWithParams(template: string, params: Record<string, string>): string {
  let result = template;
  Object.entries(params).forEach(([key, value]) => {
    result = result.replace(`:${key}`, value);
  });
  return result;
}

// Usage example:
// const invitationsUrl = pathWithParams(PassflowEndpointPaths.invitationsPath, { tenantID: '123' });

// ============================================
// Two-Factor Authentication Types
// ============================================

/**
 * Two-Factor authentication policy
 */
export enum TwoFactorPolicy {
  Disabled = 'disabled',
  Optional = 'optional',
  Required = 'required',
}

/**
 * Two-Factor error codes
 */
export type TwoFactorErrorCode =
  | 'INVALID_CODE'
  | 'CODE_EXPIRED'
  | 'TOO_MANY_ATTEMPTS'
  | 'SETUP_NOT_STARTED'
  | 'ALREADY_ENABLED'
  | 'NOT_ENABLED'
  | 'INVALID_RECOVERY_CODE'
  | 'NO_RECOVERY_CODES_REMAINING'
  | 'INVALID_CHALLENGE'
  | 'TIME_DRIFT_DETECTED';

// Request Types
export type TwoFactorConfirmRequest = {
  code: string;
};

export type TwoFactorVerifyRequest = {
  code: string;
  tfa_token: string;
  trust_device?: boolean;
};

export type TwoFactorRecoveryRequest = {
  recovery_code: string;
  tfa_token: string;
  trust_device?: boolean;
};

export type TwoFactorDisableRequest = {
  code: string;
};

export type TwoFactorRegenerateRequest = {
  code: string;
};

// Response Types
export type TwoFactorStatusResponse = {
  enabled: boolean;
  enabled_at?: string;
  recovery_codes_remaining: number;
  /** Digits in the TOTP code. Present only when the user holds a TOTP enrolment. */
  totp_digits?: 6 | 8;
  /** Seconds per TOTP step. Present only when the user holds a TOTP enrolment. */
  totp_period?: number;
};

export type TwoFactorSetupResponse = {
  secret: string;
  /** Base64-encoded PNG of the QR code. Empty when the server sent no image: use `qr_code_url`. */
  qr_code: string;
  /** The `otpauth://` URL the QR code holds. */
  qr_code_url?: string;
  /** Digits in the TOTP code. The setup answer always sends it. */
  totp_digits?: 6 | 8;
  /** Seconds per TOTP step. The setup answer always sends it. */
  totp_period?: number;
};

export type TwoFactorConfirmResponse = {
  enabled: boolean;
  /**
   * The server issues recovery codes on every enrolment; the field is optional only so an older or
   * different server that omits it doesn't break the type.
   */
  recovery_codes?: string[];
};

/**
 * What a sign-in waiting on its second factor can do next, decided by the server:
 * - `verify`: ask for a code; the user has a factor the app accepts.
 * - `email_link`: no factor yet and a validated email: send the setup link, then the user signs in again.
 * - `direct`: no factor and no validated email: enrol here, then finish with the code.
 * - `unavailable`: the app offers no way to enrol this user: contact the administrator.
 */
export type TwoFactorEnrollment = 'verify' | 'email_link' | 'direct' | 'unavailable';

/** GET /auth/2fa/enrollment */
export type TwoFactorEnrollmentResponse = {
  enrollment: TwoFactorEnrollment;
  /** Digits in the user's TOTP code. Present only when the user holds a TOTP enrolment. */
  totp_digits?: 6 | 8;
  /** Seconds per TOTP step. Present only when the user holds a TOTP enrolment. */
  totp_period?: number;
  /**
   * Whether this sign-in may ask to trust the device (`trust_device`), as the app allows.
   * Absent from servers older than the flag; treat absent as unknown.
   */
  device_trust_available?: boolean;
  /**
   * A masked name of the account signing in: the email, else the phone, else the username.
   * Absent when the user has none, and from servers that do not send it.
   */
  account_hint?: string;
  /**
   * With `enrollment: 'unavailable'`: the only way on is an email or phone number the user has not
   * verified yet.
   */
  verify_address?: boolean;
};

/** POST /auth/2fa/enrollment/email-link */
export type TwoFactorSetupLinkResponse = {
  email_sent: boolean;
};

/**
 * How a sign-in under an OIDC parent (hosted login, `/oidc/authorize`) continues once its second
 * factor is done: no tokens, the browser goes to `redirect_url` (the relying party's callback with
 * its code), or posts `form_post` for `response_mode=form_post`.
 */
export type TwoFactorParentAnswer = HostedSignInAnswer & {
  redirect_url?: string;
  form_post?: { action: string; fields: Record<string, string> };
};

export type TwoFactorVerifyResponse = Tokens &
  TwoFactorParentAnswer & {
    success?: true;
    /** On a PKCE app; `TwoFactorService` redeems it, so its callers never see one. */
    code?: string;
  };

/**
 * Options for the call that completes a sign-in with its second factor.
 */
export type TwoFactorCompletionOptions = {
  /**
   * Ask the server to trust this device, so later sign-ins from it skip the
   * second factor where the app allows that. The server keeps the trust in
   * an HttpOnly cookie; nothing is stored by the SDK.
   */
  trustDevice?: boolean;
};

/**
 * Options for the call that confirms a 2FA setup on a pending sign-in. `trustDevice` and
 * `beforeSignIn` count only together with `completeLogin`.
 */
export type TwoFactorEnrollmentConfirmOptions = TwoFactorCompletionOptions & {
  /** Ask the server to finish the sign-in with this code too. */
  completeLogin?: boolean;
  /**
   * Runs with the recovery codes once the server has finished the sign-in, before the SDK sends
   * `SignIn`: resolve it when the user has saved the codes. Not called when the sign-in is still
   * pending or there are no codes. When it throws or rejects, the confirm rejects with that error.
   *
   * With cookie delivery the session is stored before it runs, because the cookies are set with the
   * answer: `isAuthenticated()` is true during it, and only `TwoFactorVerified` and `SignIn` wait.
   * When it rejects the session stays, and `logOut()` ends it. In every other mode nothing is stored
   * until it settles, and nothing at all when it rejects, but the session on the server does not end.
   */
  beforeSignIn?: (answer: { recovery_codes: string[] }) => void | Promise<void>;
};

/**
 * What confirming a 2FA setup on a pending sign-in answers. With `login_completed` the sign-in is
 * over and the rest is what `verifyTwoFactor` answers: tokens, or `redirect_url` or `form_post`,
 * which the caller follows. Without it the sign-in is still pending.
 */
export type TwoFactorEnrollmentConfirmResponse = TwoFactorConfirmResponse &
  TwoFactorVerifyResponse & {
    /** Only after `completeLogin`. Absent when the sign-in is still pending, and from older servers. */
    login_completed?: true;
  };

/**
 * A device of the user's on this app: one that holds a grant to stand in for
 * their second factor, a device key, or both.
 */
export type TwoFactorTrustedDevice = {
  id: string;
  user_agent?: string;
  /** True while the device holds a grant that stands in for the second factor. */
  trusted: boolean;
  created_at: string;
  /** When the grant ends; absent on a device without one. */
  expires_at?: string;
  last_used_at?: string;
  /** Set when the device enrolled a device key. */
  device_key?: TwoFactorTrustedDeviceKey;
  /** Set when the device can approve sign-ins by push. */
  push_approval?: TwoFactorTrustedDevicePush;
  /** True for the device the request came from. */
  current: boolean;
};

/** A device's enrolled device key, as `TwoFactorTrustedDevice.device_key`. */
export type TwoFactorTrustedDeviceKey = {
  key_storage: 'software' | 'hardware';
  enrolled_at: string;
  last_proof_at?: string;
};

/** A device's push approval, as `TwoFactorTrustedDevice.push_approval`. */
export type TwoFactorTrustedDevicePush = {
  registered_at: string;
};

/** GET /v2/user/2fa/trusted-devices */
export type TwoFactorTrustedDevicesResponse = {
  devices: TwoFactorTrustedDevice[];
};

/** GET, PUT and DELETE /v2/user/2fa/preferred-method */
export type TwoFactorPreferredMethodResponse = {
  /** `null` when the user has no preference this app can use now. */
  preferred_method: TwoFactorMethod | null;
};

export type TwoFactorRecoveryResponse = Tokens & {
  success?: true;
  /** Codes left after this one. The server may leave it out. */
  remaining_recovery_codes?: number;
  /** On a PKCE app; `TwoFactorService` redeems it, so its callers never see one. */
  code?: string;
};

export type TwoFactorDisableResponse = {
  disabled: true;
};

export type TwoFactorRegenerateResponse = {
  recovery_codes: string[];
};

// ============================================
// Two-Factor Magic Link Setup Types
// ============================================

/**
 * Two-Factor magic link error codes
 */
export type TwoFactorSetupMagicLinkErrorCode =
  | 'INVALID_TOKEN'
  | 'EXPIRED_TOKEN'
  | 'REVOKED_TOKEN'
  | 'ALREADY_USED'
  | 'RATE_LIMITED'
  | 'SERVER_ERROR';

/**
 * Two-Factor magic link error details
 */
export type TwoFactorSetupMagicLinkError = {
  code: TwoFactorSetupMagicLinkErrorCode;
  message: string;
  retryAfter?: number; // Seconds until retry allowed (for RATE_LIMITED)
};

/**
 * Response from magic link validation endpoint
 * Backend returns scoped session token for 2FA setup operations
 */
export type TwoFactorSetupMagicLinkValidationResponse = {
  success: boolean;
  sessionToken?: string; // JWT with scope "2fa_setup"
  userId?: string; // Target user ID
  expiresIn?: number; // Session expiration in seconds (3600 = 1 hour)
  appId?: string | null; // Optional associated app ID
  /**
   * On a success: `true` for a link an administrator sent to replace an enrolled authenticator.
   * Its session replaces that authenticator once, when setup begins, without a code.
   */
  reset?: boolean;
  error?: TwoFactorSetupMagicLinkError;
};

/**
 * Internal session state for magic link 2FA setup
 * Stored in memory only, not persisted across page reloads
 */
export type TwoFactorSetupMagicLinkSession = {
  sessionToken: string;
  userId: string;
  appId?: string | null;
  scope: '2fa_setup'; // Immutable scope
  /** `true` when the link replaces an enrolled authenticator. */
  reset: boolean;
  timestamp: number;
  expiresAt: number;
};

// ============================================
// Account recovery
// ============================================

/** Who recovers an account: exactly one of email, phone or username. */
export type AccountRecoveryIdentifier = PassflowSecurityKeyIdentifier;

/** `recovery.start`: the same answer for a known and an unknown account. */
export type AccountRecoveryStart = {
  recovery_id: string;
  /** Seconds the code works. */
  expires_in: number;
  /** Characters in the emailed code. */
  code_length: number;
};

/**
 * The first proof: the emailed code, a saved recovery code, or a token from the administrator. Exactly
 * one of email, phone, username and `user_id` says who it is, and only a token takes `user_id`.
 */
export type AccountRecoveryProof =
  | {
      method: 'email_code';
      recovery_id: string;
      code: string;
      email?: never;
      phone?: never;
      username?: never;
      user_id?: never;
    }
  | ({ method: 'recovery_code'; code: string; user_id?: never } & AccountRecoveryIdentifier)
  | ({ method: 'admin_token'; code: string } & (
      | (AccountRecoveryIdentifier & { user_id?: never })
      | { user_id: string; email?: never; phone?: never; username?: never }
    ));

/** The second proof: `challenge_id` is the one `recovery.sendSecondFactor` answered with. */
export type AccountRecoverySecondProof =
  | { method: 'totp' | 'recovery_code'; code: string }
  | { method: 'sms_otp' | 'email_otp'; code: string; challenge_id: string };

/** A second factor the person can answer now. */
export type AccountRecoverySecondFactor = {
  method: 'totp' | 'recovery_code' | 'sms_otp' | 'email_otp';
  /** The masked phone or email the code goes to. */
  sent_to?: string;
};

/** What the person does next. `expires_in` is the seconds left for it. */
export type AccountRecoveryStep =
  /** Prove a second factor. An empty list: only the administrator can help. */
  | { next: 'second_factor'; expires_in: number; second_factors: AccountRecoverySecondFactor[] }
  /** Set up a new login. `recovery_codes_left` is absent when the person holds none. */
  | { next: 'set_up'; expires_in: number; set_up: ('passkey' | 'password')[]; recovery_codes_left?: number }
  /** Only the administrator can help. Nothing was changed. */
  | { next: 'admin' };

/** `recovery.sendSecondFactor`: where the code went. */
export type AccountRecoveryCodeSent = {
  challenge_id: string;
  expires_in: number;
  code_length: number;
  sent_to: string;
};

/** A finished recovery. Nobody is signed in: the person logs in with the new login. */
export type AccountRecoveryResult = {
  status: 'recovered';
  set_up: 'passkey' | 'password';
  /** The kinds of login that were removed, each once: `passkey`, `security_key`, `password`, or a provider. */
  removed: string[];
  recovery_codes_left?: number;
};

// ============================================
// Two-Factor v2 Multi-Method Types
// ============================================

/**
 * Two-Factor method types
 */
export type TwoFactorMethod = 'totp' | 'email_otp' | 'sms_otp' | 'passkey' | 'push_fcm' | 'push_webpush' | 'recovery_codes';

/** The second factors that send a code to the user's email or phone. */
export type TwoFactorCodeMethod = 'email_otp' | 'sms_otp';

/**
 * Challenge Request for v2 2FA flow
 */
export interface TwoFactorChallengeRequest {
  first_factor_method?: string;
  trust_device?: boolean;
  /**
   * Send a new code. The answer has a new `challenge_id` and the previous code stops working.
   * Without it, a live code of this sign-in is answered again and nothing is sent.
   */
  resend?: boolean;
  /**
   * Relying party id for a passkey second factor, the value `passkeyAuthenticate` takes. Sent only
   * when it has a value; without it the server uses the request's Origin.
   */
  relying_party_id?: string;
}

/**
 * Challenge Response from v2 2FA flow
 */
export interface TwoFactorChallengeResponse {
  challenge_id: string;
  method: TwoFactorMethod;
  /**
   * The method login offers first. From `requestChallenge` it equals `method`; from
   * `switchToAlternative` it stays the suggestion while `method` is the one the user chose.
   * Absent from servers that do not send it.
   */
  suggested_method?: TwoFactorMethod;
  /** Other methods the user can switch to. Absent when there are none. */
  alternative_methods?: TwoFactorMethod[];
  expires_at: string;
  /** The masked email or phone the code went to. Emailed and texted codes only. */
  code_sent_to?: string;
  /** Digits in the sent code, 4 to 8. Emailed and texted codes only; absent means six. */
  code_digits?: number;
  /** Minutes the code stays valid, whole and at least 1. Emailed and texted codes only. */
  expires_in_minutes?: number;
  /** The number the user types on the approving device. Push challenges only. */
  number_match?: string;
  /** Seconds the push can still be answered. Push challenges only. */
  expires_in_seconds?: number;
  webauthn_options?: unknown; // For passkey
  /** Digits in the TOTP code. TOTP challenges only. */
  totp_digits?: 6 | 8;
  /** Seconds per TOTP step. TOTP challenges only. */
  totp_period?: number;
  /**
   * Whether this sign-in may ask to trust the device (`trust_device`), as the app allows.
   * Absent from servers older than the flag; treat absent as unknown.
   */
  device_trust_available?: boolean;
  /**
   * A masked name of the account signing in: the email, else the phone, else the username.
   * Absent when the user has none, and from servers that do not send it.
   */
  account_hint?: string;
}

/**
 * Verify Request for v2 2FA flow. A push completion (`push_webpush`) carries no `response`: the
 * approved request is claimed. Every other method sends the code or the WebAuthn response.
 */
export type TwoFactorVerifyRequestV2 =
  | {
      challenge_id: string;
      method: TwoFactorMethod;
      response: string; // OTP code or WebAuthn response
      trust_device?: boolean;
    }
  | {
      challenge_id: string;
      method: 'push_webpush';
      response?: undefined;
      trust_device?: boolean;
    };

/**
 * Verify Response from v2 2FA flow
 */
export interface TwoFactorVerifyResponseV2 extends TwoFactorParentAnswer {
  access_token?: string;
  refresh_token?: string;
  id_token?: string;
  /** On a PKCE app; `TwoFactorService` redeems it, so its callers never see one. */
  code?: string;
}

/**
 * The state of a sign-in's push approval (`twoFactor.pushStatus`). On `approved`, finish the
 * sign-in with `verifyV2({ challenge_id, method: 'push_webpush' })`.
 */
export type TwoFactorPushStatusResponse =
  | {
      status: 'pending';
      /** Seconds the push can still be answered; 0 when the server sent none. */
      expires_in_seconds: number;
    }
  | { status: 'approved' };

/**
 * Registered Two-Factor Method
 */
export interface RegisteredTwoFactorMethod {
  id?: string;
  method: TwoFactorMethod;
  name?: string;
  user_id?: string;
  app_id?: string;
  /** `true` when this passkey also signs the user in as the first factor. */
  is_passkey_for_1fa?: boolean;
  /**
   * `true` on the user's preferred method, on at most one item. Absent from servers that do not
   * send it.
   */
  preferred?: boolean;
  created_at?: string;
  updated_at?: string;
  last_used_at?: string;
  /** The highest acr a step-up with this factor reaches; `''` without a session. */
  reaches_acr_max?: '1' | '2' | '3' | '';
  /** `true` when the client asks for a challenge first (every method but totp and recovery_codes). */
  requires_prepare?: boolean;
  /** The masked email or phone for `email_otp` / `sms_otp`; `''` otherwise. */
  code_sent_to_hint?: string;
  /** `true` on the first item. */
  recommended?: boolean;
}

/** Query of GET /v2/user/2fa/methods. Keys left undefined are not sent. */
export type RegisteredTwoFactorMethodsQuery = {
  purpose?: 'two_factor' | 'upgrade';
  required_acr?: string;
  /** Seconds. */
  max_age?: number;
};

/** POST /v2/user/2fa/setup/start with method `recovery_codes` and a code method as `via`. */
export type TwoFactorRecoveryCodesByCodeStartResponse = {
  setup_id: string;
  method: 'recovery_codes';
  /** The masked email or phone the code went to. */
  code_sent_to: string;
  /** Digits in the sent code, 4 to 8. Emailed and texted codes only; absent means six. */
  code_digits?: number;
};

/** POST /v2/user/2fa/setup/complete with method `recovery_codes`. The codes are shown once. */
export type TwoFactorRecoveryCodesByCodeCompleteResponse = {
  confirmed: boolean;
  /** The new codes; they replace any older ones. */
  recovery_codes: string[];
};

/**
 * Alternative Method Request
 */
export interface TwoFactorAlternativeRequest {
  challenge_id: string;
  method: TwoFactorMethod;
  /** Send a new code; the answer has a new `challenge_id` and the previous code stops working. */
  resend?: boolean;
  /**
   * Relying party id for a passkey second factor, the value `passkeyAuthenticate` takes. Sent only
   * when it has a value; without it the server uses the request's Origin.
   */
  relying_party_id?: string;
}

// ============================================
// Profile and address change
// ============================================

/** POST /v2/user/address-change/proof: a code went to the user's current address. */
export type AddressChangeProofResponse = {
  challenge_id: string;
  /** The masked email or phone the code went to. */
  code_sent_to: string;
};

/**
 * What a profile save that changes `email` or `phone_number` carries. An emailed or texted code
 * names the `challenge_id` of `requestAddressChangeProof`; a TOTP or recovery code needs none. A
 * recovery code is spent by the change.
 */
export type AddressChangeProof =
  | { method: TwoFactorCodeMethod; challenge_id: string; code: string }
  | { method: 'totp' | 'recovery_codes'; code: string; challenge_id?: never };

/** The fields a user can write with PATCH /user/profile. Only the keys present are written. */
export type PassflowProfileUpdate = {
  username?: string;
  email?: string;
  phone_number?: string;
  given_name?: string;
  family_name?: string;
  middle_name?: string;
  nickname?: string;
  preferred_username?: string;
  profile?: string;
  picture?: string;
  website?: string;
  gender?: string;
  /** RFC 3339 date-time. */
  birthday?: string;
  timezone?: string;
  locale?: string;
};

// ============================================
// CLI Authentication Types
// ============================================

export interface CLIAuthStatusResponse {
  status: 'pending' | 'completed' | 'expired' | 'failed';
  expires_at?: string;
  challenge?: Record<string, unknown>; // WebAuthn challenge - raw PublicKeyCredentialRequestOptions
  access_token?: string;
  refresh_token?: string;
  user_id?: string;
  expires_in?: number;
  error?: string;
}

export interface CLIAuthCompleteRequest {
  session_id: string;
  access_token: string;
  refresh_token: string;
  user_id: string;
  expires_in: number;
}
