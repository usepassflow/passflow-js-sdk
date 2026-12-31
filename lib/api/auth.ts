import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/browser';
import type { AxiosRequestConfig, AxiosResponse } from 'axios';
import { withAntiBot } from '../anti-bot/markers';
import type { AntiBotOperation } from '../anti-bot/types';
import {
  AGENT_TOOL_HEADER_KEY,
  APP_ID_HEADER_KEY,
  AUTHORIZATION_HEADER_KEY,
  CSRF_HEADER_KEY,
  DEVICE_PROOF_HEADER_KEY,
} from '../constants';
import { DeviceService } from '../device';
import type { HostedSessionInfoWire } from '../hosted-session/types';
import { StorageManager } from '../storage';
import { hasExpired } from '../token/service';
import type { Tokens } from '../types';
import { markUpgradeTransaction } from '../upgrade/markers';

import { type AxiosAntiBotHandler, AxiosClient, type AxiosRiskIdHandler, retryAfterSeconds } from './axios-client';
import {
  type AntiBotChallenge,
  type DeviceChallengeResponse,
  OS,
  PassflowAdminEndpointPaths,
  PassflowAuthOptions,
  PassflowAuthorizationResponse,
  PassflowConfig,
  PassflowEmailCodePayload,
  PassflowEndpointPaths,
  PassflowError,
  PassflowFederatedNativeCompleteBody,
  PassflowFederatedNativeStartBody,
  PassflowFederatedNativeStartResponse,
  PassflowFederatedStartBody,
  PassflowFederatedStartResponse,
  PassflowLogoutResponse,
  PassflowPasskeyAuthenticatePayload,
  PassflowPasskeyAuthenticateStartExtendedPayload,
  PassflowPasskeyAuthenticateStartPayload,
  PassflowPasskeyRegisterPayload,
  PassflowPasskeyRegisterStartExtendedPayload,
  PassflowPasskeyRegisterStartPayload,
  PassflowPasskeyStart,
  PassflowPasswordlessApprovalDecidePayload,
  PassflowPasswordlessApprovalDecideResponse,
  PassflowPasswordlessApprovalInfoPayload,
  PassflowPasswordlessResponse,
  PassflowPasswordlessSignInCompletePayload,
  PassflowPasswordlessSignInExtendedPayload,
  PassflowPasswordlessSignInPayload,
  PassflowPasswordlessStatusPayload,
  PassflowPasswordlessStatusResponse,
  PassflowResponseError,
  PassflowSecurityKeyAuthenticatePayload,
  PassflowSecurityKeyAuthenticateStartExtendedPayload,
  PassflowSecurityKeyAuthenticateStartPayload,
  PassflowSecurityKeyIdentifier,
  PassflowSecurityKeyRegisterPayload,
  PassflowSecurityKeyRegisterStartExtendedPayload,
  PassflowSecurityKeyRegisterStartPayload,
  PassflowSecurityKeySignInIdentifier,
  PassflowSendPasswordResetEmailPayload,
  PassflowSessionUser,
  PassflowSignInExtendedPayload,
  PassflowSignInPayload,
  PassflowSignUpPayload,
  PassflowSsoCompanyLogin,
  PassflowSsoLoginPage,
  PassflowSsoStartBody,
  PassflowSuccessResponse,
  PassflowValidatePayload,
  PassflowValidationResponse,
  PasswordlessApprovalInfo,
  UpgradeRefreshField,
} from './model';

/**
 * Request config for the calls that end a sign-in.
 *
 * They go with credentials so the browser sends the trusted-device cookie
 * (`passflow_trusted_device_<appID>`) the server reads to skip the second
 * factor, and so a cross-origin response can set it and a cookie app's session cookies. Only the per-request
 * flag: the Authorization and CSRF handling stay as the interceptor has them.
 */
const SIGN_IN_REQUEST_CONFIG: AxiosRequestConfig = { withCredentials: true };

/** For the calls that must reach a cookie app's cookies whatever delivery mode is stored: refresh and sign-out. */
const COOKIE_SESSION_REQUEST_CONFIG: AxiosRequestConfig = { withCredentials: true, headers: { [CSRF_HEADER_KEY]: '1' } };

/** One status poll may take this long, so a stalled request cannot hold up the next one. */
const PASSWORDLESS_STATUS_TIMEOUT_MS = 15000;

const SIGN_IN_FAILED_MESSAGE = 'Sign-in failed. Start again.';
const TRY_AGAIN_LATER_MESSAGE = 'Something went wrong. Try again later.';

/**
 * The plain error of a failed call whose body holds a secret. The rejections the axios client
 * passes on raw (a POST 429, a cancel, a timeout) hold that body in `config.data`, so only the
 * fields the server wrote and its `Retry-After` are read here: never axios `config`, `request` or the
 * original error.
 * A network failure already arrives as a `PassflowError` whose cause carries no config.
 */
const toPlainError = (error: unknown, path: PassflowEndpointPaths, id: string, message: string): PassflowError => {
  // A generic `error.http.*` error carries no server error: the call's own id and message say more, its status stays.
  if (error instanceof PassflowError && !error.id.startsWith('error.http.')) return error;
  const response = (error as { response?: AxiosResponse<Partial<PassflowResponseError> | undefined> } | undefined)?.response;
  const body = response?.data?.error;
  const plain = new PassflowError({
    id: typeof body?.id === 'string' ? body.id : id,
    message: typeof body?.message === 'string' ? body.message : message,
    status: typeof body?.status === 'number' ? body.status : error instanceof PassflowError ? error.status : 0,
    location: path,
    time: new Date().toISOString(),
    connection_id: body?.connection_id,
  });
  const retryAfter = retryAfterSeconds(response);
  if (retryAfter !== undefined) plain.retryAfter = retryAfter;
  return plain;
};

/**
 * The config of one sign-in call: `base`, the anti-bot mark when the call is covered, and the
 * agent-tool header when the caller asked for it. With neither, it is `base` itself, so an
 * uncovered call and a call without options send exactly what they sent before.
 */
const callConfig = (
  base: AxiosRequestConfig | undefined,
  operation: AntiBotOperation | undefined,
  identifier: string | undefined,
  options?: PassflowAuthOptions,
): AxiosRequestConfig | undefined => {
  if (!operation && !options?.agentTool) return base;
  return {
    ...base,
    ...(operation ? withAntiBot(operation, identifier) : {}),
    ...(options?.agentTool ? { headers: { ...base?.headers, [AGENT_TOOL_HEADER_KEY]: '1' } } : {}),
  };
};

/** `config` with the device-proof header added; `config` itself when there is no proof. */
const withDeviceProof = <C extends AxiosRequestConfig | undefined>(
  config: C,
  proof: string | undefined,
): C | AxiosRequestConfig =>
  proof ? { ...config, headers: { ...config?.headers, [DEVICE_PROOF_HEADER_KEY]: proof } } : config;

/** The identifier a security-key start sets the anti-bot difficulty by; none for a user-id sign-in. */
const identifierOf = (payload: PassflowSecurityKeyIdentifier | PassflowSecurityKeySignInIdentifier): string | undefined =>
  payload.email ?? payload.phone ?? payload.username;

/** What a refresh sends for device keys: credentials always, and the proof header when there is a proof. */
export type RefreshDeviceArg = { proof?: string };

export class AuthAPI {
  protected axiosClient: AxiosClient;

  constructor(config: PassflowConfig, storageManager?: StorageManager, deviceService?: DeviceService) {
    this.axiosClient = new AxiosClient(config, storageManager, deviceService);
  }

  setAppId(appId: string): void {
    this.axiosClient.setAppId(appId);
  }

  /** Installs (or clears) the handler that produces the anti-bot value of covered calls. */
  setAntiBotHandler(handler: AxiosAntiBotHandler | undefined): void {
    this.axiosClient.setAntiBotHandler(handler);
  }

  /** Installs (or clears) the handler that produces the provider-id headers of covered calls. */
  setRiskIdHandler(handler: AxiosRiskIdHandler | undefined): void {
    this.axiosClient.setRiskIdHandler(handler);
  }

  /**
   * A built-in anti-bot challenge for this app. `identifier` is used by the server for difficulty
   * only. Rejects only with a `PassflowError`.
   */
  async antiBotChallenge(payload: { identifier?: string }): Promise<AntiBotChallenge> {
    try {
      return await this.axiosClient.post<AntiBotChallenge, { identifier?: string }>(
        PassflowEndpointPaths.antiBotChallenge,
        payload,
      );
    } catch (error) {
      throw toPlainError(error, PassflowEndpointPaths.antiBotChallenge, 'error.anti_bot.challenge', TRY_AGAIN_LATER_MESSAGE);
    }
  }

  /**
   * A one-use challenge for an enrol or sign-in device proof, for this app or for `appId`. Rejects
   * only with a `PassflowError`.
   */
  async deviceChallenge(appId?: string): Promise<DeviceChallengeResponse> {
    try {
      return await this.axiosClient.post<DeviceChallengeResponse, undefined>(
        PassflowEndpointPaths.deviceChallenge,
        undefined,
        appId ? { headers: { [APP_ID_HEADER_KEY]: appId } } : undefined,
      );
    } catch (error) {
      throw toPlainError(error, PassflowEndpointPaths.deviceChallenge, 'error.device.challenge', TRY_AGAIN_LATER_MESSAGE);
    }
  }

  /** Who the hosted session's cookie belongs to. Rejects only with a `PassflowError`. */
  async sessionInfo(): Promise<HostedSessionInfoWire> {
    try {
      return await this.axiosClient.post<HostedSessionInfoWire, undefined>(PassflowEndpointPaths.hostedSessionInfo);
    } catch (error) {
      throw toPlainError(error, PassflowEndpointPaths.hostedSessionInfo, 'error.hosted_session.info', TRY_AGAIN_LATER_MESSAGE);
    }
  }

  /**
   * A built-in anti-bot challenge for the device verification page, for the app of `user_code`.
   * Same-origin only, with the page's CSRF token. Rejects only with a `PassflowError`.
   */
  async deviceAntiBotChallenge(
    payload: { user_code: string; identifier?: string },
    csrfToken: string,
  ): Promise<AntiBotChallenge> {
    try {
      return await this.axiosClient.post<AntiBotChallenge, { user_code: string; identifier?: string }>(
        PassflowEndpointPaths.deviceAntiBotChallenge,
        payload,
        { headers: { [CSRF_HEADER_KEY]: csrfToken } },
      );
    } catch (error) {
      throw toPlainError(
        error,
        PassflowEndpointPaths.deviceAntiBotChallenge,
        'error.anti_bot.challenge',
        TRY_AGAIN_LATER_MESSAGE,
      );
    }
  }

  /**
   * Starts a federated sign-in with a POST, which can carry the anti-bot and agent-tool headers,
   * and answers the provider's URL to navigate to. Sent with credentials, so the browser keeps the
   * challenge cookie the answer sets.
   */
  federatedStart(
    provider: string,
    body: PassflowFederatedStartBody,
    options?: PassflowAuthOptions,
  ): Promise<PassflowFederatedStartResponse> {
    return this.axiosClient.post<PassflowFederatedStartResponse, PassflowFederatedStartBody>(
      `${PassflowEndpointPaths.signInWithProvider}${provider}`,
      body,
      callConfig(SIGN_IN_REQUEST_CONFIG, 'federated.start', undefined, options),
    );
  }

  /**
   * Starts a native sign-in with the provider (the browser's own account picker) and answers the
   * nonce the ID token must carry. Anti-bot covered as a federated start, and sent with
   * credentials, so the browser keeps the binding cookie the hosted login's answer sets. `signal`
   * cancels the request.
   */
  federatedNativeStart(
    provider: string,
    body: PassflowFederatedNativeStartBody,
    options?: PassflowAuthOptions,
    signal?: AbortSignal,
  ): Promise<PassflowFederatedNativeStartResponse> {
    return this.axiosClient.post<PassflowFederatedNativeStartResponse, PassflowFederatedNativeStartBody>(
      `${PassflowEndpointPaths.federatedNativeStart}${provider}`,
      body,
      { ...callConfig(SIGN_IN_REQUEST_CONFIG, 'federated.start', undefined, options), ...(signal ? { signal } : {}) },
    );
  }

  /**
   * Completes a native sign-in with the provider's ID token. The body holds the token, so a
   * failure rejects with a plain `PassflowError`. `deviceProof`: a `use: "sign_in"` device proof,
   * sent as `X-Passflow-Device-Proof`.
   */
  async federatedNativeComplete(
    provider: string,
    body: PassflowFederatedNativeCompleteBody,
    options?: PassflowAuthOptions,
    deviceProof?: string,
  ): Promise<PassflowAuthorizationResponse> {
    try {
      return await this.axiosClient.post<PassflowAuthorizationResponse, PassflowFederatedNativeCompleteBody>(
        `${PassflowEndpointPaths.federatedNativeComplete}${provider}`,
        body,
        withDeviceProof(callConfig(SIGN_IN_REQUEST_CONFIG, undefined, undefined, options), deviceProof),
      );
    } catch (error) {
      throw toPlainError(
        error,
        PassflowEndpointPaths.federatedNativeComplete,
        'error.federated.native.complete',
        SIGN_IN_FAILED_MESSAGE,
      );
    }
  }

  /**
   * Whether the email belongs to a company with a login of its own. Not anti-bot covered. The body holds
   * the email, so a failure rejects with a plain `PassflowError`. A value this version does not know
   * reads as `possible`, and any answer without a connection as `none`.
   */
  async ssoCompanyLogin(email: string): Promise<PassflowSsoCompanyLogin> {
    try {
      const { company_login, connection_id } = await this.axiosClient.post<
        { company_login?: string; connection_id?: unknown },
        { email: string }
      >(PassflowEndpointPaths.ssoCompanyLogin, { email });
      if (company_login === 'none' || typeof connection_id !== 'string' || !connection_id) return { company_login: 'none' };
      return { company_login: company_login === 'required' ? 'required' : 'possible', connection_id };
    } catch (error) {
      throw toPlainError(error, PassflowEndpointPaths.ssoCompanyLogin, 'error.sso.company_login', TRY_AGAIN_LATER_MESSAGE);
    }
  }

  /** What a connection's own login page shows. Not anti-bot covered. */
  ssoLoginPage(connectionId: string): Promise<PassflowSsoLoginPage> {
    return this.axiosClient.get<PassflowSsoLoginPage>(PassflowEndpointPaths.ssoLoginPage, {
      params: { connection_id: connectionId },
    });
  }

  /**
   * Starts an SSO sign-in with a POST, which can carry the anti-bot and agent-tool headers, and
   * answers the address on the Passflow server to navigate to.
   */
  ssoStart(body: PassflowSsoStartBody, options?: PassflowAuthOptions): Promise<PassflowFederatedStartResponse> {
    return this.axiosClient.post<PassflowFederatedStartResponse, PassflowSsoStartBody>(
      PassflowEndpointPaths.ssoStart,
      body,
      callConfig(SIGN_IN_REQUEST_CONFIG, 'sso.start', undefined, options),
    );
  }

  /**
   * Refreshes the session, optionally committing an assurance upgrade.
   *
   * `upgrade` carries `{type, assertion}` — the proof the user just produced.
   * The server scores the new `acr` from the durable session record plus the
   * verified factor and rotates the tokens, so this one endpoint is both the
   * refresh and the elevation.
   *
   * When `upgrade` is present the request is MARKED as part of the upgrade
   * transaction. The server answers a wrong code, a spent challenge, a foreign
   * session and an exhausted budget with a bare 401 carrying no RFC 9470
   * vocabulary, which is indistinguishable from an expired session on the
   * response alone; the marker is what tells the response interceptor not to
   * invalidate the session over a mistyped digit.
   *
   * `device` is passed with `PassflowConfig.deviceKey` only: the request then goes with
   * credentials (so a browser that registered a DBSC session sends its cookie), and with the
   * device-proof header when `device.proof` is set.
   */
  refreshToken(
    refreshToken: string,
    scopes: string[],
    accessToken?: string,
    upgrade?: UpgradeRefreshField,
    device?: RefreshDeviceArg,
  ): Promise<PassflowAuthorizationResponse> {
    const payload = {
      access: accessToken,
      scopes,
      // Omitted entirely rather than sent as `null` when absent: the server
      // decodes non-strictly and an explicit null would be a value, not a gap.
      ...(upgrade ? { upgrade } : {}),
    };

    const config: AxiosRequestConfig = device
      ? {
          headers: {
            [AUTHORIZATION_HEADER_KEY]: `Bearer ${refreshToken}`,
            ...(device.proof ? { [DEVICE_PROOF_HEADER_KEY]: device.proof } : {}),
          },
          withCredentials: true,
        }
      : {
          headers: {
            [AUTHORIZATION_HEADER_KEY]: `Bearer ${refreshToken}`,
          },
        };

    return this.axiosClient.post<PassflowAuthorizationResponse, typeof payload>(
      PassflowEndpointPaths.refresh,
      payload,
      upgrade ? markUpgradeTransaction(config) : config,
    );
  }

  /** The refresh of a cookie app: the browser sends the refresh cookie. `upgrade` and `device` as in `refreshToken`. */
  refreshByCookie(upgrade?: UpgradeRefreshField, device?: RefreshDeviceArg): Promise<PassflowAuthorizationResponse> {
    const payload = upgrade ? { upgrade } : {};
    const config = withDeviceProof(COOKIE_SESSION_REQUEST_CONFIG, device?.proof);
    return this.axiosClient.post<PassflowAuthorizationResponse, typeof payload>(
      PassflowEndpointPaths.refresh,
      payload,
      upgrade ? markUpgradeTransaction(config) : config,
    );
  }

  /** `deviceProof`: a `use: "sign_in"` device proof, sent as `X-Passflow-Device-Proof`. */
  signIn(
    payload: PassflowSignInPayload,
    deviceId: string,
    os: OS,
    options?: PassflowAuthOptions,
    deviceProof?: string,
  ): Promise<PassflowAuthorizationResponse> {
    const defaultPayload: PassflowSignInExtendedPayload = {
      ...payload,
      device: deviceId,
      os,
    };
    return this.axiosClient.post<PassflowAuthorizationResponse, PassflowSignInExtendedPayload>(
      PassflowEndpointPaths.signin,
      defaultPayload,
      withDeviceProof(
        callConfig(SIGN_IN_REQUEST_CONFIG, 'sign-in', payload.email ?? payload.phone ?? payload.username, options),
        deviceProof,
      ),
    );
  }

  signUp(payload: PassflowSignUpPayload, options?: PassflowAuthOptions): Promise<PassflowAuthorizationResponse> {
    const { create_tenant, anonymous } = payload;
    const defaultPayload: PassflowSignUpPayload = {
      ...payload,
      create_tenant: create_tenant ?? false,
      anonymous: anonymous ?? false,
    };
    return this.axiosClient.post<PassflowAuthorizationResponse, PassflowSignUpPayload>(
      PassflowEndpointPaths.signup,
      defaultPayload,
      callConfig(
        SIGN_IN_REQUEST_CONFIG,
        'sign-up',
        payload.user.email ?? payload.user.phone_number ?? payload.user.username,
        options,
      ),
    );
  }

  /**
   * Redeems the code a PKCE sign-in answered with for the tokens it stands for.
   *
   * Every exchange goes through here, so this is the one place that keeps the code and the
   * verifier out of its errors: it rejects only with a `PassflowError`.
   */
  async pkceExchange(code: string, verifier: string, options?: PassflowAuthOptions): Promise<PassflowAuthorizationResponse> {
    try {
      return await this.axiosClient.post<PassflowAuthorizationResponse, { authz_code: string; verifier: string }>(
        PassflowEndpointPaths.pkceExchange,
        { authz_code: code, verifier },
        callConfig(SIGN_IN_REQUEST_CONFIG, undefined, undefined, options),
      );
    } catch (error) {
      throw toPlainError(error, PassflowEndpointPaths.pkceExchange, 'error.pkce.exchange', SIGN_IN_FAILED_MESSAGE);
    }
  }

  /** Rejects only with a `PassflowError`, because its body can hold the poll secret. */
  async passwordlessSignIn(
    payload: PassflowPasswordlessSignInPayload,
    deviceId: string,
    os: OS,
    options?: PassflowAuthOptions,
  ): Promise<PassflowPasswordlessResponse> {
    const { create_tenant } = payload;
    const defaultPayload: PassflowPasswordlessSignInExtendedPayload = {
      ...payload,
      create_tenant: create_tenant ?? false,
      device: deviceId,
      os,
    };
    try {
      return await this.axiosClient.post<PassflowPasswordlessResponse, PassflowPasswordlessSignInExtendedPayload>(
        PassflowEndpointPaths.passwordless,
        defaultPayload,
        callConfig(undefined, 'passwordless.start', payload.email ?? payload.phone, options),
      );
    } catch (error) {
      throw toPlainError(error, PassflowEndpointPaths.passwordless, 'error.passwordless.start', TRY_AGAIN_LATER_MESSAGE);
    }
  }

  /** Rejects only with a `PassflowError`, because its body holds the OTP. */
  async passwordlessSignInComplete(
    payload: PassflowPasswordlessSignInCompletePayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowValidationResponse> {
    try {
      return await this.axiosClient.post<PassflowValidationResponse, PassflowPasswordlessSignInCompletePayload>(
        PassflowEndpointPaths.passwordlessComplete,
        payload,
        callConfig(SIGN_IN_REQUEST_CONFIG, undefined, undefined, options),
      );
    } catch (error) {
      throw toPlainError(
        error,
        PassflowEndpointPaths.passwordlessComplete,
        'error.passwordless.complete',
        TRY_AGAIN_LATER_MESSAGE,
      );
    }
  }

  /**
   * Polls a magic-link sign-in waiting for approval from another device. Sent with credentials:
   * the trusted-device cookie is read when an approved row answers with its code. It rejects only
   * with a `PassflowError`, because its body holds the poll secret.
   */
  async passwordlessStatus(
    payload: PassflowPasswordlessStatusPayload,
    options?: { signal?: AbortSignal },
  ): Promise<PassflowPasswordlessStatusResponse> {
    try {
      return await this.axiosClient.post<PassflowPasswordlessStatusResponse, PassflowPasswordlessStatusPayload>(
        PassflowEndpointPaths.passwordlessStatus,
        payload,
        { ...SIGN_IN_REQUEST_CONFIG, timeout: PASSWORDLESS_STATUS_TIMEOUT_MS, signal: options?.signal },
      );
    } catch (error) {
      throw toPlainError(error, PassflowEndpointPaths.passwordlessStatus, 'error.passwordless.status', SIGN_IN_FAILED_MESSAGE);
    }
  }

  /** Asks the server whether this app may redirect to `url`, and for the address to use. */
  async checkRedirectUrl(url: string): Promise<string> {
    try {
      const answer = await this.axiosClient.post<{ redirect_url: string }, { redirect_url: string }>(
        PassflowEndpointPaths.redirectCheck,
        { redirect_url: url },
      );
      return answer.redirect_url;
    } catch (error) {
      throw toPlainError(error, PassflowEndpointPaths.redirectCheck, 'error.redirect.check', TRY_AGAIN_LATER_MESSAGE);
    }
  }

  /** Reads what the approving device shows. It changes nothing on the server. */
  async passwordlessApprovalInfo(payload: PassflowPasswordlessApprovalInfoPayload): Promise<PasswordlessApprovalInfo> {
    try {
      return await this.axiosClient.post<PasswordlessApprovalInfo, PassflowPasswordlessApprovalInfoPayload>(
        PassflowEndpointPaths.passwordlessApprovalInfo,
        payload,
      );
    } catch (error) {
      throw toPlainError(
        error,
        PassflowEndpointPaths.passwordlessApprovalInfo,
        'error.passwordless.approval',
        TRY_AGAIN_LATER_MESSAGE,
      );
    }
  }

  /**
   * Approves or denies a waiting sign-in from the device that opened the link. It rejects only with
   * a `PassflowError`, because its body holds the OTP and the match code.
   */
  async passwordlessApprovalDecide(
    payload: PassflowPasswordlessApprovalDecidePayload,
  ): Promise<PassflowPasswordlessApprovalDecideResponse> {
    try {
      return await this.axiosClient.post<PassflowPasswordlessApprovalDecideResponse, PassflowPasswordlessApprovalDecidePayload>(
        PassflowEndpointPaths.passwordlessApprovalDecide,
        payload,
      );
    } catch (error) {
      throw toPlainError(
        error,
        PassflowEndpointPaths.passwordlessApprovalDecide,
        'error.passwordless.approval',
        TRY_AGAIN_LATER_MESSAGE,
      );
    }
  }

  /**
   * Proves an emailed code for a sign-up, sign-in or password change that answered with
   * `email_verification_required`. Only `{challenge_id, otp}` is sent: the server reads the
   * device from the `X-Passflow-DeviceId` header. Sent with credentials, as every call that
   * ends a sign-in is.
   */
  validateEmailCode(payload: PassflowEmailCodePayload): Promise<PassflowAuthorizationResponse> {
    return this.axiosClient.post<PassflowAuthorizationResponse, PassflowEmailCodePayload>(
      PassflowEndpointPaths.passkeyValidate,
      { challenge_id: payload.challenge_id, otp: payload.otp },
      SIGN_IN_REQUEST_CONFIG,
    );
  }

  logOut(
    deviceId?: string,
    refreshToken?: string,
    isAdmin = false,
    postLogoutRedirectUri?: string,
  ): Promise<PassflowLogoutResponse> {
    const payload = !isAdmin
      ? {
          refresh_token: refreshToken,
          device: deviceId,
          ...(postLogoutRedirectUri ? { post_logout_redirect_uri: postLogoutRedirectUri } : {}),
        }
      : undefined;
    const endpoint = isAdmin ? PassflowAdminEndpointPaths.logout : PassflowEndpointPaths.logout;

    return this.axiosClient.post<PassflowLogoutResponse, typeof payload>(endpoint, payload);
  }

  /** Ends a cookie app's session and clears its cookies. The answer is empty unless a SAML provider has a session too. */
  cookieLogOut(postLogoutRedirectUri?: string): Promise<Partial<PassflowLogoutResponse> | undefined> {
    const payload = postLogoutRedirectUri ? { post_logout_redirect_uri: postLogoutRedirectUri } : {};
    return this.axiosClient.post<Partial<PassflowLogoutResponse> | undefined, typeof payload>(
      PassflowEndpointPaths.cookieLogout,
      payload,
      COOKIE_SESSION_REQUEST_CONFIG,
    );
  }

  /**
   * The logout of a page that is being left: one `fetch` with `keepalive`, which the browser finishes
   * after the page is gone. Nobody reads the answer. `cookies`: a cookie app's logout. An expired access
   * token cannot log out, so the refresh token is revoked instead, which an app with a secret cannot do
   * from a browser.
   */
  logOutOnLeave(session: { cookies: true } | { cookies: false; tokens?: Tokens; deviceId?: string }): void {
    const appId = this.axiosClient.appId;
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      ...(appId ? { [APP_ID_HEADER_KEY]: appId } : {}),
    };
    if (session.cookies) {
      this.sendOnLeave(PassflowEndpointPaths.cookieLogout, {
        credentials: 'include',
        headers: { ...headers, [CSRF_HEADER_KEY]: '1' },
        body: '{}',
      });
      return;
    }
    const { access_token, refresh_token } = session.tokens ?? {};
    if (!access_token) return;
    if (appId && refresh_token && hasExpired(access_token, 0)) {
      // A form without headers of its own needs no CORS preflight.
      const body = new URLSearchParams({ client_id: appId, token: refresh_token, token_type_hint: 'refresh_token' });
      this.sendOnLeave(PassflowEndpointPaths.revoke, { credentials: 'omit', body });
      return;
    }
    this.sendOnLeave(appId ? PassflowEndpointPaths.logout : PassflowAdminEndpointPaths.logout, {
      headers: { ...headers, [AUTHORIZATION_HEADER_KEY]: `Bearer ${access_token}` },
      ...(appId ? { body: JSON.stringify({ refresh_token, device: session.deviceId }) } : {}),
    });
  }

  private sendOnLeave(path: string, init: RequestInit): void {
    const url = `${this.axiosClient.url.replace(/\/+$/, '')}${path}`;
    fetch(url, { method: 'POST', keepalive: true, ...init }).catch(() => undefined);
  }

  /** Reads the signed-in user. An invalid session rejects. */
  validateSession(): Promise<PassflowSessionUser> {
    return this.axiosClient.get<PassflowSessionUser>(PassflowEndpointPaths.validateSession);
  }

  sendPasswordResetEmail(
    payload: PassflowSendPasswordResetEmailPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowSuccessResponse> {
    return this.axiosClient.post<PassflowSuccessResponse, typeof payload>(
      PassflowEndpointPaths.sendPasswordResetEmail,
      payload,
      callConfig(undefined, 'password-reset.send', payload.email ?? payload.phone ?? payload.username, options),
    );
  }

  resetPassword(
    newPassword: string,
    scopes: string[],
    resetToken?: string,
    codeChallenge?: string,
  ): Promise<PassflowAuthorizationResponse> {
    const payload = {
      password: newPassword,
      scopes,
      ...(codeChallenge ? { code_challenge: codeChallenge } : {}),
    };

    return this.axiosClient.post<PassflowAuthorizationResponse, typeof payload>(PassflowEndpointPaths.resetPassword, payload, {
      ...SIGN_IN_REQUEST_CONFIG,
      headers: {
        [AUTHORIZATION_HEADER_KEY]: `Bearer ${resetToken}`,
        [APP_ID_HEADER_KEY]: undefined,
      },
    });
  }

  passkeyRegisterStart(
    payload: PassflowPasskeyRegisterStartPayload,
    deviceId: string,
    os: OS,
    isAdmin = false,
    options?: PassflowAuthOptions,
  ): Promise<PassflowPasskeyStart> {
    const { create_tenant } = payload;
    const defaultPayload: PassflowPasskeyRegisterStartExtendedPayload = {
      ...payload,
      create_tenant: create_tenant ?? false,
      device: deviceId,
      os,
    };

    const endpoint = isAdmin ? PassflowAdminEndpointPaths.passkeyRegisterStart : PassflowEndpointPaths.passkeyRegisterStart;

    // The admin routes are not covered by the anti-bot check.
    return this.axiosClient.post<PassflowPasskeyStart, PassflowPasskeyRegisterStartExtendedPayload>(
      endpoint,
      defaultPayload,
      callConfig(undefined, isAdmin ? undefined : 'passkey.register', payload.email ?? payload.passkey_username, options),
    );
  }

  passkeyRegisterComplete(
    passkeyData: RegistrationResponseJSON,
    deviceId: string,
    challengeId: string,
    isAdmin = false,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    const payload: PassflowPasskeyRegisterPayload = {
      challenge_id: challengeId,
      device: deviceId,
      passkey_data: passkeyData,
    };

    const endpoint = isAdmin
      ? PassflowAdminEndpointPaths.passkeyRegisterComplete
      : PassflowEndpointPaths.passkeyRegisterComplete;

    return this.axiosClient.post<PassflowAuthorizationResponse, PassflowPasskeyRegisterPayload>(
      endpoint,
      payload,
      callConfig(SIGN_IN_REQUEST_CONFIG, undefined, undefined, options),
    );
  }

  passkeyAuthenticateStart(
    payload: PassflowPasskeyAuthenticateStartPayload,
    deviceId: string,
    os: OS,
    isAdmin = false,
    options?: PassflowAuthOptions,
  ): Promise<PassflowPasskeyStart> {
    const defaultPayload: PassflowPasskeyAuthenticateStartExtendedPayload = {
      ...payload,
      user_id: payload.user_id ?? '',
      device: deviceId,
      os,
    };

    const endpoint = isAdmin
      ? PassflowAdminEndpointPaths.passkeyAuthenticateStart
      : PassflowEndpointPaths.passkeyAuthenticateStart;

    return this.axiosClient.post<PassflowPasskeyStart, PassflowPasskeyAuthenticateStartExtendedPayload>(
      endpoint,
      defaultPayload,
      callConfig(undefined, isAdmin ? undefined : 'passkey.authenticate', undefined, options),
    );
  }

  /** `deviceProof`: a `use: "sign_in"` device proof, sent as `X-Passflow-Device-Proof`. */
  passkeyAuthenticateComplete(
    passkeyData: AuthenticationResponseJSON,
    deviceId: string,
    challengeId: string,
    isAdmin = false,
    options?: PassflowAuthOptions,
    deviceProof?: string,
  ): Promise<PassflowAuthorizationResponse> {
    const payload: PassflowPasskeyAuthenticatePayload = {
      challenge_id: challengeId,
      device: deviceId,
      passkey_data: passkeyData,
    };

    const endpoint = isAdmin
      ? PassflowAdminEndpointPaths.passkeyAuthenticateComplete
      : PassflowEndpointPaths.passkeyAuthenticateComplete;

    return this.axiosClient.post<PassflowAuthorizationResponse, PassflowPasskeyAuthenticatePayload>(
      endpoint,
      payload,
      withDeviceProof(callConfig(SIGN_IN_REQUEST_CONFIG, undefined, undefined, options), deviceProof),
    );
  }

  securityKeyRegisterStart(
    payload: PassflowSecurityKeyRegisterStartPayload,
    deviceId: string,
    os: OS,
    options?: PassflowAuthOptions,
  ): Promise<PassflowPasskeyStart> {
    const { create_tenant } = payload;
    const defaultPayload: PassflowSecurityKeyRegisterStartExtendedPayload = {
      ...payload,
      create_tenant: create_tenant ?? false,
      device: deviceId,
      os,
    };

    return this.axiosClient.post<PassflowPasskeyStart, PassflowSecurityKeyRegisterStartExtendedPayload>(
      PassflowEndpointPaths.securityKeyRegisterStart,
      defaultPayload,
      callConfig(undefined, 'security-key.register', identifierOf(payload), options),
    );
  }

  securityKeyRegisterComplete(
    webauthnData: RegistrationResponseJSON,
    deviceId: string,
    challengeId: string,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    const payload: PassflowSecurityKeyRegisterPayload = {
      challenge_id: challengeId,
      device: deviceId,
      webauthn_data: webauthnData,
    };

    return this.axiosClient.post<PassflowAuthorizationResponse, PassflowSecurityKeyRegisterPayload>(
      PassflowEndpointPaths.securityKeyRegisterComplete,
      payload,
      callConfig(SIGN_IN_REQUEST_CONFIG, undefined, undefined, options),
    );
  }

  securityKeyAuthenticateStart(
    payload: PassflowSecurityKeyAuthenticateStartPayload,
    deviceId: string,
    os: OS,
    options?: PassflowAuthOptions,
  ): Promise<PassflowPasskeyStart> {
    const defaultPayload: PassflowSecurityKeyAuthenticateStartExtendedPayload = {
      ...payload,
      device: deviceId,
      os,
    };

    return this.axiosClient.post<PassflowPasskeyStart, PassflowSecurityKeyAuthenticateStartExtendedPayload>(
      PassflowEndpointPaths.securityKeyAuthenticateStart,
      defaultPayload,
      callConfig(undefined, 'security-key.authenticate', identifierOf(payload), options),
    );
  }

  /** `deviceProof`: a `use: "sign_in"` device proof, sent as `X-Passflow-Device-Proof`. */
  securityKeyAuthenticateComplete(
    webauthnData: AuthenticationResponseJSON,
    deviceId: string,
    challengeId: string,
    options?: PassflowAuthOptions,
    deviceProof?: string,
  ): Promise<PassflowAuthorizationResponse> {
    const payload: PassflowSecurityKeyAuthenticatePayload = {
      challenge_id: challengeId,
      device: deviceId,
      webauthn_data: webauthnData,
    };

    return this.axiosClient.post<PassflowAuthorizationResponse, PassflowSecurityKeyAuthenticatePayload>(
      PassflowEndpointPaths.securityKeyAuthenticateComplete,
      payload,
      withDeviceProof(callConfig(SIGN_IN_REQUEST_CONFIG, undefined, undefined, options), deviceProof),
    );
  }

  passkeyValidate(
    otp: string,
    deviceId: string,
    challengeId: string,
    isAdmin = false,
    appId?: string,
  ): Promise<PassflowValidationResponse> {
    const payload: PassflowValidatePayload = {
      otp,
      device: deviceId,
      challenge_id: challengeId,
    };

    let endpoint: PassflowEndpointPaths.passkeyValidate | PassflowAdminEndpointPaths.passkeyValidate =
      PassflowEndpointPaths.passkeyValidate;
    if (!appId && isAdmin) {
      endpoint = PassflowAdminEndpointPaths.passkeyValidate;
    }

    const headers = appId ? { [APP_ID_HEADER_KEY]: appId } : {};

    return this.axiosClient.post<PassflowValidationResponse, PassflowValidatePayload>(endpoint, payload, { headers });
  }
}
