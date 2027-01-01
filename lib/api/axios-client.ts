import axios, {
  AxiosError,
  AxiosHeaders,
  AxiosInstance,
  AxiosRequestConfig,
  AxiosResponse,
  InternalAxiosRequestConfig,
} from 'axios';
import type { AntiBotHeader } from '../anti-bot/anti-bot';
import { type AntiBotMark, readAntiBotMark, withoutAntiBotMark } from '../anti-bot/markers';
import type { AntiBotOperation } from '../anti-bot/types';
import {
  ANTI_BOT_HEADER_KEY,
  APP_ID_HEADER_KEY,
  AUTHORIZATION_HEADER_KEY,
  CSRF_HEADER_KEY,
  DEVICE_ID_HEADER_KEY,
  DEVICE_TYPE_HEADER_KEY,
  PASSFLOW_CLOUD_URL,
  TOKEN_EXPIRY_BUFFER_SECONDS,
} from '../constants';

import { DeviceService } from '../device';
import { addHostedHeaders } from '../hosted-session/requests';
import { HOSTED_SESSION_UNEXPECTED_TOKENS_ERROR_ID, type HostedSessionCore } from '../hosted-session/types';
import type { PlatformAdapter } from '../platform';
import { webAdapter } from '../platform';
import { BLOCKED_REFRESH_TOKEN_ID, engineErrorId, ORIGIN_NOT_ALLOWED_ID, readRetryAfterHeader } from '../refresh/classify';
import { tokensSubject } from '../refresh/fence';
import { StorageManager } from '../storage';
import { isTokenExpired, parseToken, TokenService } from '../token';
import { isOpaqueMode, TokenDeliveryManager, TokenDeliveryMode } from '../token/delivery-manager';
import type { Tokens } from '../types';
import type { UpgradeChallenge } from '../upgrade/challenge';
import { parseUpgradeChallenge } from '../upgrade/challenge';
import { UpgradeErrorIds } from '../upgrade/errors';
import { hasUpgradeTransactionMarker, markSentBy, sentByOf } from '../upgrade/markers';

import {
  ADDRESS_CHANGE_PROOF_REQUIRED_ERROR_ID,
  ANTI_BOT_FAILED_ERROR_ID,
  ANTI_BOT_REQUIRED_ERROR_ID,
  type AntiBotProviderName,
  type AntiBotSettings,
  BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID,
  PASSWORD_CHANGE_REQUIRED_ERROR_ID,
  PassflowAddressChangeProofRequiredError,
  PassflowAntiBotChallengeError,
  PassflowBankLockStepUpRequiredError,
  PassflowConfig,
  PassflowEndpointPaths,
  PassflowError,
  PassflowPasswordChangeRequiredError,
  PassflowRecoveryCodesStepUpRequiredError,
  PassflowResponseError,
  PassflowSendLimitError,
  PassflowSendRefusedError,
  PassflowSmsQuotaExceededError,
  RECOVERY_CODES_STEP_UP_REQUIRED_ERROR_ID,
  RequestMethod,
  RequestOptions,
  resolveUpgradeDomain,
  SERVICE_UNAVAILABLE_ERROR_ID,
  SERVICE_UNAVAILABLE_MESSAGE,
  TWO_FACTOR_SEND_LIMIT_ERROR_ID,
  TWO_FACTOR_SMS_QUOTA_EXCEEDED_ERROR_ID,
  type TwoFactorMethod,
  type TwoFactorSendRefusalChallenge,
  type UpgradeDomain,
} from './model';

export enum HttpStatuses {
  badRequest = 400,
  unauthorized = 401,
  forbidden = 403,
  tooManyRequests = 429,
  internalServerError = 500,
  success = 200,
  created = 201,
}

// Rate limiting retry configuration
const MAX_RETRIES = 3;
const INITIAL_RETRY_DELAY_MS = 1000;

/**
 * Reports whether a response is an RFC 9470 step-up challenge rather than a
 * plain authentication failure. Adapts the axios response shape onto the
 * transport-agnostic parser in `../upgrade/challenge`.
 */
const axiosHeaderReader =
  (response: AxiosResponse) =>
  (name: string): string | undefined => {
    const value = response.headers?.[name] ?? response.headers?.[name.toLowerCase()];
    return Array.isArray(value) ? value.join(', ') : (value as string | undefined);
  };

const readUpgradeChallengeFrom = (response: AxiosResponse): UpgradeChallenge | undefined =>
  parseUpgradeChallenge(response.status, axiosHeaderReader(response), response.data);

const isUpgradeChallengeResponse = (response: AxiosResponse): boolean => readUpgradeChallengeFrom(response) !== undefined;

/**
 * Handles a challenge the Passflow instance itself received, resolving with a
 * replayed response once the session has been elevated.
 *
 * Consulted INSIDE the existing error interceptor rather than registered as a
 * later one: axios runs response interceptors FIFO and the handler below
 * converts the `AxiosError` into a `PassflowError`, which has no headers and no
 * config, so anything registered afterwards is structurally too late.
 */
export type AxiosUpgradeHandler = (error: AxiosError, challenge: UpgradeChallenge) => Promise<AxiosResponse>;

/**
 * The pre-request refresh. Installed by `Passflow` on every client it owns; it asks the
 * instance's refresh controller, which coordinates with the other tabs and owns retries, strikes
 * and the session end. Resolves with the tokens to send (`undefined` once the session ended).
 *
 * `allowStale` is true when the access token is inside the 30 s window but not yet expired: during
 * a pending retry the controller then resolves at once and the call goes out with the current
 * bearer instead of waiting for the retry.
 *
 * In cookie and BFF mode the same handler runs after a 401 instead, with `allowStale` false. In JSON
 * mode it also runs after a 401 with one of `SESSION_REFUSED_IDS`, with `allowStale` false.
 */
export type AxiosRefreshHandler = (request: { trigger: 'pre-request'; allowStale: boolean }) => Promise<Tokens | undefined>;

/**
 * Produces the `X-Passflow-Anti-Bot` value of a covered request. Installed by `Passflow` on its
 * auth client. Resolves `undefined` when the app is not `human_only`: the request then goes out
 * without the header, as it always has.
 */
export type AxiosAntiBotHandler = (mark: AntiBotMark) => Promise<AntiBotHeader | undefined>;

/**
 * Produces the provider-id headers of a covered request (`X-Passflow-Fingerprint-Event`,
 * `X-Passflow-Stytch-Telemetry`, `X-Passflow-Castle-Token`). Installed by `Passflow` on its auth client. Resolves `{}` for
 * any request whose answer the risk providers do not judge.
 */
export type AxiosRiskIdHandler = (operation: AntiBotOperation) => Promise<Record<string, string>>;

/** The HTTP status behind a rejection: `PassflowError.status` is the one the body names, or 500 when it names none. */
const httpStatuses = new WeakMap<object, number | undefined>();

/** The first record stays: a request sent again rejects with the second answer's error, which passes here twice. */
const recordHttpStatus = (error: unknown, status: number | undefined): void => {
  if (typeof error === 'object' && error !== null && !httpStatuses.has(error)) httpStatuses.set(error, status);
};

/** The HTTP status of the answer an API call rejected for, or `undefined` when there was no answer. */
export const httpStatusOf = (error: unknown): number | undefined =>
  httpStatuses.has(error as object) ? httpStatuses.get(error as object) : (error as { status?: number } | undefined)?.status;

/** The id of a Passflow error body, if the answer has one. */
const responseErrorId = (e: AxiosError): string | undefined => {
  const error = (e.response?.data as { error?: { id?: unknown } } | undefined)?.error;
  return typeof error?.id === 'string' ? error.id : undefined;
};

/**
 * The check a 403 `anti_bot.required` or `anti_bot.failed` names in its `anti_bot`: the server's
 * attack protection asks this request to pass it. `undefined` for any other answer, including the
 * plain `human_only` refusal, which names no check.
 */
const forcedAntiBot = (e: AxiosError): AntiBotSettings | undefined => {
  if (e.response?.status !== HttpStatuses.forbidden) return undefined;
  const id = responseErrorId(e);
  if (id !== ANTI_BOT_REQUIRED_ERROR_ID && id !== ANTI_BOT_FAILED_ERROR_ID) return undefined;
  const check = (e.response.data as { anti_bot?: { provider?: unknown; site_key?: unknown } } | undefined)?.anti_bot;
  if (typeof check?.provider !== 'string' || check.provider === '') return undefined;
  return {
    provider: check.provider as AntiBotProviderName,
    ...(typeof check.site_key === 'string' && check.site_key ? { site_key: check.site_key } : {}),
  };
};

/**
 * The request got no answer: offline, DNS, or a gateway answer the browser blocked because it had
 * no CORS headers. Both axios adapters report it as `ERR_NETWORK`, or with no code and the fetch
 * `TypeError` as the cause. Cancels and timeouts carry their own codes and do not match.
 */
const isNetworkFailure = (e: unknown): boolean =>
  axios.isAxiosError(e) && !e.response && (e.code === AxiosError.ERR_NETWORK || (!e.code && e.cause instanceof TypeError));

/**
 * The browser cancelled the request, as Firefox does with open requests when the page is left. axios gives a
 * timeout the same code by default, so only the message tells the two apart.
 */
export const isCancelledByBrowser = (e: unknown): boolean =>
  axios.isAxiosError(e) && e.code === AxiosError.ECONNABORTED && e.message === 'Request aborted';

/** Statuses the API gateway answers with itself when the service behind it is down or too slow. */
const GATEWAY_STATUSES = [502, 503, 504];

const hasPassflowError = (data: unknown): boolean =>
  typeof data === 'object' &&
  data !== null &&
  typeof (data as { error?: unknown }).error === 'object' &&
  (data as { error?: unknown }).error !== null;

const serviceUnavailable = (e: AxiosError, status: number): PassflowError => {
  // A copy without config, request or response: the original holds the request body and headers.
  const cause = new AxiosError(e.message, e.code);
  if (e.cause instanceof TypeError) cause.cause = e.cause;
  const error = new PassflowError(
    {
      id: SERVICE_UNAVAILABLE_ERROR_ID,
      message: SERVICE_UNAVAILABLE_MESSAGE,
      status,
      location: e.config?.url ?? 'unknown',
      time: new Date().toISOString(),
    },
    { cause },
  );
  return withRetryAfter(error, e.response);
};

/** Paths whose last segment is a credential, with the placeholder that stands for it in an error. */
const CREDENTIAL_PATHS: ReadonlyArray<readonly [RegExp, string]> = [
  [/(\/auth\/2fa-setup\/)[^/?#]+/g, '$1:token'],
  [/(\/cli\/auth\/status\/)[^/?#]+/g, '$1:sessionId'],
];

/** `url` with every credential path segment replaced by its placeholder. */
export const withoutPathCredentials = (url: string): string =>
  CREDENTIAL_PATHS.reduce((result, [pattern, placeholder]) => result.replace(pattern, placeholder), url);

/**
 * An error as the SDK passes it on. An `AxiosError`'s `config` (also on `response`) is a copy without
 * the request body and headers, and the request objects are gone; the anti-bot mark is left out
 * with them. The url, method, the SDK's other config keys, the status and the answer stay. A
 * credential in the url, in the `AxiosError`'s config
 * or in a `PassflowError`'s `location`, is replaced by a placeholder. The request's own config object
 * is not changed, so a retry or a replay still sends the whole request. Anything else is returned as
 * it is.
 */
export const withoutRequestData = (error: unknown): unknown => {
  if (error instanceof PassflowError) {
    error.location = withoutPathCredentials(error.location);
    return error;
  }
  if (!axios.isAxiosError(error)) return error;
  if (error.config) {
    const { data: _data, headers: _headers, url, ...rest } = withoutAntiBotMark(error.config);
    const config = {
      ...rest,
      ...(url === undefined ? {} : { url: withoutPathCredentials(url) }),
      headers: new AxiosHeaders(),
    } as InternalAxiosRequestConfig;
    error.config = config;
    if (error.response) error.response.config = config;
  }
  error.request = undefined;
  if (error.response) error.response.request = undefined;
  return error;
};

/** `/auth/refresh` (also under a prefix such as `/admin`). */
const isRefreshEndpoint = (url?: string): boolean => url?.includes(PassflowEndpointPaths.refresh) ?? false;

/** The hosted sign-in session's cookie-only endpoints. The stored token session never takes part. */
const isHostedSessionEndpoint = (url?: string): boolean => url?.includes('/auth/session/') ?? false;

/** The read of the hosted session, which judges its own 401. */
const isHostedSessionInfo = (url?: string): boolean => url?.includes(PassflowEndpointPaths.hostedSessionInfo) ?? false;

/** Whether an answer holds a token, which no answer to the hosted login page does. */
const hasToken = (data: unknown): boolean => {
  if (typeof data !== 'object' || data === null) return false;
  const { access_token, refresh_token, id_token } = data as Tokens;
  return Boolean(access_token || refresh_token || id_token);
};

/** The app API's bank-lock routes. */
const isBankLockEndpoint = (url?: string): boolean => url?.includes('/user/bank-lock/') ?? false;

/** Any logout endpoint: it revokes the session, so it never refreshes one first. */
const isLogoutEndpoint = (url?: string): boolean => url?.includes('logout') ?? false;

/** The refusal of a signed-in call in a cookie or BFF tab whose session has ended: the server's answer to a call without a session. */
export const sessionEndedError = (url = 'unknown'): PassflowError =>
  new PassflowError({
    id: UpgradeErrorIds.tokenInvalid,
    message: 'The session has ended in this tab. Sign in again.',
    status: HttpStatuses.unauthorized,
    location: withoutPathCredentials(url),
    time: new Date().toISOString(),
  });

/** Config key marking a request that authenticates with the bearer it carries. Never sent on the wire. */
const OWN_BEARER_MARKER = '__passflowOwnBearer';

/** The 401s that say the server no longer accepts this user's token (its check of the current access). */
const SESSION_REFUSED_IDS: readonly string[] = [
  BLOCKED_REFRESH_TOKEN_ID,
  UpgradeErrorIds.tokenAccessEnded,
  UpgradeErrorIds.grantPredatesCredentialReset,
  UpgradeErrorIds.userNotFound,
  'error.api.user.blocked',
  'error.device.is.detached',
];

/** Config key marking a request already refreshed for after a 401. Never sent on the wire. */
const REFRESHED_AFTER_401_MARKER = '__passflowRefreshedAfter401';

const hasOwnBearer = (config: unknown): boolean =>
  typeof config === 'object' && config !== null && (config as Record<string, unknown>)[OWN_BEARER_MARKER] === true;

/**
 * Request config for a call that is not made with the stored session and carries no bearer, or sets
 * its own: as with `withOwnBearer`, a 401 here does not mark the stored session invalid.
 */
export const withoutStoredSession = (): AxiosRequestConfig => ({ [OWN_BEARER_MARKER]: true }) as AxiosRequestConfig;

/**
 * Request config for a call made with a short-lived credential that is not the stored session: a
 * `tfa_token` or a setup link's session token. Whatever session is stored stays out of it: its
 * bearer is not sent, it is not refreshed first, and a 401 here does not mark it invalid.
 */
export const withOwnBearer = (token?: string): AxiosRequestConfig =>
  token ? { headers: { [AUTHORIZATION_HEADER_KEY]: `Bearer ${token}` }, ...withoutStoredSession() } : {};

/** Config key marking a request whose 2FA send refusals reject as typed errors. Never sent on the wire. */
const SEND_REFUSAL_MARKER = '__passflowSendRefusal';

/** The marker's value on a login-code send (challenge, alternative). */
const LOGIN_SEND = 'login';

const sendRefusalMarker = (config: unknown): unknown =>
  typeof config === 'object' && config !== null ? (config as Record<string, unknown>)[SEND_REFUSAL_MARKER] : undefined;

/**
 * Request config for a call that sends the user a code: its 429 `error.2fa.sms.quota.exceeded` and
 * `error.2fa.rate_limit_exceeded` reject as `PassflowSmsQuotaExceededError` and
 * `PassflowSendLimitError`. Any other 429 rejects as it does without the marker.
 */
export const withSendRefusals = (config: AxiosRequestConfig = {}): AxiosRequestConfig =>
  ({ ...config, [SEND_REFUSAL_MARKER]: true }) as AxiosRequestConfig;

/**
 * `withSendRefusals` for a login-code send: on top, any error answer whose body carries a
 * `challenge_id` rejects typed, whatever its status: those two ids with their own class, every other
 * id as `PassflowSendRefusedError`.
 */
export const withLoginSendRefusals = (config: AxiosRequestConfig = {}): AxiosRequestConfig =>
  ({ ...config, [SEND_REFUSAL_MARKER]: LOGIN_SEND }) as AxiosRequestConfig;

/** Seconds from a `Retry-After` header: delta-seconds, or an HTTP date (it has letters) from now, never below 0. */
export const retryAfterSeconds = (response: { headers?: unknown } | undefined): number | undefined => {
  const header = readRetryAfterHeader(response?.headers);
  if (typeof header !== 'string') return undefined;
  const value = header.trim();
  if (/^\d+$/.test(value)) return Number.parseInt(value, 10);
  if (!/[a-z]/i.test(value)) return undefined;
  const date = Date.parse(value);
  return Number.isNaN(date) ? undefined : Math.max(0, Math.ceil((date - Date.now()) / 1000));
};

/** `error` with the answer's `Retry-After` as `retryAfter`; without a usable one the property stays absent. */
export const withRetryAfter = (error: PassflowError, response: { headers?: unknown } | undefined): PassflowError => {
  const retryAfter = retryAfterSeconds(response);
  if (retryAfter !== undefined) error.retryAfter = retryAfter;
  return error;
};

/**
 * The plain error of a failed call whose body holds a secret. The rejections the axios client
 * passes on raw (a POST 429, a cancel, a timeout) hold that body in `config.data`, so only the
 * fields the server wrote and its `Retry-After` are read here: never axios `config`, `request` or the
 * original error.
 * A network failure already arrives as a `PassflowError` whose cause carries no config.
 */
export const toPlainError = (error: unknown, path: PassflowEndpointPaths, id: string, message: string): PassflowError => {
  // A generic `error.http.*` error carries no server error: the call's own id and message say more, its status stays.
  if (error instanceof PassflowError && !error.id.startsWith('error.http.')) return error;
  const response = (error as { response?: AxiosResponse<Partial<PassflowResponseError> | undefined> } | undefined)?.response;
  const body = response?.data?.error;
  const plain = new PassflowError({
    id: typeof body?.id === 'string' ? body.id : id,
    message: typeof body?.message === 'string' ? body.message : message,
    status:
      typeof body?.status === 'number' ? body.status : error instanceof PassflowError ? error.status : (response?.status ?? 0),
    location: path,
    time: new Date().toISOString(),
    connection_id: body?.connection_id,
  });
  const retryAfter = retryAfterSeconds(response);
  if (retryAfter !== undefined) plain.retryAfter = retryAfter;
  return plain;
};

/** The challenge beside a refused login-code send, or undefined when the body has no `challenge_id`. */
const refusalChallenge = (body: Record<string, unknown>): TwoFactorSendRefusalChallenge | undefined => {
  const { challenge_id, suggested_method, alternative_methods } = body;
  if (typeof challenge_id !== 'string' || challenge_id === '') return undefined;
  const challenge: TwoFactorSendRefusalChallenge = { challenge_id };
  if (typeof suggested_method === 'string') challenge.suggested_method = suggested_method as TwoFactorMethod;
  if (Array.isArray(alternative_methods)) {
    challenge.alternative_methods = alternative_methods.filter((m): m is TwoFactorMethod => typeof m === 'string');
  }
  return challenge;
};

/**
 * The typed error for a refused code send: a 429 with one of the two known ids, or, on a login-code
 * send, any status with a `challenge_id` in the body. Undefined for anything else.
 */
const sendRefusal = (e: AxiosError, loginSend: boolean): PassflowError | undefined => {
  const data = e.response?.data;
  if (!hasPassflowError(data)) return undefined;
  const { error } = data as PassflowResponseError;
  const challenge = refusalChallenge(data as Record<string, unknown>);
  if (!(loginSend && challenge) && e.response?.status !== HttpStatuses.tooManyRequests) return undefined;
  switch (error.id) {
    case TWO_FACTOR_SMS_QUOTA_EXCEEDED_ERROR_ID:
      return new PassflowSmsQuotaExceededError(error, { challenge });
    case TWO_FACTOR_SEND_LIMIT_ERROR_ID:
      return new PassflowSendLimitError(error, retryAfterSeconds(e.response), { challenge });
    default:
      return loginSend && challenge ? new PassflowSendRefusedError(error, challenge) : undefined;
  }
};

/**
 * The challenge of a recovery-code 403 whose `WWW-Authenticate` header cannot be read (a
 * cross-origin answer that does not expose it): the error id alone says the route needs level 2.
 */
const LEVEL_2_CHALLENGE: UpgradeChallenge = { acrValues: '2', requiredLevel: 2, status: HttpStatuses.forbidden };

/** The challenge of a bank-lock key add's 403 when its header cannot be read: level 2 within the last 10 minutes. */
const BANK_LOCK_KEY_CHALLENGE: UpgradeChallenge = { ...LEVEL_2_CHALLENGE, maxAge: 600 };

/** The challenge of a bank-lock 401 without a body when its header cannot be read: the route needs level 2. */
const BANK_LOCK_LEVEL_2_CHALLENGE: UpgradeChallenge = {
  acrValues: '2',
  requiredLevel: 2,
  status: HttpStatuses.unauthorized,
};

export class AxiosClient {
  private instance: AxiosInstance;
  protected storageManager: StorageManager;
  protected deviceService: DeviceService;
  protected tokenDeliveryManager: TokenDeliveryManager;
  private _platform: PlatformAdapter;

  tokenService: TokenService;

  get origin(): string {
    return this._platform.getCurrentUrl()?.origin ?? '';
  }
  url: string;
  appId?: string;

  protected defaultHeaders: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };

  private readonly nonAccessTokenEndpoints = ['/auth/', '/settings', '/settings/', '/oidc/device/anti-bot/challenge'];
  /**
   * Endpoints under `/auth/` that DO need credentials.
   *
   * `'upgrade'` is here because `/auth/upgrade/start` is access-token-gated.
   * Without it the path matches `isNonAuthEndpoint()` and the request
   * interceptor returns before either the cookie-mode branch or the JSON-mode
   * token branch runs: no `Authorization`, no `withCredentials`, no CSRF header,
   * and a prepare round that 401s in every delivery mode.
   */
  private readonly protectedEndpoints = ['logout', 'refresh', 'upgrade'];

  /** Set when a consumer wires the upgrade feature. Absent by default. */
  private upgradeHandler?: AxiosUpgradeHandler;

  /** Set by `Passflow` (its refresh controller). Absent on a client built standalone. */
  private refreshHandler?: AxiosRefreshHandler;

  /** Set by `Passflow`: whether the session ended in this tab, although the cookies may still be good. */
  private sessionEnded?: () => boolean;

  /** Set by `Passflow`: the user of this tab's session. Without it, the user a call is sent as is unknown. */
  private sessionUser?: () => string | undefined;

  /** Set by `Passflow` on its auth client. Absent elsewhere: no request is marked there. */
  private antiBotHandler?: AxiosAntiBotHandler;

  /** Set by `Passflow` on its auth client. Absent elsewhere: no request is marked there. */
  private riskIdHandler?: AxiosRiskIdHandler;

  /** Set by `Passflow` with `hostedSession: true`: every call then goes with the session cookie and no stored token. */
  private hostedSession?: Pick<HostedSessionCore, 'onUnauthorized' | 'sessionSub'>;

  /**
   * Passflow's own API as an interception scope, resolved ONCE here from
   * `PassflowConfig.url` so no wrapper or adapter ever derives it. `null` when
   * no `url` was configured — see `resolveUpgradeDomain`.
   */
  readonly upgradeDomain: UpgradeDomain | null;

  constructor(config: PassflowConfig, storageManager?: StorageManager, deviceService?: DeviceService) {
    const { url, appId, keyStoragePrefix } = config;
    this._platform = config.platform ?? webAdapter;

    this.url = url || PASSFLOW_CLOUD_URL;
    this.upgradeDomain = resolveUpgradeDomain(url);

    // Use provided instances or create new ones (backward compatibility)
    this.storageManager =
      storageManager ??
      new StorageManager({
        prefix: keyStoragePrefix ?? '',
        appId,
      });
    this.deviceService = deviceService ?? new DeviceService(this.storageManager);
    this.tokenService = new TokenService(this.storageManager);
    this.tokenDeliveryManager = new TokenDeliveryManager(this.storageManager);

    if (appId) {
      this.appId = appId;

      this.defaultHeaders = {
        ...this.defaultHeaders,
        [APP_ID_HEADER_KEY]: appId,
      };
    }

    this.defaultHeaders = {
      ...this.defaultHeaders,
      [DEVICE_TYPE_HEADER_KEY]: this._platform.getDeviceType(),
    };

    // Detect cookie capability. The check writes a test cookie, and the hosted login page's delivery
    // mode is never the stored one it looks at.
    if (config.hostedSession !== true) this.detectCookieSupport();

    this.instance = axios.create({
      baseURL: this.url,
      headers: { ...this.defaultHeaders },
    });

    this.instance.interceptors.request.use(async (axiosConfig: InternalAxiosRequestConfig) => {
      // Read per request, so constructing a client never reads or creates the device id. A read that needs no
      // sign-in, such as the app settings, does not create one either: it sends the stored id, or none.
      const publicRead = axiosConfig.method?.toLowerCase() === 'get' && this.isNonAuthEndpoint(axiosConfig.url);
      const deviceId = publicRead ? this.storageManager.getDeviceId() : this.deviceService.getDeviceId();
      if (deviceId) axiosConfig.headers[DEVICE_ID_HEADER_KEY] = deviceId;

      // Per request, so a resend gets a new value and new provider ids. Both are produced at once,
      // so a proof-of-work solve and a risk provider's call do not add up. An anti-bot throw
      // rejects the request before it is sent; the provider ids never throw.
      const mark = readAntiBotMark(axiosConfig);
      if (mark) {
        const [header, riskIds] = await Promise.all([this.antiBotHandler?.(mark), this.riskIdHandler?.(mark.operation)]);
        if (header) {
          axiosConfig.headers[ANTI_BOT_HEADER_KEY] = header.value;
          mark.builtin = header.builtin;
        }
        for (const [name, value] of Object.entries(riskIds ?? {})) {
          axiosConfig.headers[name] = value;
        }
      }

      if (this.hostedSession) {
        markSentBy(axiosConfig, this.hostedSession.sessionSub());
        axiosConfig.withCredentials = true;
        addHostedHeaders(axiosConfig.headers, { deviceId: this.deviceService.getDeviceId(), appId: this.appId });
        return axiosConfig;
      }

      // Request to non-access token endpoints, one that brings its own credential, or one of the
      // hosted session's cookie-only calls, where the stored token session must not appear at all
      if (this.isNonAuthEndpoint(axiosConfig.url) || hasOwnBearer(axiosConfig) || isHostedSessionEndpoint(axiosConfig.url)) {
        return axiosConfig;
      }

      // Checked before the call is repeated after a 401 or a 429, in every mode.
      markSentBy(axiosConfig, this.sessionUser?.());

      // The stored mode, not the one this client loaded when it was built: a sign-in on this page may have
      // set it since. In cookie and BFF mode the cookies may be another user's by now.
      const mode = this.storageManager.getDeliveryMode();
      if (isOpaqueMode(mode) && this.sessionEnded?.() && !isLogoutEndpoint(axiosConfig.url)) {
        throw sessionEndedError(axiosConfig.url);
      }
      if (mode === TokenDeliveryMode.Cookie) {
        // Browser automatically sends HttpOnly cookies
        // Do NOT add Authorization header
        axiosConfig.withCredentials = true;

        if (!axiosConfig.headers.has(CSRF_HEADER_KEY)) axiosConfig.headers.set(CSRF_HEADER_KEY, '1');

        return axiosConfig;
      }

      // JSON mode. The refresh request itself carries its own credentials (AuthAPI.refreshToken).
      if (isRefreshEndpoint(axiosConfig.url)) {
        return axiosConfig;
      }

      const tokens = this.storageManager.getTokens();
      if (!tokens?.access_token) {
        return axiosConfig;
      }

      let accessToken = tokens.access_token;
      if (this.refreshHandler && tokens.refresh_token && !isLogoutEndpoint(axiosConfig.url)) {
        const access = parseToken(tokens.access_token);
        if (isTokenExpired(access, TOKEN_EXPIRY_BUFFER_SECONDS)) {
          // Inside the window but not yet expired: the current bearer still works, so a pending
          // retry need not be waited for, and a failed refresh does not stop the call.
          const allowStale = !isTokenExpired(access, 0);
          try {
            const refreshed = await this.refreshHandler({ trigger: 'pre-request', allowStale });
            accessToken = refreshed?.access_token ?? accessToken;
          } catch (error) {
            // The controller owns the failure (retry, strikes, session end). Nothing is deleted here.
            if (!allowStale) {
              throw error;
            }
          }
        }
      }

      axiosConfig.headers[AUTHORIZATION_HEADER_KEY] = `Bearer ${accessToken}`;
      return axiosConfig;
    });

    this.instance.interceptors.response.use(
      (response: AxiosResponse) => this.onResponse(response),
      (e: AxiosError) =>
        this.onResponseError(e).catch((error: unknown) => {
          recordHttpStatus(error, e.response?.status);
          return Promise.reject(withoutRequestData(error));
        }),
    );
  }

  private onResponse(response: AxiosResponse): AxiosResponse {
    this.refuseTokens(response);
    return response;
  }

  /** Refuses an answer with a token on the hosted login page, whatever its status. The error does not carry the answer. */
  private refuseTokens(response: AxiosResponse): void {
    if (!this.hostedSession || !hasToken(response.data)) return;
    throw new PassflowError({
      id: HOSTED_SESSION_UNEXPECTED_TOKENS_ERROR_ID,
      message: 'The server answered with tokens. hostedSession: true is only for the page on the Passflow server itself.',
      status: response.status,
      location: withoutPathCredentials(response.config?.url ?? 'unknown'),
      time: new Date().toISOString(),
    });
  }

  /**
   * Settles a failed response: a retry, a replay after a step-up, or the rejection the caller gets.
   * The interceptor above takes the request data off a rejected `AxiosError` once this is done.
   */
  private async onResponseError(e: AxiosError): Promise<unknown> {
    if (this.hostedSession && e.response) {
      this.refuseTokens(e.response);
      // The session is judged by the answer's own status, not by the one its body names.
      const { data } = e.response;
      if (hasPassflowError(data)) (data as PassflowResponseError).error.status = e.response.status;
    }

    // Mark the session invalid on a 401 — unless this particular request
    // carries positive evidence that the 401 is part of an elevation.
    //
    // Evidence, both per-request and both necessary:
    //
    //   1. the failed request is one of the upgrade transaction's two rounds
    //      (`/auth/upgrade/start`, or the committing `/auth/refresh`). Those
    //      401s mean "wrong code" or "spent challenge" and carry NO RFC 9470
    //      vocabulary at all, so the response cannot be used to recognise
    //      them. Without this limb a mistyped TOTP digit logs the user out
    //      mid-prompt, which is the defect this feature exists to fix.
    //   2. the response itself carried a parseable challenge, which covers a
    //      challenge arriving outside any elevation.
    //
    // On neither, the 401 invalidates exactly as it always has. That matters
    // as much as the suppression: keying on the ABSENCE of challenge
    // vocabulary would mean an expired or revoked session never invalidates,
    // leaving the user in a broken "authenticated" UI — the mirror image of
    // the same bug. Scoping to the one request that failed also keeps a
    // genuine expiry on an unrelated background request invalidating
    // normally while a prompt is open.
    //
    // A 401 from `/auth/refresh` itself never invalidates here: the refresh controller
    // classifies it and invalidates only at a real session end.
    // A 401 from the hosted session's endpoints is about the cookie session and never marks the
    // stored token session invalid.
    if (this.hostedSession) {
      if (e.response?.status === HttpStatuses.unauthorized && !isHostedSessionInfo(e.config?.url)) {
        this.hostedSession.onUnauthorized(responseErrorId(e), e.config?.headers?.has(AUTHORIZATION_HEADER_KEY) ?? false);
      }
    } else if (
      e.response?.status === HttpStatuses.unauthorized &&
      !isRefreshEndpoint(e.config?.url) &&
      !isHostedSessionEndpoint(e.config?.url) &&
      !hasOwnBearer(e.config) &&
      !this.isUpgradeTransactionError(e)
    ) {
      // Cookie and BFF mode: the access cookie cannot be read, so its expiry shows as this 401.
      // JSON mode: the server refused the token before it expired.
      if (e.config && (await this.refreshedAfterUnauthorized(e, e.config))) {
        return this.instance.request(e.config);
      }
      // Only while the signed-in user is still the one the request was sent as.
      if (!e.config || this.isStillSender(e.config)) this.tokenDeliveryManager.setSessionInvalid();
    }

    // The server's attack protection asks this request to pass the anti-bot check the answer
    // names, also on a bot_friendly app: one resend, with a value produced for that check.
    const antiBotMark = readAntiBotMark(e.config);
    const forced = antiBotMark && !antiBotMark.retried ? forcedAntiBot(e) : undefined;
    if (e.config && antiBotMark && forced) {
      antiBotMark.retried = true;
      antiBotMark.settings = { bot_mode: 'human_only', anti_bot: forced };
      return this.instance.request(e.config);
    }

    // A spent or expired built-in proof of work (also after a server key change): one resend,
    // and the request interceptor fetches and solves a new challenge for it. A provider's
    // token is not asked for again: the same callback most often gives the same answer.
    if (
      e.config &&
      e.response?.status === HttpStatuses.forbidden &&
      responseErrorId(e) === ANTI_BOT_FAILED_ERROR_ID &&
      antiBotMark?.builtin &&
      !antiBotMark.retried
    ) {
      antiBotMark.retried = true;
      return this.instance.request(e.config);
    }

    // An elevation seam, consulted here because a later-registered
    // interceptor would only ever see the `PassflowError` below. The token session's step-up
    // seam does not act on the hosted session's calls.
    if (e.response && this.upgradeHandler && !isHostedSessionEndpoint(e.config?.url)) {
      const challenge = readUpgradeChallengeFrom(e.response);
      if (challenge) {
        try {
          return await this.upgradeHandler(e, challenge);
        } catch (upgradeError) {
          // The core DECLINED to act — `not-a-challenge`, `out-of-scope` or
          // `replay-unsupported` all settle by re-rejecting the error we
          // handed in. Returning that rejection would hand an SDK caller a
          // raw `AxiosError` where every existing consumer pattern-matches
          // on `PassflowError.id`, and it would skip the rate-limit path
          // below as well. The identity comparison is the whole test: the
          // same object back means "not mine", anything else is a genuine
          // step-up outcome and belongs to the caller untouched.
          //
          // Reachable in a configuration, not just in theory: with no `url`
          // configured, domain 1 is `null`, so Passflow's own challenges are
          // all out of scope and every one of them took this path.
          if (upgradeError !== e) {
            throw upgradeError;
          }
        }
      }
    }

    // A call that sends a code gets its send refusals typed, whatever the status.
    const marker = sendRefusalMarker(e.config);
    const refusal = marker ? sendRefusal(e, marker === LOGIN_SEND) : undefined;
    if (refusal) return Promise.reject(refusal);

    // Handle rate limiting with retry logic.
    if (e.response?.status === HttpStatuses.tooManyRequests) {
      return await this.handleRateLimitError(e);
    }
    return this.handleAxiosError(e);
  }

  /**
   * The `setSessionInvalid()` suppression predicate, keyed on the request that
   * failed and on the response that came back — never on "this response does not
   * speak upgrade vocabulary", which is unsound in both directions.
   */
  private isUpgradeTransactionError(e: AxiosError): boolean {
    return hasUpgradeTransactionMarker(e.config) || (e.response !== undefined && isUpgradeChallengeResponse(e.response));
  }

  /**
   * Installs (or clears) the handler consulted when a response carries an
   * upgrade challenge. Passing `undefined` detaches it.
   */
  setUpgradeInterceptor(handler: AxiosUpgradeHandler | undefined): void {
    this.upgradeHandler = handler;
  }

  /**
   * Installs (or clears) the pre-request refresh. JSON mode only: before a request that needs an
   * access token (not `/auth/refresh`, not logout) whose access token expires within 30 s while a
   * refresh token is stored, the handler is awaited and its access token becomes the bearer. On
   * rejection the call still goes out with the current bearer when that token has not expired yet;
   * otherwise the call rejects with the handler's error. Nothing is ever deleted here.
   *
   * The same handler runs after a 401: see `refreshedAfterUnauthorized`.
   *
   * Without a handler (an API client built standalone, outside `Passflow`) no refresh runs: every
   * call sends the stored bearer as it is, and an expired one gets the server's 401.
   */
  setRefreshHandler(handler: AxiosRefreshHandler | undefined): void {
    this.refreshHandler = handler;
  }

  /**
   * Cookie and BFF mode: while `ended` answers true, every call on the session but the logout rejects with 401
   * `error.api.request.token.invalid` and is not sent. The browser would add the cookies to it.
   */
  setSessionEnded(ended: () => boolean): void {
    this.sessionEnded = ended;
  }

  /**
   * Installs the reader of this tab's signed-in user (`sub`). It is recorded on every call on the session
   * and checked before the call is repeated after a 401 or a 429.
   */
  setSessionUser(user: () => string | undefined): void {
    this.sessionUser = user;
  }

  /**
   * Makes every call one of the hosted login page's: it goes with credentials and the cookie
   * request's headers, never with a stored token; a 401 is judged by `session` and never replayed
   * after a refresh; an answer with a token rejects.
   */
  setHostedSession(session: Pick<HostedSessionCore, 'onUnauthorized' | 'sessionSub'>): void {
    this.hostedSession = session;
    this.sessionUser = () => session.sessionSub();
  }

  /**
   * Installs (or clears) the anti-bot handler. Only requests marked with `withAntiBot` consult it;
   * every other request is unchanged.
   */
  setAntiBotHandler(handler: AxiosAntiBotHandler | undefined): void {
    this.antiBotHandler = handler;
  }

  /**
   * Installs (or clears) the provider-id handler. Only requests marked with `withAntiBot` consult
   * it; every other request is unchanged.
   */
  setRiskIdHandler(handler: AxiosRiskIdHandler | undefined): void {
    this.riskIdHandler = handler;
  }

  /**
   * Re-issues a request after an elevation. Exposed for the upgrade handler,
   * which owns the replay-once decision; the marker preventing a second
   * elevation travels on the config the caller passes in.
   */
  replay<T = unknown>(config: AxiosRequestConfig): Promise<AxiosResponse<T>> {
    return this.instance.request<T>(config);
  }

  private isProtectedEndpoint(url?: string): boolean {
    return this.protectedEndpoints.some((endpoint) => url?.includes(endpoint));
  }

  /**
   * After a 401 in cookie or BFF mode, or a 401 with one of `SESSION_REFUSED_IDS` in JSON mode (see
   * `isStoredSessionRefused`): one refresh through the handler, at most once per request.
   * True when the session was refreshed and the request is to be sent again. False for a request
   * that does not carry the session, a second 401 of the same request, a failed refresh and an
   * ended session: the 401 then stands. The call is not repeated when the signed-in user changed, in
   * every mode. In cookie mode a refresh refused for the page's origin rejects.
   */
  private async refreshedAfterUnauthorized(e: AxiosError, config: InternalAxiosRequestConfig): Promise<boolean> {
    const marked = config as InternalAxiosRequestConfig & { [REFRESHED_AFTER_401_MARKER]?: boolean };
    // The stored mode, not the one this client loaded when it was built: a sign-in may have set it since.
    const mode = this.storageManager.getDeliveryMode();
    const json = mode !== TokenDeliveryMode.Cookie && mode !== TokenDeliveryMode.BFF;
    if (
      !this.refreshHandler ||
      marked[REFRESHED_AFTER_401_MARKER] ||
      (json && !this.isStoredSessionRefused(e, config)) ||
      this.isNonAuthEndpoint(config.url) ||
      isLogoutEndpoint(config.url)
    ) {
      return false;
    }
    marked[REFRESHED_AFTER_401_MARKER] = true;
    try {
      // The controller runs one refresh for every call that asks while it is pending.
      const tokens = await this.refreshHandler({ trigger: 'pre-request', allowStale: false });
      return tokens !== undefined && (json ? this.isStoredSessionRefused(e, config) : this.isStillSender(config));
    } catch (error) {
      // The app's setup is wrong, not its session: the call rejects with this refusal instead of its 401.
      if (mode === TokenDeliveryMode.Cookie && engineErrorId(error) === ORIGIN_NOT_ALLOWED_ID) throw error;
      return false;
    }
  }

  /**
   * JSON mode: the answer has one of `SESSION_REFUSED_IDS`, a refresh token is stored, and the request
   * carried a bearer of the stored tokens' user. The stored token may be a newer one by now. Asked
   * before the refresh and after it: the call is repeated only when the signed-in user is still the same.
   */
  private isStoredSessionRefused(e: AxiosError, config: InternalAxiosRequestConfig): boolean {
    if (!SESSION_REFUSED_IDS.includes(responseErrorId(e) ?? '')) return false;
    const tokens = this.storageManager.getTokens();
    if (!tokens?.refresh_token) return false;
    const bearer = String(config.headers[AUTHORIZATION_HEADER_KEY] ?? '').replace(/^Bearer /, '');
    const sentBy = tokensSubject({ access_token: bearer });
    return sentBy !== undefined && sentBy === tokensSubject(tokens);
  }

  /**
   * Whether the signed-in user is still the one the request was sent as. True when that was not known.
   * The signed-in user is the stored tokens' one, else this tab's own: no ID token may be stored.
   */
  private isStillSender(config: InternalAxiosRequestConfig): boolean {
    const sentBy = sentByOf(config);
    return sentBy === undefined || sentBy === (tokensSubject(this.storageManager.getTokens()) ?? this.sessionUser?.());
  }

  private isNonAuthEndpoint(url?: string): boolean {
    return this.nonAccessTokenEndpoints.some((endpoint) => url?.includes(endpoint)) && !this.isProtectedEndpoint(url);
  }

  /**
   * Detect if cookies are supported/enabled in the browser.
   * If cookie mode is already active (restored from storage) and cookies are not
   * supported, throws immediately to prevent silent misconfiguration.
   *
   * Note: If cookie mode is set later (e.g., server responds with token_delivery=cookie
   * on a non-cookie platform), this check will not catch it. The server should not
   * configure cookie mode for platforms where cookiesSupported() returns false.
   */
  private detectCookieSupport(): void {
    const supported = this._platform.cookiesSupported();

    // Enforce immediately if cookie mode was persisted from a previous session.
    if (!supported && this.tokenDeliveryManager.isCookieMode()) {
      throw new Error(
        'Passflow SDK: Cookie delivery mode is configured but cookies are not ' +
          'supported in this environment. Use a platform adapter that supports ' +
          'cookies or configure the server to use JSON token delivery.',
      );
    }
  }

  private async handleRateLimitError(e: AxiosError): Promise<AxiosResponse> {
    const config = e.config;
    // `/auth/refresh` is never retried here: the refresh controller owns its retries and reads the
    // raw 429 (Retry-After) itself.
    if (!config || isRefreshEndpoint(config.url)) {
      return Promise.reject(e);
    }

    // Only retry idempotent requests to avoid duplicate operations
    const method = config.method?.toUpperCase();
    const isIdempotent = ['GET', 'HEAD', 'OPTIONS'].includes(method || '');

    if (!isIdempotent) {
      // Don't retry non-idempotent requests - could cause duplicates
      return Promise.reject(e);
    }

    // Track retry attempts on the config object
    const retryCount = (config as AxiosRequestConfig & { _retryCount?: number })._retryCount || 0;

    if (retryCount >= MAX_RETRIES) {
      // Max retries exceeded, reject with original error
      return Promise.reject(e);
    }

    // Calculate delay with exponential backoff
    let delayMs = INITIAL_RETRY_DELAY_MS * Math.pow(2, retryCount);

    // Check for Retry-After header (can be in seconds or HTTP date)
    const retryAfter = e.response?.headers?.['retry-after'];
    if (retryAfter) {
      const retryAfterNum = Number.parseInt(retryAfter, 10);
      if (!Number.isNaN(retryAfterNum)) {
        // Retry-After is in seconds
        delayMs = retryAfterNum * 1000;
      } else {
        // Retry-After is an HTTP date
        const retryDate = new Date(retryAfter);
        if (!Number.isNaN(retryDate.getTime())) {
          delayMs = Math.max(0, retryDate.getTime() - Date.now());
        }
      }
    }

    // Wait for the calculated delay
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    // Check the signed-in user before repeating a call.
    if (!this.isStillSender(config)) return Promise.reject(e);

    // Increment retry count and retry the request
    (config as AxiosRequestConfig & { _retryCount?: number })._retryCount = retryCount + 1;
    return this.instance.request(config);
  }

  // eslint-disable-next-line complexity
  // biome-ignore lint/suspicious/useAwait: async so any synchronous throw reaches the interceptor as a rejection
  private async handleAxiosError(e: AxiosError): Promise<unknown> {
    if (isNetworkFailure(e)) {
      return Promise.reject(serviceUnavailable(e, 0));
    }
    // Cancels, timeouts and anything else without an answer go to the caller as they are
    if (!e.response) {
      return Promise.reject(e);
    }

    const status = e.response.status as HttpStatuses;
    // The gateway's own answer: its body is plain text, HTML or `{ message }`. A Passflow server
    // error with the same status keeps its id below.
    if (GATEWAY_STATUSES.includes(status) && !hasPassflowError(e.response.data)) {
      return Promise.reject(serviceUnavailable(e, status));
    }
    // If we have a response with error data in Passflow format
    if (hasPassflowError(e.response.data)) {
      const { error } = e.response.data as PassflowResponseError;

      const antiBot = forcedAntiBot(e);
      if (antiBot) return Promise.reject(new PassflowAntiBotChallengeError(error, antiBot));

      switch (error.id) {
        case PASSWORD_CHANGE_REQUIRED_ERROR_ID:
          return Promise.reject(new PassflowPasswordChangeRequiredError(error));
        case ADDRESS_CHANGE_PROOF_REQUIRED_ERROR_ID:
          return Promise.reject(new PassflowAddressChangeProofRequiredError(error));
        case RECOVERY_CODES_STEP_UP_REQUIRED_ERROR_ID:
          return Promise.reject(
            new PassflowRecoveryCodesStepUpRequiredError(
              error,
              readUpgradeChallengeFrom(e.response) ?? { ...LEVEL_2_CHALLENGE },
            ),
          );
        case BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID:
          return Promise.reject(
            new PassflowBankLockStepUpRequiredError(
              error,
              readUpgradeChallengeFrom(e.response) ?? { ...BANK_LOCK_KEY_CHALLENGE },
            ),
          );
        default:
          return Promise.reject(withRetryAfter(new PassflowError(error), e.response));
      }
    }

    // For non-Passflow format errors, create a generic PassflowError
    const generic = {
      id: `error.http.${status}`,
      message: e.message || 'An error occurred',
      status: status,
      location: e.config?.url || 'unknown',
      time: new Date().toISOString(),
    };
    // On the bank-lock routes the only 401 without a Passflow body is the level-2 check's (the veto).
    if (status === HttpStatuses.unauthorized && isBankLockEndpoint(e.config?.url)) {
      return Promise.reject(
        new PassflowBankLockStepUpRequiredError(
          generic,
          readUpgradeChallengeFrom(e.response) ?? { ...BANK_LOCK_LEVEL_2_CHALLENGE },
        ),
      );
    }
    return Promise.reject(withRetryAfter(new PassflowError(generic), e.response));
  }

  private async send<T, D>(method: RequestMethod, path: string, options?: RequestOptions<D>): Promise<T> {
    const response = await this.instance.request<T>({
      method,
      url: path,
      ...options,
    });
    return response.data;
  }

  get<T>(path: string, config?: AxiosRequestConfig): Promise<T> {
    return this.send(RequestMethod.GET, path, config);
  }

  post<T, D>(path: string, data?: D, config?: AxiosRequestConfig): Promise<T> {
    return this.send(RequestMethod.POST, path, { data, ...config });
  }

  put<T, D>(path: string, data?: D, config?: AxiosRequestConfig): Promise<T> {
    return this.send(RequestMethod.PUT, path, { data, ...config });
  }

  patch<T, D>(path: string, data?: D, config?: AxiosRequestConfig): Promise<T> {
    return this.send(RequestMethod.PATCH, path, { data, ...config });
  }

  delete<T>(path: string, config?: AxiosRequestConfig): Promise<T> {
    return this.send(RequestMethod.DELETE, path, config);
  }

  /**
   * Update the appId and propagate it to axios headers.
   * This ensures that the APP_ID_HEADER_KEY is updated in all future requests.
   *
   * @param appId - The new application ID to set
   */
  setAppId(appId: string): void {
    this.appId = appId;
    // The delivery mode is stored per app: cookie mode decides the CSRF header.
    this.tokenDeliveryManager.reload();

    // Update default headers
    this.defaultHeaders = {
      ...this.defaultHeaders,
      [APP_ID_HEADER_KEY]: appId,
    };

    // The constructor sets the header at the top level of the instance defaults, which axios
    // merges over `common`, so it has to be replaced at that same level.
    this.instance.defaults.headers[APP_ID_HEADER_KEY] = appId;
  }
}
