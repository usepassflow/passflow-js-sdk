import {
  type AppSettings,
  type AppSettingsGoogle,
  AuthAPI,
  getOSFromDeviceType,
  isEmailVerificationStep,
  isPasswordChanged,
  PassflowAuthOptions,
  PassflowAuthorizationResponse,
  PassflowEmailCodePayload,
  PassflowEndpointPaths,
  PassflowError,
  PassflowFederatedAuthExtendedPayload,
  PassflowFederatedAuthPayload,
  type PassflowFederatedNativeStartBody,
  PassflowFederatedStartBody,
  type PassflowGoogleNativePayload,
  PassflowPasskeyAuthenticateStartPayload,
  PassflowPasskeyRegisterStartPayload,
  PassflowPasswordlessResponse,
  PassflowPasswordlessSignInCompletePayload,
  PassflowPasswordlessSignInPayload,
  PassflowPasswordlessStatusResponse,
  PassflowSecurityKeyAuthenticateStartPayload,
  PassflowSecurityKeyRegisterStartPayload,
  PassflowSendPasswordResetEmailPayload,
  PassflowSignInPayload,
  PassflowSignUpPayload,
  type PassflowSsoAuthPayload,
  PassflowSuccessResponse,
  PassflowValidationResponse,
  PasswordlessApprovalInfo,
  PasswordlessWaitResult,
  TokenExchangeConfig,
  type UpgradeRefreshField,
} from '../api';
import type { RefreshDeviceArg } from '../api/auth';
import { HttpStatuses, httpStatusOf, withRetryAfter } from '../api/axios-client';
import { DeviceService } from '../device';
import { DeviceKeyErrorId, type DeviceKeyService, isDeviceErrorId } from '../device-key';
import { refreshChallengeOf } from '../device-key/proof';
import { DEVICE_KEY_UNSUPPORTED_MESSAGE } from '../device-key/service';
import { notifyError } from '../error-report';
import { HOSTED_SESSION_UNEXPECTED_TOKENS_ERROR_ID, type HostedSessionCore, unsupported } from '../hosted-session/types';
import {
  confidentialClientMessage,
  forgetOidcSlot,
  hostedSignInOfCookieApp,
  normaliseUrl,
  PassflowOidcError,
  readOidcSlot,
  redeemOidcCode,
  startOidcAuthorization,
  tokensInUrlNotAllowed,
} from '../oidc';
import { createPkcePair, type PkcePair } from '../pkce';
import {
  type AuthCallbackResult,
  type CurrentUrlInfo,
  NativeSignInError,
  type PlatformAdapter,
  PopupClosedError,
  webAdapter,
} from '../platform';
import { engineErrorId, ORIGIN_NOT_ALLOWED_ID } from '../refresh/classify';
import { PRE_REQUEST_REFRESH_WINDOW_S } from '../refresh/constants';
import {
  createRefreshController,
  type RefreshController,
  type RefreshEmit,
  type RefreshEventMap,
  type RefreshTransport,
  tokensOf,
} from '../refresh/controller';
import { tokensSubject } from '../refresh/fence';
import { localCoordination, type ResolvedCoordination } from '../refresh/resolve';
import { StorageManager } from '../storage';
import { OperationErrorPayload, type PassflowEmailVerificationOperation, PassflowEvent, PassflowStore } from '../store';
import { isTokenExpired, parseToken, TokenType } from '../token';
import { isOpaqueMode, TokenDeliveryManager, TokenDeliveryMode } from '../token/delivery-manager';
import { verifyUrlTokens } from '../token/verify';
import { ParsedTokens, Tokens } from '../types';
import { UpgradeSessionChangedError, UpgradeTransportError } from '../upgrade/errors';
import { readSessionPin, sessionPinMatches, type UpgradeSessionPin } from '../upgrade/session';
import { isValidEmail, isValidPhoneNumber, isValidUsername, sanitizeErrorMessage } from '../utils/validation';
import { getDefaultLogger } from './logger';
import { TokenCacheService } from './token-cache-service';

/** Awaited before a finished sign-in is announced. `sessionStored`: whether its session is stored already. */
type BeforeSignIn = (sessionStored: boolean) => void | Promise<void>;

/** The trailing options argument of an `AuthAPI` call, left out entirely when there are none. */
const optionArg = (options?: PassflowAuthOptions): [] | [PassflowAuthOptions] => (options ? [options] : []);

/** Throws the signal's reason (an `AbortError` by default) when it is aborted. */
const throwIfAborted = (signal: AbortSignal | undefined): void => {
  if (signal?.aborted) throw signal.reason ?? new DOMException('The operation was aborted', 'AbortError');
};

/** Where a native sign-in stopped: before the provider, at the provider, or after the ID token. */
type NativeSignInPhase = 'start' | 'provider' | 'complete';

/**
 * Whether a failed native sign-in emits an `Error` event. Not for a `NativeSignInError`, an abort
 * before the ID token is in hand, or a refused start of a page-open sign-in: those stay silent.
 */
const shouldReportNative = (
  error: unknown,
  phase: NativeSignInPhase,
  mode: PassflowGoogleNativePayload['mode'],
  signal: AbortSignal | undefined,
): boolean => {
  if (error instanceof NativeSignInError) return false;
  if (phase !== 'complete' && signal?.aborted) return false;
  if (phase === 'start' && mode === 'passive') return false;
  return true;
};

/** The body of `POST /user/device/key`. */
export type DeviceKeyEnrolBody = { proof: string; key_storage: 'software' };

/** The proof key of a PKCE sign-in that is waiting on its second factor. */
type PendingPkceSignIn = {
  verifier: string;
  scopes?: string[];
  expiresAt: number;
};

/** The proof key of a passwordless sign-in this tab started. One per tab: a new start replaces it. */
type PendingPasswordlessSignIn = {
  challengeId: string;
  verifier: string;
  codeChallenge: string;
  matchCode?: string;
  email?: string;
  scopes: string[];
  expiresAt: number;
};

/** The proof key of a federated sign-in, kept for the page its redirect lands on. A newer start overwrites it. */
type FederatedPkceSlot = {
  verifier: string;
  scopes: string[];
  expiresAt: number;
  /** The provider the redirect was started with. A slot an older SDK wrote has none. */
  provider?: string;
};

/**
 * What the call that produced an emailed code challenge knew, so `verifyEmailCode` can finish it
 * the same way: which event ends it, the scopes it asked for, and whether it left a PKCE verifier.
 */
type EmailChallenge = {
  operation: PassflowEmailVerificationOperation;
  email?: string;
  scopes: string[];
  pkce: boolean;
};

/** Options of `authRedirect()`. `url` and `appId` may only repeat the instance's own values. */
export type AuthRedirectOptions = {
  url?: string;
  redirectUrl?: string;
  scopes?: string[];
  appId?: string;
  /** Your own value, kept in this tab and given back as `state` on the landing's `SignIn`. It is not sent. */
  state?: string;
  /**
   * Sent as `acr_values`, the authentication levels the new session must
   * reach, space-separated, e.g. `'2'` from a step-up challenge's `acrValues`. Empty means none.
   */
  acrValues?: string;
  /**
   * Sent as `max_age`, the most seconds since the user last proved who they are,
   * e.g. a challenge's `maxAge`. A non-negative integer; `0` asks for a new sign-in.
   */
  maxAge?: number;
  /**
   * `'create'` opens the hosted login on its sign-up page. An app whose registration is closed lands with an
   * `Error` with operation `oidc.redirect` and code `invalid_request`.
   */
  prompt?: 'create';
  /**
   * Sent as `connection`, the id of the SSO connection to sign in through, as in `PassflowError.connection_id`.
   * Empty means none.
   */
  connection?: string;
};

/** Options of `logOut()`. */
export type LogOutOptions = {
  /**
   * After a hosted sign-in: where the hosted login sends the browser once its own session has
   * ended. It must match one of the app's registered redirect URLs; an unmatched one leaves the
   * user on the Passflow server's start page. Default: the address the hosted sign-in landed on.
   *
   * It is also sent as `post_logout_redirect_uri` in the logout request. After a hosted sign-in
   * the request carries the address by default too, the same one the `/oidc/end_session` visit
   * uses. For a session from a SAML connection the server then returns the browser there after
   * the identity provider's single logout, instead of its own signed-out page. The server
   * ignores an address that is not a registered redirect URL. Needs Passflow server v0.137.1 or
   * later; older servers ignore it.
   */
  postLogoutRedirectUri?: string;
  /**
   * When the logout answer carries `saml_logout_url` (a session from a SAML connection with
   * SP-initiated logout), send the browser there after the local sign-out, so the identity
   * provider ends its session too. Default false: the URL is only returned. After a hosted
   * sign-in the page goes there instead of `/oidc/end_session`: the session already ended at the
   * logout request, so `/oidc/end_session` could no longer reach the identity provider.
   */
  followSamlLogout?: boolean;
};

/** What `logOut()` resolves with. */
export type LogOutResult = {
  /**
   * The SAML identity provider's logout address, when the server returned one: an http or https
   * URL. The local session is already cleared; visiting it ends the session at the provider.
   */
  samlLogoutUrl?: string;
};

/** How this instance's refresh controller coordinates (architecture §3.3, §3.4). */
export type AuthServiceRefreshOptions = {
  coordination: ResolvedCoordination;
  /** `PassflowConfig.refreshStrikes`; the controller resolves the default. */
  strikes?: number;
  /** Set with `PassflowConfig.deviceKey` only (never in BFF mode): proofs at sign-in and refresh. */
  deviceKey?: DeviceKeyService;
  /** `POST /user/device/key`; needed with `deviceKey`. */
  enrolDeviceKeyRequest?: (body: DeviceKeyEnrolBody, appId?: string) => Promise<unknown>;
  /** Set with `PassflowConfig.hostedSession` only: a sign-in then ends with a cookie session and no tokens. */
  hostedSession?: HostedSessionCore;
};

const PENDING_PKCE_STORAGE_KEY = 'passflow_2fa_pkce';
/** As long as the pending second factor it belongs to. */
const PENDING_PKCE_TIMEOUT_MS = 5 * 60 * 1000;
const PENDING_PASSWORDLESS_STORAGE_KEY = 'passflow_pwless_pending';
const PASSWORDLESS_POLL_INTERVAL_MS = 3000;
const FEDERATED_SLOT_STORAGE_KEY = 'passflow_federated_pkce';
const FEDERATED_SLOT_TIMEOUT_MS = 10 * 60 * 1000;
const FEDERATED_APP_ID_MESSAGE = 'AppId is required for federated auth';
/** The provider of an SSO sign-in in the events and in the kept slot. */
const SSO_PROVIDER = 'sso';

type RedirectOperation = 'federated.redirect' | 'sso.redirect';

/** The `auth_url` of a POST start, refused unless it is an http or https address. */
function startAddress(authUrl: string, kind: 'federated' | 'SSO'): string {
  let protocol: string | undefined;
  try {
    protocol = new URL(authUrl).protocol;
  } catch {
    protocol = undefined;
  }
  if (protocol !== 'https:' && protocol !== 'http:') {
    throw new Error(`The ${kind} start returned an address that is not http or https`);
  }
  return authUrl;
}

/** `value` when it is an http or https URL; undefined otherwise. */
function httpAddress(value: string | undefined): string | undefined {
  if (!value) return undefined;
  try {
    const { protocol } = new URL(value);
    return protocol === 'https:' || protocol === 'http:' ? value : undefined;
  } catch {
    return undefined;
  }
}

/** At most this many code challenges are remembered; each resend adds one. The oldest goes first. */
const MAX_EMAIL_CHALLENGES = 10;
const VERIFIER_GONE_MESSAGE = 'The sign-in answered with a PKCE code, but its verifier is gone';

/** Waits, or rejects with `signal.reason` as soon as the signal aborts. */
const sleepUntilAborted = (ms: number, signal?: AbortSignal): Promise<void> =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });

/**
 * The reset link's `?token=`: from the query, else from a hash route's query
 * (`#/password/reset?token=…`), so a hash router finds it too.
 */
const readResetToken = (url: CurrentUrlInfo | null): string | undefined => {
  if (!url) return undefined;
  const fromSearch = new URLSearchParams(url.search).get('token');
  if (fromSearch) return fromSearch;
  const query = url.hash.indexOf('?');
  return query < 0 ? undefined : (new URLSearchParams(url.hash.slice(query + 1)).get('token') ?? undefined);
};

/** The reset token's `email` claim, for display only. Never trusted, and never an error. */
const emailFromResetToken = (resetToken?: string): string | undefined => {
  if (!resetToken) return undefined;
  try {
    return parseToken(resetToken).email;
  } catch {
    return undefined;
  }
};

/**
 * Service for handling authentication related functionality
 */
export class AuthService {
  private tokenDeliveryManager: TokenDeliveryManager;
  private tokenExchangeConfig?: TokenExchangeConfig;
  private pendingPkce?: PendingPkceSignIn;
  private pendingPasswordless?: PendingPasswordlessSignIn;
  private federatedSlot?: FederatedPkceSlot;
  /**
   * The emailed code challenges this instance produced, by `challenge_id`. Memory only: an id
   * this instance does not know (reload, another tab, a recreated instance) finishes as a sign-in.
   */
  private emailChallenges = new Map<string, EmailChallenge>();

  /**
   * The one place this instance sends `/auth/refresh`. Every refresh path asks it: the
   * explicit `refreshToken()`, the upgrade commit, `getTokens(true)`/`session()` and, once
   * `Passflow` attaches it, `TokenCacheService.getTokensWithRefresh()`.
   */
  readonly refresh: RefreshController;

  /** The device key, with `PassflowConfig.deviceKey` only. Undefined: no device-key code runs. */
  private readonly deviceKey?: DeviceKeyService;
  private readonly enrolDeviceKeyRequest?: (body: DeviceKeyEnrolBody, appId?: string) => Promise<unknown>;
  /** With `PassflowConfig.hostedSession` only. Undefined: every sign-in ends with tokens. */
  private readonly hostedSession?: HostedSessionCore;

  constructor(
    private authApi: AuthAPI,
    private deviceService: DeviceService,
    private storageManager: StorageManager,
    private subscribeStore: PassflowStore,
    private tokenCacheService: TokenCacheService,
    private scopes: string[],
    private createTenantForNewUser: boolean,
    private url: string,
    private sessionCallbacks: {
      createSession?: ({ tokens, parsedTokens }: { tokens?: Tokens; parsedTokens?: ParsedTokens }) => Promise<void>;
      expiredSession?: () => Promise<void>;
    },
    private appId?: string,
    tokenExchangeConfig?: TokenExchangeConfig,
    private platform: PlatformAdapter = webAdapter,
    private readPkceEnabled?: () => Promise<boolean>,
    refreshOptions: AuthServiceRefreshOptions = { coordination: localCoordination() },
    /** The app's settings, read once per app id; `undefined` while there is no app id. */
    private readAppSettings?: () => Promise<AppSettings | undefined>,
  ) {
    this.tokenExchangeConfig = tokenExchangeConfig;
    this.deviceKey = refreshOptions.deviceKey;
    this.enrolDeviceKeyRequest = refreshOptions.enrolDeviceKeyRequest;
    this.hostedSession = refreshOptions.hostedSession;
    this.tokenDeliveryManager = new TokenDeliveryManager(storageManager);
    this.setBffModeIfConfigured();
    tokenCacheService.attachSessionCheck?.(
      () =>
        ((this.tokenDeliveryManager.isCookieMode() || this.tokenDeliveryManager.isBFFMode()) &&
          this.tokenDeliveryManager.isSessionInvalid()) ||
        // The stored mode: this tab's own sign-out reset the one in memory. `refresh` is not built yet at construction.
        (!!this.refresh?.ended && isOpaqueMode(storageManager.getDeliveryMode())),
    );

    // The controller reads the identity from the cache or storage now. It subscribes to nothing
    // in the store: every new session calls `sessionStarted()` directly (amendment A1).
    this.refresh = createRefreshController({
      emit: this.createRefreshEmit(),
      storage: storageManager,
      cache: tokenCacheService,
      transport: this.createRefreshTransport(),
      coordination: refreshOptions.coordination,
      platform,
      ...(refreshOptions.strikes !== undefined ? { strikes: refreshOptions.strikes } : {}),
      logger: getDefaultLogger(),
    });

    // Initialize session state on page load (cookie/BFF mode only)
    this.initializeSession();
  }

  /** The app id used for `client_id`, the override check, federated starts and landings. */
  setAppId(appId: string): void {
    const previous = this.appId;
    if (appId === previous) return;
    this.appId = appId;
    // The delivery mode and session state are stored per app.
    this.tokenDeliveryManager.reload();
    this.setBffModeIfConfigured();
    // The first app id names the app the instance worked for so far: what is on its way stays.
    if (!previous) return;
    // An answer still on its way was asked for the previous app: it is not applied to this one.
    this.refresh.sessionStarted();
    // The check that page load started was for the previous app: check this app's session.
    this.initializeSession();
  }

  /** With token exchange enabled the mode is BFF from the start, before any server answer. */
  setBffModeIfConfigured(): void {
    if (this.tokenExchangeConfig?.enabled) this.tokenDeliveryManager.setMode(TokenDeliveryMode.BFF);
  }

  /**
   * Whether the app is known to be in Simple mode (`pkce_enabled === false`), the only mode in
   * which tokens are accepted from a URL. A cookie app never is: its tokens stay out of the page. An unknown mode (no app id, a failed read) is not.
   */
  private async isSimpleModeApp(): Promise<boolean> {
    try {
      const settings = await this.readAppSettings?.();
      return settings?.pkce_enabled === false && !this.deliversByCookie(settings);
    } catch {
      return false;
    }
  }

  /**
   * Initialize session state on page load for cookie/BFF mode
   */
  private async initializeSession(): Promise<void> {
    if (this.tokenDeliveryManager.isCookieMode() || this.tokenDeliveryManager.isBFFMode()) {
      // Cookie/BFF mode: validate session with server
      await this.restoreSession();
    }
  }

  /**
   * Restore session for cookie/BFF mode on page load
   * Validates that HttpOnly cookies are still valid
   * @returns true if session is valid, false otherwise
   */
  async restoreSession(): Promise<boolean> {
    // The stored cookie or BFF session is another app's: nothing of this app's to check.
    if (this.storageManager.holdsOnlyOtherAppSession()) return false;

    // A tab whose session ended stays signed out until a new sign-in, whoever the cookies belong to now.
    if (this.refresh.ended) return false;

    // An answer that arrives after a new session or another app id started is not this session's.
    const generation = this.refresh.generation;
    const superseded = () => this.refresh.generation !== generation;

    // BFF mode: validate session with BFF endpoint
    if (this.tokenDeliveryManager.isBFFMode() && this.tokenExchangeConfig?.statusUrl) {
      try {
        const response = await fetch(this.tokenExchangeConfig.statusUrl, {
          method: 'GET',
          credentials: 'include', // Include httpOnly cookies
        });

        // A 2xx body that is not JSON (a proxy's page) is an answer; one that broke off is not.
        const data = response.ok
          ? await response.json().catch((error: Error) => {
              if (error.name !== 'SyntaxError') throw error;
            })
          : undefined;
        if (superseded()) return false;
        if (response.ok && data?.authenticated) {
          const idToken = this.storageManager.getIdToken();
          // The BFF holds another user's session now: the stored one is over.
          if (idToken && data.sub && typeof data.sub === 'string' && data.sub !== parseToken(idToken).sub) {
            this.storageManager.clearIdToken();
            this.failRestoredSession(true);
            return false;
          }
          const restored = this.confirmRestoredSession();
          // The BFF need not name the user: the ID token whose claims are back does.
          if (restored) this.subscribeStore.notify(PassflowEvent.SessionRestored, { id: restored });
          return true;
        }

        this.failRestoredSession(response.ok || response.status === HttpStatuses.unauthorized);
        return false;
      } catch (_error) {
        if (!superseded()) this.failRestoredSession(false);
        return false;
      }
    }

    if (!this.tokenDeliveryManager.isCookieMode()) {
      return false; // Only applicable to cookie mode
    }
    // Read before the request: a 401 on it starts a refresh, which stores the ID token of whoever the cookies belong to.
    const idToken = this.storageManager.getIdToken();
    if (!idToken) {
      this.failRestoredSession(true);
      return false;
    }

    try {
      // The HttpOnly cookies go with the request. A valid session answers with the user; a 2xx
      // with anything else (a proxy's page, a followed redirect) is not one.
      const user = await this.authApi.validateSession();
      if (superseded()) return false;
      if (!user?.id) {
        this.failRestoredSession(true);
        return false;
      }
      // The cookies hold another user's session now: the stored one is over.
      if (parseToken(idToken).sub !== user.id) {
        // Another tab may have signed that user in meanwhile: its new token stays.
        if (this.storageManager.getIdToken() === idToken) this.storageManager.clearIdToken();
        this.failRestoredSession(true);
        return false;
      }
      this.confirmRestoredSession();
      this.subscribeStore.notify(PassflowEvent.SessionRestored, user);
      return true;
    } catch (error) {
      if (superseded()) return false;
      if (engineErrorId(error) === ORIGIN_NOT_ALLOWED_ID) {
        // The app's setup is wrong; the answer says nothing about the session.
        notifyError(this.subscribeStore, {
          operation: 'session.check',
          message: error instanceof Error ? error.message : 'Session check failed',
          code: ORIGIN_NOT_ALLOWED_ID,
          originalError: error,
        });
        return false;
      }
      this.failRestoredSession(httpStatusOf(error) === HttpStatuses.unauthorized);
      return false;
    }
  }

  /**
   * A session check that succeeded: the claims a failed one took out of the cache are read again.
   *
   * @returns the user whose claims came back, or undefined when they were there or none are stored
   */
  private confirmRestoredSession(): string | undefined {
    this.tokenDeliveryManager.setSessionValid();
    if (this.tokenCacheService.getTokens()) return undefined;
    this.tokenCacheService.setTokensCache(this.storageManager.getTokens());
    return this.tokenCacheService.getParsedTokens()?.id_token?.sub;
  }

  /**
   * A session check that failed: `isAuthenticated()` answers false until one succeeds.
   *
   * Without a definite answer (an outage, a 429, a 5xx) that is all. When the answer says the session
   * is gone, the cached claims go too and `SessionExpired` follows; with no claims cached, nobody was
   * signed in or the end was reported already. While a refresh is running or will be retried (a 401
   * on the check starts one), its end reports the session's end, or its success brings the claims back.
   * The stored ID token stays: `getTokens(true)` tries a refresh with it after an outage.
   */
  private failRestoredSession(ended: boolean): void {
    this.tokenDeliveryManager.setSessionInvalid();
    if (!ended || !this.tokenCacheService.getTokens()) return;
    this.tokenCacheService.setTokensCache(undefined);
    this.tokenCacheService.stopTokenCheck?.();
    if (this.refresh.busy) return;
    this.subscribeStore.notify(PassflowEvent.SessionExpired, { reason: 'token_invalid', origin: 'this-tab' });
  }

  /**
   * Applies a sign-in's tokens and starts a new session in the refresh controller.
   *
   * Every sign-in reaches the tokens through here: password, passwordless, passkey, federated,
   * the 2FA code and recovery-code completion, PKCE completion and tokens from a redirect
   * (`applyTokens`). So this is where the controller learns of a new session (amendment
   * A1): a tab that signed out, or whose session ended, refreshes again on the new one.
   *
   * @returns whether the answer completed a sign-in: see `applyAuthResponse`
   */
  private async processAuthResponse(response: PassflowAuthorizationResponse, scopes: string[]): Promise<boolean> {
    const completed = await this.applyAuthResponse(response, scopes, { replace: true });
    if (completed && !this.hostedSession) this.refresh.sessionStarted();
    // This session did not come from the hosted login, so its sign-out does not go there.
    if (completed && this.deliversByCookie(response)) this.storageManager.clearHostedSignIn();
    return completed;
  }

  /** `processAuthResponse` where no step can be owed any more: an answer that completes no sign-in rejects. */
  private async completeAuthResponse(response: PassflowAuthorizationResponse, scopes: string[]): Promise<boolean> {
    const completed = await this.processAuthResponse(response, scopes);
    if (!completed && !this.hostedSession) throw new Error('Sign-in failed. Try again later.');
    return completed;
  }

  /**
   * Whether a sign-in answer, or the app's settings, say that the tokens travel in the app's own
   * HttpOnly cookies. Never with `tokenExchange` or `hostedSession: true`, which hold them elsewhere.
   */
  deliversByCookie(source: { token_delivery?: string } | undefined): boolean {
    return source?.token_delivery === 'cookie' && !this.tokenExchangeConfig?.enabled && !this.hostedSession;
  }

  /**
   * Stores an authentication response: token storage, session state, CSRF token. In BFF mode it
   * forwards the tokens to the BFF server first. Starts no session: a tenant join and a cookie-mode
   * refresh apply their answers through here too. `replace` marks a new session: see
   * `StorageManager.saveTokens()`; only a new session takes `scopes`, any other answer keeps the
   * stored list.
   *
   * With `hostedSession: true` it stores nothing: `hosted_session` completes the sign-in once the
   * session has been read, and a failed read rejects.
   *
   * @returns whether the answer completed a sign-in; when false the caller emits no event. False with
   * `hostedSession: true` for an answer that sends the browser on (`redirect_url`, `form_post`), and
   * with cookie delivery for one that set no cookies: a step is still owed, and nothing is stored
   */
  private async applyAuthResponse(
    response: PassflowAuthorizationResponse,
    scopes: string[],
    options?: { replace: boolean },
  ): Promise<boolean> {
    const byCookie = this.deliversByCookie(response);
    if (byCookie) {
      // Callers hand this object on, so page code never gets a token the cookies hold.
      delete response.access_token;
      delete response.refresh_token;
    }
    if (response.code && !response.access_token) {
      throw new Error('A PKCE authorization code was not exchanged, so there are no tokens to apply');
    }
    if (this.hostedSession) {
      if (response.hosted_session !== true) return false;
      const error = await this.hostedSession.refreshAfterSignIn();
      if (error) throw error;
      return true;
    }
    if (this.issuedForAnotherApp(response)) {
      throw new Error('The tokens were issued for another app than the current app id, so they are not applied');
    }
    if (byCookie && response.cookies?.length === 0) return false;

    // BFF mode overrides server-returned delivery mode
    if (this.tokenExchangeConfig?.enabled) {
      // BFF mode: a sign-in sets the delivery mode again.
      this.setBffModeIfConfigured();
    } else if ('token_delivery' in response && response.token_delivery) {
      // Detect and update delivery mode from server
      this.tokenDeliveryManager.setMode(response.token_delivery as TokenDeliveryMode);
    }

    // Always replaced: an end left from the answer before would start a refresh before every backend call.
    if (this.tokenDeliveryManager.isCookieMode()) {
      const { expires_in } = response;
      this.storageManager.setAccessEnd(typeof expires_in === 'number' ? Date.now() + expires_in * 1000 : undefined);
    }

    // Mark session as valid after successful auth
    this.tokenDeliveryManager.setSessionValid();

    // BFF mode: forward tokens to BFF server
    if (this.tokenDeliveryManager.isBFFMode() && this.tokenExchangeConfig?.callbackUrl) {
      await this.forwardTokensToBFF(response);
    }

    // Save tokens (conditional based on delivery mode)
    // In BFF mode, only ID token is saved locally
    // A new session takes the request's scopes; any other answer (a join, a cookie-mode refresh)
    // keeps the stored ones: saveTokens leaves a list the answer does not name in place.
    // An answer with only a redirect starts no session here, so it brings no scopes either.
    const redirectOnly = this.tokenDeliveryManager.isJsonMode() && !response.access_token;
    if (options?.replace && !redirectOnly) response.scopes = scopes;
    this.storageManager.saveTokens(response, this.tokenDeliveryManager.getMode(), options);
    // A new session replaces the cache; any other answer is merged over what is stored, token
    // field by token field (the refresh controller's rule), so a token the answer does not carry
    // (the refresh token) and the stored scopes stay cached. Cookie and BFF mode store no scopes, so
    // the cached list is kept there.
    if (options?.replace) {
      this.tokenCacheService.setTokensCache(response);
    } else {
      const merged = { ...(this.storageManager.getTokens() ?? {}), ...tokensOf(response, undefined) };
      merged.scopes ??= this.tokenCacheService.getTokens()?.scopes;
      this.tokenCacheService.setTokensCache(merged);
    }

    // Sent with no request: a change of it tells a waiting refresh that another tab renewed the session.
    if (response.csrf_token) {
      this.storageManager.setCsrfToken(response.csrf_token);
    }

    // What a cookie-mode refresh signs its device proof over.
    if (this.deviceKey && response.refresh_challenge) {
      this.storageManager.setRefreshChallenge(response.refresh_challenge);
    }
    return true;
  }

  /**
   * Where the page goes after a sign-in whose code was exchanged. The redirect is on the code's
   * answer; on the hosted login page the exchange can name another one, which then wins.
   */
  private redirectOf(answer: { redirect_url?: string }, exchanged: { redirect_url?: string }): string | undefined {
    return (this.hostedSession && exchanged.redirect_url) || answer.redirect_url;
  }

  /** An exchange that still owes a second factor: on the hosted login page it keeps the redirect, when there is one. */
  private withHostedRedirect(
    answer: PassflowAuthorizationResponse,
    exchanged: PassflowAuthorizationResponse,
  ): PassflowAuthorizationResponse {
    const redirect = this.hostedSession && this.redirectOf(answer, exchanged);
    return redirect ? { ...exchanged, redirect_url: redirect } : exchanged;
  }

  /** Whether the answer's ID or access token names audiences that leave out the current app id. */
  private issuedForAnotherApp(response: PassflowAuthorizationResponse): boolean {
    if (!this.appId) return false;
    const token = response.id_token ?? response.access_token;
    if (!token) return false;
    let aud: unknown;
    try {
      aud = parseToken(token).aud;
    } catch {
      return false;
    }
    if (aud === undefined) return false;
    return !(Array.isArray(aud) ? aud : [aud]).includes(this.appId);
  }

  /** A registration that leaves the user signed in: `Register`, then `SignIn` with the same payload. */
  private notifyRegisteredAndSignedIn(tokens: PassflowAuthorizationResponse): void {
    const payload = { tokens, parsedTokens: this.tokenCacheService.getParsedTokens() };
    this.subscribeStore.notify(PassflowEvent.Register, payload);
    this.subscribeStore.notify(PassflowEvent.SignIn, payload);
  }

  /**
   * Reports whether a sign-in response is still waiting on its second factor,
   * and when it is, hands the 2FA token on.
   *
   * Every sign-in path can end this way: the server answers with a
   * `tfa_token` in place of tokens. That response is not
   * a session, so on `true` the caller returns it as it is — without
   * `processAuthResponse`, a `SignIn`/`Register` event or a session check.
   * The `TwoFactorRequired` event is what the TwoFactorService listens to, so
   * its verify and recovery calls can carry the token. On a PKCE sign-in the
   * server keeps the login's challenge, so the second factor's answer is a code:
   * the verifier stays here for `completePkceSignIn`, off the public event.
   */
  private handlePendingSecondFactor(
    response: Pick<PassflowAuthorizationResponse, 'challenge_id' | 'tfa_token'>,
    email?: string,
    pkce?: Pick<PkcePair, 'verifier'>,
    scopes?: string[],
  ): boolean {
    if (!response.tfa_token) {
      return false;
    }
    if (pkce) {
      this.rememberPkceSignIn(pkce.verifier, scopes);
    } else {
      this.forgetPkceSignIn();
    }
    this.subscribeStore.notify(PassflowEvent.TwoFactorRequired, {
      email: email || '',
      challengeId: response.challenge_id || '',
      tfaToken: response.tfa_token || '',
    });
    return true;
  }

  /**
   * Reports whether an answer is an email verification step, and when it is, prepares its completion.
   *
   * That answer is not a session: on `true` the caller returns it as it is, without
   * `processAuthResponse`, a `SignIn`/`Register` event, a session check or an error event. With a
   * code (`challenge_id`) on a PKCE app the verifier is kept for the code `/auth/validate` answers
   * with. A link step drops any verifier: that sign-in finishes on another page.
   */
  private handleEmailVerificationStep(
    response: PassflowAuthorizationResponse,
    operation: PassflowEmailVerificationOperation,
    email: string | undefined,
    pkce: Pick<PkcePair, 'verifier'> | undefined,
    scopes: string[],
  ): boolean {
    if (!isEmailVerificationStep(response)) {
      return false;
    }
    const challengeId = response.challenge_id || undefined;
    if (challengeId && pkce) {
      this.rememberPkceSignIn(pkce.verifier, scopes);
    } else {
      this.forgetPkceSignIn();
    }
    if (challengeId) {
      this.rememberEmailChallenge(challengeId, { operation, email, scopes, pkce: pkce !== undefined });
    }
    this.subscribeStore.notify(PassflowEvent.EmailVerificationRequired, { email, challengeId, operation });
    return true;
  }

  /** Adds a challenge at the newest end, dropping the oldest past `MAX_EMAIL_CHALLENGES`. */
  private rememberEmailChallenge(id: string, challenge: EmailChallenge): void {
    this.emailChallenges.delete(id);
    this.emailChallenges.set(id, challenge);
    for (const oldest of this.emailChallenges.keys()) {
      if (this.emailChallenges.size <= MAX_EMAIL_CHALLENGES) break;
      this.emailChallenges.delete(oldest);
    }
  }

  /**
   * Keeps the verifier in memory, which is where it is read from first. The copy
   * in sessionStorage is only for a redirect or reload during the second factor,
   * which would otherwise lose the sign-in.
   */
  private rememberPkceSignIn(verifier: string, scopes?: string[]): void {
    this.pendingPkce = { verifier, scopes, expiresAt: Date.now() + PENDING_PKCE_TIMEOUT_MS };
    if (typeof sessionStorage === 'undefined') {
      return;
    }
    try {
      sessionStorage.setItem(PENDING_PKCE_STORAGE_KEY, JSON.stringify(this.pendingPkce));
    } catch {
      // Disabled or full: the sign-in still completes unless the page goes away.
    }
  }

  private readPendingPkce(): PendingPkceSignIn | undefined {
    if (!this.pendingPkce && typeof sessionStorage !== 'undefined') {
      try {
        const stored = sessionStorage.getItem(PENDING_PKCE_STORAGE_KEY);
        this.pendingPkce = stored ? (JSON.parse(stored) as PendingPkceSignIn) : undefined;
      } catch {
        this.pendingPkce = undefined;
      }
    }
    if (this.pendingPkce && Date.now() >= this.pendingPkce.expiresAt) {
      this.forgetPkceSignIn();
    }
    return this.pendingPkce;
  }

  /** Whether a PKCE sign-in is waiting for the code its second factor answers with. */
  hasPendingPkceSignIn(): boolean {
    return this.readPendingPkce() !== undefined;
  }

  /** Drops the verifier of a pending sign-in. `TwoFactorService` calls this with its own state. */
  forgetPkceSignIn(): void {
    this.pendingPkce = undefined;
    if (typeof sessionStorage === 'undefined') {
      return;
    }
    try {
      sessionStorage.removeItem(PENDING_PKCE_STORAGE_KEY);
    } catch {
      // Nothing to do: it expires with the second factor.
    }
  }

  /**
   * Keeps a passwordless sign-in's proof key in memory, read from first, and in sessionStorage, so
   * a reload of this tab can still finish it. Never localStorage: only this tab finishes the sign-in.
   */
  private rememberPendingPasswordless(record: PendingPasswordlessSignIn): void {
    this.pendingPasswordless = record;
    if (typeof sessionStorage === 'undefined') {
      return;
    }
    try {
      sessionStorage.setItem(PENDING_PASSWORDLESS_STORAGE_KEY, JSON.stringify(record));
    } catch {
      // Disabled or full: the sign-in still completes unless the page goes away.
    }
  }

  private readPendingPasswordless(): PendingPasswordlessSignIn | undefined {
    if (!this.pendingPasswordless && typeof sessionStorage !== 'undefined') {
      try {
        const stored = sessionStorage.getItem(PENDING_PASSWORDLESS_STORAGE_KEY);
        this.pendingPasswordless = stored ? (JSON.parse(stored) as PendingPasswordlessSignIn) : undefined;
      } catch {
        this.pendingPasswordless = undefined;
      }
    }
    // Written as "not before" so an unreadable expiry counts as expired.
    if (this.pendingPasswordless && !(Date.now() < this.pendingPasswordless.expiresAt)) {
      this.forgetPendingPasswordless();
    }
    return this.pendingPasswordless;
  }

  private forgetPendingPasswordless(): void {
    this.pendingPasswordless = undefined;
    if (typeof sessionStorage === 'undefined') {
      return;
    }
    try {
      sessionStorage.removeItem(PENDING_PASSWORDLESS_STORAGE_KEY);
    } catch {
      // Nothing to do: it is dropped when read after its expiry.
    }
  }

  /** Keeps the verifier in memory, and in sessionStorage for the page the redirect lands on. */
  private rememberFederatedSlot(verifier: string, scopes: string[], provider?: string): void {
    this.federatedSlot = {
      verifier,
      scopes,
      expiresAt: Date.now() + FEDERATED_SLOT_TIMEOUT_MS,
      ...(provider ? { provider } : {}),
    };
    if (typeof sessionStorage === 'undefined') {
      return;
    }
    try {
      sessionStorage.setItem(FEDERATED_SLOT_STORAGE_KEY, JSON.stringify(this.federatedSlot));
    } catch {
      // Disabled or full: a popup still completes; a redirect lands with no slot and starts again.
    }
  }

  /** The slot, unless it has expired. An expired one stays until a newer start overwrites it. */
  private readFederatedSlot(): FederatedPkceSlot | undefined {
    if (!this.federatedSlot && typeof sessionStorage !== 'undefined') {
      try {
        const stored = sessionStorage.getItem(FEDERATED_SLOT_STORAGE_KEY);
        this.federatedSlot = stored ? (JSON.parse(stored) as FederatedPkceSlot) : undefined;
      } catch {
        this.federatedSlot = undefined;
      }
    }
    return this.federatedSlot && Date.now() < this.federatedSlot.expiresAt ? this.federatedSlot : undefined;
  }

  private forgetFederatedSlot(): void {
    this.federatedSlot = undefined;
    if (typeof sessionStorage === 'undefined') {
      return;
    }
    try {
      sessionStorage.removeItem(FEDERATED_SLOT_STORAGE_KEY);
    } catch {
      // Nothing to do: it expires on its own.
    }
  }

  /**
   * The proof key for a sign-in on a PKCE app, undefined on any other app.
   *
   * It is sent whether or not the sign-in has a parent: the parent is added to
   * the request outside this SDK, so it is not visible here, and `pkce.Challenge`
   * on the server wants it under a device parent and ignores it under an OIDC one.
   * When the setting cannot be read the sign-in goes out without a challenge, and
   * a PKCE app refuses it with its own error.
   */
  private async startPkce(): Promise<PkcePair | undefined> {
    let enabled = false;
    try {
      enabled = (await this.readPkceEnabled?.()) ?? false;
    } catch (error) {
      getDefaultLogger().warn('Passflow: could not read the app settings, so this sign-in sends no PKCE challenge', error);
      return undefined;
    }
    return enabled ? createPkcePair() : undefined;
  }

  /**
   * Swaps a code in a sign-in's answer for what the code stands for; any other
   * answer passes through. That can still be a 2FA token: the server re-runs its
   * gate at the exchange unless the code records a passed second factor.
   */
  private async exchangeCode(
    response: PassflowAuthorizationResponse,
    pkce: PkcePair | undefined,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    if (!response.code || !pkce) {
      return response;
    }
    return await this.authApi.pkceExchange(response.code, pkce.verifier, ...optionArg(options));
  }

  /**
   * Finishes a PKCE sign-in whose code came from its second factor: redeems the
   * code with the first factor's verifier and applies the tokens. `TwoFactorService`
   * is the caller, and clears the pending state once this has succeeded.
   * `beforeSignIn` is awaited after the code is redeemed: see `completeSecondFactor`.
   */
  async completePkceSignIn(code: string, beforeSignIn?: BeforeSignIn): Promise<PassflowAuthorizationResponse> {
    const pending = this.readPendingPkce();
    if (!pending) {
      throw new Error(VERIFIER_GONE_MESSAGE);
    }
    const scopes = pending.scopes ?? this.scopes;
    const tokens = await this.authApi.pkceExchange(code, pending.verifier);
    await this.completeSecondFactor(tokens, scopes, beforeSignIn);
    return tokens;
  }

  /**
   * Applies tokens that were issued outside this service, honouring the delivery
   * mode: this is the one place they reach the BFF and browser storage, so no
   * caller saves them itself. An answer that carries no tokens is left alone.
   * `beforeSignIn` is awaited whatever the answer carries: see `completeSecondFactor`.
   */
  async applyTokens(tokens: Tokens, beforeSignIn?: BeforeSignIn): Promise<void> {
    const response = tokens as PassflowAuthorizationResponse;
    // Read before the wait: the pending record can expire during it.
    const scopes = response.scopes ?? this.readPendingPkce()?.scopes ?? this.scopes;
    if (!this.hostedSession && !response.access_token && !response.id_token && !response.token_delivery) {
      await this.waitBeforeSignIn(response, false, beforeSignIn);
      return;
    }
    await this.completeSecondFactor(response, scopes, beforeSignIn);
  }

  /**
   * Applies a second factor's answer and awaits `beforeSignIn`. With cookie delivery the session is stored
   * first, because the cookies are set with the answer: a page left during the wait stays signed in. In
   * every other mode nothing is stored until `beforeSignIn` settles.
   */
  private async completeSecondFactor(
    response: PassflowAuthorizationResponse,
    scopes: string[],
    beforeSignIn?: BeforeSignIn,
  ): Promise<void> {
    if (this.deliversByCookie(response)) {
      await this.completeAuthResponse(response, scopes);
      await this.waitBeforeSignIn(response, true, beforeSignIn);
    } else {
      await this.waitBeforeSignIn(response, false, beforeSignIn);
      await this.completeAuthResponse(response, scopes);
    }
  }

  /**
   * Awaits `beforeSignIn` and takes the seconds it took off `expires_in`, which counts from the server's answer.
   * Rejects when a sign-out or another sign-in came during the wait.
   */
  private async waitBeforeSignIn(
    response: PassflowAuthorizationResponse,
    sessionStored: boolean,
    beforeSignIn?: BeforeSignIn,
  ): Promise<void> {
    if (!beforeSignIn) return;
    const startedAt = Date.now();
    const { generation } = this.refresh;
    await beforeSignIn(sessionStored);
    if (this.refresh.generation !== generation) {
      throw new Error('The session changed while the sign-in waited. Sign in again.');
    }
    if (typeof response.expires_in === 'number') {
      response.expires_in = Math.max(0, response.expires_in - Math.floor((Date.now() - startedAt) / 1000));
    }
  }

  /**
   * Emits `SignIn` for a sign-in its second factor finished, then runs the session check. With
   * `hostedSession: true`: only when the answer made a session, and the device key is enrolled after it.
   */
  async notifySignedIn(tokens: Tokens): Promise<void> {
    if (this.hostedSession && !(tokens as PassflowAuthorizationResponse).hosted_session) return;
    this.subscribeStore.notify(PassflowEvent.SignIn, {
      tokens,
      parsedTokens: this.tokenCacheService.getParsedTokens(),
    });
    if (this.deviceKey && this.hostedSession?.sessionAppId()) await this.enrolDeviceKey().catch(() => undefined);
    await this.submitSessionCheck();
  }

  /**
   * Forward tokens to BFF server for httpOnly cookie storage
   */
  private async forwardTokensToBFF(tokens: PassflowAuthorizationResponse): Promise<void> {
    if (!this.tokenExchangeConfig?.callbackUrl) {
      return;
    }
    const response = await fetch(this.tokenExchangeConfig.callbackUrl, {
      method: 'POST',
      credentials: 'include', // Include/set httpOnly cookies
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        id_token: tokens.id_token,
        expires_in: tokens.expires_in,
      }),
    });

    if (!response.ok) {
      throw new Error(`BFF token storage failed: ${response.status}`);
    }
  }

  async signIn(payload: PassflowSignInPayload, options?: PassflowAuthOptions): Promise<PassflowAuthorizationResponse> {
    // Validate input before API call
    if ('email' in payload && payload.email) {
      if (!isValidEmail(payload.email)) {
        const error = new Error('Invalid email format');
        const errorPayload: OperationErrorPayload = {
          operation: 'sign-in',
          message: 'Invalid email format',
          originalError: error,
          code: 'VALIDATION_ERROR',
        };
        notifyError(this.subscribeStore, errorPayload);
        throw error;
      }
    }

    if ('username' in payload && payload.username) {
      if (!isValidUsername(payload.username)) {
        const error = new Error(
          'Invalid username format. Username must be 3-30 characters and contain only letters, numbers, underscores, and hyphens',
        );
        const errorPayload: OperationErrorPayload = {
          operation: 'sign-in',
          message:
            'Invalid username format. Username must be 3-30 characters and contain only letters, numbers, underscores, and hyphens',
          originalError: error,
          code: 'VALIDATION_ERROR',
        };
        notifyError(this.subscribeStore, errorPayload);
        throw error;
      }
    }

    if ('phone' in payload && payload.phone) {
      if (!isValidPhoneNumber(payload.phone)) {
        const error = new Error('Invalid phone number format. Phone must be in E.164 format (e.g., +12345678901)');
        const errorPayload: OperationErrorPayload = {
          operation: 'sign-in',
          message: 'Invalid phone number format. Phone must be in E.164 format (e.g., +12345678901)',
          originalError: error,
          code: 'VALIDATION_ERROR',
        };
        notifyError(this.subscribeStore, errorPayload);
        throw error;
      }
    }

    this.subscribeStore.notify(PassflowEvent.SignInStart, { email: payload.email });
    const deviceId = this.deviceService.getDeviceId();
    const os = getOSFromDeviceType(this.platform.getDeviceType());
    payload.scopes = payload.scopes ?? this.scopes;

    try {
      const pkce = await this.startPkce();
      const signInPayload = pkce ? { ...payload, code_challenge: pkce.challenge } : payload;
      // Without a proof the call carries exactly the arguments it always did.
      const proof = await this.signInProof();
      const answer = proof
        ? await this.authApi.signIn(signInPayload, deviceId, os, options, proof)
        : await this.authApi.signIn(signInPayload, deviceId, os, ...optionArg(options));
      if (this.handleEmailVerificationStep(answer, 'sign-in', payload.email, pkce, payload.scopes)) {
        return answer;
      }
      if (this.handlePendingSecondFactor(answer, payload.email, pkce, payload.scopes)) {
        return answer;
      }

      const response = await this.exchangeCode(answer, pkce, options);
      if (this.handlePendingSecondFactor(response, payload.email)) {
        return response;
      }

      if (!(await this.processAuthResponse(response, payload.scopes))) return response;
      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens: response,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
      });
      await this.submitSessionCheck();
      return response;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'sign-in',
        message: error instanceof Error ? error.message : 'Sign in failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  async signUp(payload: PassflowSignUpPayload, options?: PassflowAuthOptions): Promise<PassflowAuthorizationResponse> {
    // Validate user input before API call
    if (payload.user.email && !isValidEmail(payload.user.email)) {
      const error = new Error('Invalid email format');
      const errorPayload: OperationErrorPayload = {
        operation: 'sign-up',
        message: 'Invalid email format',
        originalError: error,
        code: 'VALIDATION_ERROR',
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }

    if (payload.user.phone_number && !isValidPhoneNumber(payload.user.phone_number)) {
      const error = new Error('Invalid phone number format. Phone must be in E.164 format (e.g., +12345678901)');
      const errorPayload: OperationErrorPayload = {
        operation: 'sign-up',
        message: 'Invalid phone number format. Phone must be in E.164 format (e.g., +12345678901)',
        originalError: error,
        code: 'VALIDATION_ERROR',
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }

    this.subscribeStore.notify(PassflowEvent.RegisterStart, { email: payload.user.email });
    payload.scopes = payload.scopes ?? this.scopes;
    payload.create_tenant = this.createTenantForNewUser;

    try {
      const pkce = await this.startPkce();
      const answer = await this.authApi.signUp(
        pkce ? { ...payload, code_challenge: pkce.challenge } : payload,
        ...optionArg(options),
      );
      if (this.handleEmailVerificationStep(answer, 'sign-up', payload.user.email, pkce, payload.scopes)) {
        return answer;
      }
      if (this.handlePendingSecondFactor(answer, payload.user.email, pkce, payload.scopes)) {
        return answer;
      }

      const response = await this.exchangeCode(answer, pkce, options);
      if (this.handlePendingSecondFactor(response, payload.user.email)) {
        return response;
      }

      if (!(await this.processAuthResponse(response, payload.scopes))) return response;
      this.notifyRegisteredAndSignedIn(response);
      await this.submitSessionCheck();
      return response;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'sign-up',
        message: error instanceof Error ? error.message : 'Sign up failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  async passwordlessSignIn(
    payload: PassflowPasswordlessSignInPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowPasswordlessResponse> {
    // Validate input before API call
    if (payload.email && !isValidEmail(payload.email)) {
      const error = new Error('Invalid email format');
      const errorPayload: OperationErrorPayload = {
        operation: 'passwordless.start',
        message: 'Invalid email format',
        originalError: error,
        code: 'VALIDATION_ERROR',
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }

    if (payload.phone && !isValidPhoneNumber(payload.phone)) {
      const error = new Error('Invalid phone number format. Phone must be in E.164 format (e.g., +12345678901)');
      const errorPayload: OperationErrorPayload = {
        operation: 'passwordless.start',
        message: 'Invalid phone number format. Phone must be in E.164 format (e.g., +12345678901)',
        originalError: error,
        code: 'VALIDATION_ERROR',
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }

    this.subscribeStore.notify(PassflowEvent.SignInStart, { email: payload.email });
    const scopes = payload.scopes ?? this.scopes;
    const deviceId = this.deviceService.getDeviceId();
    const os = getOSFromDeviceType(this.platform.getDeviceType());

    try {
      const pkce = await this.startPkce();
      // A copy, never the caller's object: callers spread this payload into a URL, and the
      // challenge is the secret that polls for this sign-in.
      const response = await this.authApi.passwordlessSignIn(
        { ...payload, scopes, ...(pkce ? { code_challenge: pkce.challenge } : {}) },
        deviceId,
        os,
        ...optionArg(options),
      );
      // An unknown user is answered with an empty id, and there is nothing to finish.
      if (pkce && response.challenge_id) {
        this.rememberPendingPasswordless({
          challengeId: response.challenge_id,
          verifier: pkce.verifier,
          codeChallenge: pkce.challenge,
          matchCode: response.match_code,
          email: payload.email,
          scopes,
          expiresAt: new Date(response.expires_at).getTime(),
        });
      } else {
        this.forgetPendingPasswordless();
      }
      // Don't emit SignIn event yet since this is just the first step (magic link sent)
      // We'll emit SignIn when passwordlessSignInComplete is called
      return response;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'passwordless.start',
        message: error instanceof Error ? error.message : 'Failed to send passwordless sign-in link',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  async passwordlessSignInComplete(
    payload: PassflowPasswordlessSignInCompletePayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowValidationResponse> {
    this.subscribeStore.notify(PassflowEvent.SignInStart, {});
    payload.scopes = payload.scopes ?? this.scopes;
    payload.device = this.deviceService.getDeviceId();

    // No record is not an error here: a parent magic link opens on another device without one.
    const pending = this.readPendingPasswordless();
    const record = pending?.challengeId === payload.challenge_id ? pending : undefined;
    let answered = false;

    try {
      const answer = await this.authApi.passwordlessSignInComplete(payload, ...optionArg(options));
      answered = true;
      if (this.handlePendingSecondFactor(answer, record?.email, record && { verifier: record.verifier }, record?.scopes)) {
        this.forgetPendingPasswordless();
        return answer;
      }

      let exchanged: PassflowAuthorizationResponse = answer;
      if (answer.code) {
        if (!record) {
          throw new Error(VERIFIER_GONE_MESSAGE);
        }
        exchanged = await this.authApi.pkceExchange(answer.code, record.verifier, ...optionArg(options));
        if (this.handlePendingSecondFactor(exchanged)) {
          this.forgetPendingPasswordless();
          return { ...exchanged, redirect_url: answer.redirect_url ?? '' };
        }
      }

      // The redirect is on the code's answer: the exchange returns only tokens.
      const redirect = this.redirectOf(answer, exchanged);
      const response = redirect ? { ...exchanged, redirect_url: redirect } : exchanged;
      const completed = await this.processAuthResponse(response, record?.scopes ?? payload.scopes);
      this.forgetPendingPasswordless();
      if (!completed) return { ...response, redirect_url: redirect ?? '' };
      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens: response,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
      });
      await this.submitSessionCheck();
      return { ...response, redirect_url: redirect ?? '' };
    } catch (error) {
      // A refused answer, such as a wrong OTP, keeps the record. Once the server has answered,
      // the row is spent and the user starts again.
      if (answered) {
        this.forgetPendingPasswordless();
      }
      const errorPayload: OperationErrorPayload = {
        operation: 'passwordless.complete',
        message: error instanceof Error ? error.message : 'Passwordless sign in failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  /**
   * Waits for the magic-link sign-in this tab started to be approved on another device, polling
   * every 3 s until its expiry. Network errors, 429, 5xx and unreadable answers keep polling.
   *
   * Aborting rejects with `signal.reason` and keeps the record, so a later call can wait again.
   * Once the server has answered `approved` the row is spent, and the exchange finishes regardless
   * of the signal.
   *
   * @throws The verifier-gone error when this tab's record does not name `challengeId`, or stops
   * naming it (sign-out, new start). A `PassflowError` on a 4xx answer other than 429 or a failed exchange.
   */
  async waitForPasswordlessSignIn(challengeId: string, options?: { signal?: AbortSignal }): Promise<PasswordlessWaitResult> {
    const signal = options?.signal;
    try {
      const record = this.readPendingPasswordless();
      if (record?.challengeId !== challengeId) {
        throw new Error(VERIFIER_GONE_MESSAGE);
      }
      for (;;) {
        if (signal?.aborted) {
          throw signal.reason;
        }
        if (Date.now() >= record.expiresAt) {
          this.forgetPendingPasswordless();
          return { status: 'expired' };
        }
        if (this.readPendingPasswordless()?.challengeId !== challengeId) {
          throw new Error(VERIFIER_GONE_MESSAGE);
        }

        let answer: PassflowPasswordlessStatusResponse | undefined;
        try {
          answer = await this.authApi.passwordlessStatus(
            { challenge_id: challengeId, code_challenge: record.codeChallenge },
            { signal },
          );
        } catch (error) {
          if (signal?.aborted) {
            throw signal.reason;
          }
          if (error instanceof PassflowError && error.status >= 400 && error.status < 500 && error.status !== 429) {
            this.forgetPendingPasswordless();
            throw error;
          }
          if (error instanceof PassflowError && error.id === HOSTED_SESSION_UNEXPECTED_TOKENS_ERROR_ID) {
            this.forgetPendingPasswordless();
            throw error;
          }
        }

        if (answer?.status === 'denied' || answer?.status === 'expired' || answer?.status === 'completed') {
          this.forgetPendingPasswordless();
          return { status: answer.status };
        }
        if (answer?.status === 'approved' && answer.code) {
          return await this.finishApprovedPasswordless(this.authApi.pkceExchange(answer.code, record.verifier), record);
        }
        // Under an OIDC parent the approved row ends the parent sign-in: the answer is the
        // relying party's redirect or form, or a 2FA token when a second factor is owed.
        if (answer && answer.status === undefined && answer.tfa_token) {
          // Without a parent the factor answers a code, which is exchanged with this sign-in's verifier.
          this.handlePendingSecondFactor(answer, record.email, { verifier: record.verifier }, record.scopes);
          this.forgetPendingPasswordless();
          return { status: 'second-factor-required' };
        }
        if (this.hostedSession && answer && answer.status === undefined && answer.hosted_session) {
          return await this.finishApprovedPasswordless(Promise.resolve(answer), record);
        }
        if (answer && answer.status === undefined && answer.form_post) {
          this.forgetPendingPasswordless();
          return { status: 'signed-in', tokens: { form_post: answer.form_post } };
        }
        if (answer && answer.status === undefined && answer.redirect_url) {
          this.forgetPendingPasswordless();
          return { status: 'signed-in', tokens: { redirect_url: answer.redirect_url } };
        }
        await sleepUntilAborted(PASSWORDLESS_POLL_INTERVAL_MS, signal);
      }
    } catch (error) {
      // The caller's own abort is not a failure, so it gets no `Error` event.
      if (signal?.aborted && error === signal.reason) {
        throw error;
      }
      const errorPayload: OperationErrorPayload = {
        operation: 'passwordless.wait',
        message: error instanceof Error ? error.message : 'Waiting for the passwordless sign-in failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  /** Ends the wait with what an approved row stands for. The row is spent, so the record goes whatever happens here. */
  private async finishApprovedPasswordless(
    answer: Promise<PassflowAuthorizationResponse>,
    record: PendingPasswordlessSignIn,
  ): Promise<PasswordlessWaitResult> {
    try {
      const tokens = await answer;
      if (this.handlePendingSecondFactor(tokens, record.email)) {
        this.forgetPendingPasswordless();
        return { status: 'second-factor-required' };
      }
      const completed = await this.completeAuthResponse(tokens, record.scopes);
      this.forgetPendingPasswordless();
      if (!completed) return { status: 'signed-in', tokens };
      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
      });
      await this.submitSessionCheck();
      return { status: 'signed-in', tokens };
    } catch (error) {
      this.forgetPendingPasswordless();
      throw error;
    }
  }

  /** The match code to show, when this tab's record names that challenge and holds one. */
  getPendingPasswordlessSignIn(challengeId: string): { matchCode: string; expiresAt: number } | undefined {
    const record = this.readPendingPasswordless();
    if (record?.challengeId !== challengeId || !record.matchCode) {
      return undefined;
    }
    return { matchCode: record.matchCode, expiresAt: record.expiresAt };
  }

  /** What the approving device shows about a waiting sign-in. It changes nothing on the server. */
  checkRedirectUrl(url: string): Promise<string> {
    return this.authApi.checkRedirectUrl(url);
  }

  async getPasswordlessApproval(challengeId: string): Promise<PasswordlessApprovalInfo> {
    try {
      return await this.authApi.passwordlessApprovalInfo({ challenge_id: challengeId });
    } catch (error) {
      this.reportApprovalFailure(error);
      throw error;
    }
  }

  /** Approves or denies a waiting sign-in. `matchCode` is the code shown in the tab that started it. */
  async decidePasswordlessApproval(challengeId: string, otp: string, approve: boolean, matchCode?: string): Promise<void> {
    try {
      await this.authApi.passwordlessApprovalDecide({ challenge_id: challengeId, otp, approve, match_code: matchCode });
    } catch (error) {
      this.reportApprovalFailure(error);
      throw error;
    }
  }

  private reportApprovalFailure(error: unknown): void {
    const errorPayload: OperationErrorPayload = {
      operation: 'passwordless.approval',
      message: error instanceof Error ? error.message : 'Passwordless approval failed',
      originalError: error,
      code: error instanceof PassflowError ? error.id : undefined,
    };
    notifyError(this.subscribeStore, errorPayload);
  }

  /**
   * Finishes a sign-up, sign-in or password change that answered with an emailed code
   * (`email_verification_required` with a `challenge_id`): posts the code to `/auth/validate`, then
   * continues like `signIn`. Emits `Register` for a sign-up's challenge and `SignIn` otherwise
   * (an unknown id included), `TwoFactorRequired` when a second factor is owed, and one `Error`
   * on failure. Emits no Start event: the code step's `EmailVerificationRequired` ended that one.
   */
  async verifyEmailCode(payload: PassflowEmailCodePayload): Promise<PassflowAuthorizationResponse> {
    const challenge = this.emailChallenges.get(payload.challenge_id);
    const email = challenge?.email;

    try {
      // A challenge that left no verifier ignores one from another sign-in. One that left a
      // verifier needs it before the code is spent: without it a sign-up would create the
      // account and get no session. An unknown id takes whatever is pending.
      const pending = challenge?.pkce === false ? undefined : this.readPendingPkce();
      if (challenge?.pkce && !pending) {
        throw new Error(VERIFIER_GONE_MESSAGE);
      }

      const answer = await this.authApi.validateEmailCode(payload);
      // A 200 spends the row, whatever comes next.
      this.emailChallenges.delete(payload.challenge_id);
      const scopes = pending?.scopes ?? challenge?.scopes ?? this.scopes;

      // Not expected, but a second code step is handled like the first.
      if (this.handleEmailVerificationStep(answer, challenge?.operation ?? 'sign-in', email, pending, scopes)) {
        return answer;
      }
      // A second factor is owed: the verifier is remembered again, so it lasts as long as the factor.
      if (this.handlePendingSecondFactor(answer, email, pending, scopes)) {
        return answer;
      }

      let exchanged: PassflowAuthorizationResponse = answer;
      if (answer.code) {
        if (!pending) {
          throw new Error(VERIFIER_GONE_MESSAGE);
        }
        exchanged = await this.authApi.pkceExchange(answer.code, pending.verifier);
        if (this.handlePendingSecondFactor(exchanged, email)) {
          return this.withHostedRedirect(answer, exchanged);
        }
      }

      // A reset row's redirect is on the code's answer: the exchange returns only tokens.
      const redirect = this.redirectOf(answer, exchanged);
      const response = redirect ? { ...exchanged, redirect_url: redirect } : exchanged;
      const completed = await this.processAuthResponse(response, scopes);
      this.forgetPkceSignIn();
      if (!completed) return response;
      if (challenge?.operation === 'sign-up') {
        this.notifyRegisteredAndSignedIn(response);
      } else {
        this.subscribeStore.notify(PassflowEvent.SignIn, {
          tokens: response,
          parsedTokens: this.tokenCacheService.getParsedTokens(),
        });
      }
      await this.submitSessionCheck();
      return response;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'email-verification.complete',
        message: error instanceof Error ? error.message : 'Email verification failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  /**
   * Signs this tab out under the refresh lock: stops this tab's refresh callers and
   * retry timer, waits at most 5 s for the lock (a request already in flight lands first), posts
   * `signed-out` to the other tabs, calls the logout API with the NEWEST stored refresh token (best
   * effort), then deletes the stored tokens, id token and CSRF token and clears the token cache.
   *
   * In cookie mode only the server can clear the cookies, so the logout request goes first: when it
   * fails this rejects, no other tab is told and nothing local is deleted. `requestSent`: the server
   * has cleared them already, so no request is sent.
   *
   * In cookie and BFF mode, when another user has signed in in another tab, the cookies and the stored ID
   * token are theirs: only this tab ends, with no request.
   *
   * When the page is left before this is done, or the logout request got no answer, `logOutOnLeave()` finishes
   * the logout.
   *
   * Emits no `SignOut`: `Passflow.logOut()` emits exactly one, after this resolves.
   *
   * @param postLogoutRedirectUri - sent as `post_logout_redirect_uri` in the logout request. After a
   * hosted sign-in the address the hosted sign-in landed on is sent when this is not set
   * @returns the `sub` of the session that ended, when known, and the SAML identity provider's
   * logout address when the logout answer carried one
   */
  async logOut(
    postLogoutRedirectUri?: string,
    { requestSent = false }: { requestSent?: boolean } = {},
  ): Promise<{ userId?: string; samlLogoutUrl?: string }> {
    const userId = this.refresh.identity();
    let samlLogoutUrl: string | undefined;
    // Read before clearLocalSession deletes the hosted sign-in record.
    const returnTo = postLogoutRedirectUri ?? this.hostedLanding();
    const cookieMode = this.refreshMode() === 'cookie';
    let left = false;
    // A request that got no answer is sent once more: a browser can cancel it before `pagehide`.
    const endCookieSession = async () => {
      try {
        samlLogoutUrl = httpAddress((await this.authApi.cookieLogOut(returnTo))?.saml_logout_url);
      } catch (error) {
        // Not when another user has signed in in another tab meanwhile: the cookies are theirs then.
        if (httpStatusOf(error) === undefined && !left && !this.refresh.heldByAnotherUser()) {
          this.authApi.logOutOnLeave({ cookies: true });
        }
        throw error;
      }
    };
    const cleanup = async (newest?: string) => {
      // A page that was left has sent its logout, and has no tokens any more.
      if (!cookieMode && !left) samlLogoutUrl = await this.callLogoutApi(newest, returnTo, () => left);
      this.forgetPkceSignIn();
      this.forgetPendingPasswordless();
      this.emailChallenges.clear();
      this.clearLocalSession();
    };
    const stopWatching = this.platform.onPageHide?.(() => {
      left = true;
      this.logOutOnLeave(cookieMode, requestSent);
    });
    try {
      await this.refresh.signOut(cleanup, cookieMode && !requestSent ? endCookieSession : undefined);
    } finally {
      stopWatching?.();
    }
    return { userId, samlLogoutUrl };
  }

  /**
   * The page is being left before `logOut()` is done, and its requests may end with it: sends the logout
   * once more in a way that outlives the page, and signs out here as `resetSession()` does. A cookie
   * app's local state stays, as after a logout request that failed: nobody can read this one's answer.
   */
  private logOutOnLeave(cookieMode: boolean, requestSent: boolean): void {
    if (cookieMode) {
      if (!requestSent && !this.refresh.heldByAnotherUser()) this.authApi.logOutOnLeave({ cookies: true });
      return;
    }
    this.refresh.signOutNow(() => {
      if (this.tokenDeliveryManager.isBFFMode() && this.tokenExchangeConfig?.logoutUrl) {
        fetch(this.tokenExchangeConfig.logoutUrl, { method: 'POST', credentials: 'include', keepalive: true }).catch(
          () => undefined,
        );
      } else {
        const tokens = this.storageManager.getTokens();
        this.authApi.logOutOnLeave({ cookies: false, tokens, deviceId: this.storageManager.getDeviceId() });
      }
      this.forgetPkceSignIn();
      this.forgetPendingPasswordless();
      this.emailChallenges.clear();
      this.clearLocalSession();
    });
  }

  /**
   * `Passflow.reset()`: the same local sign-out, synchronously, with no
   * API call and no lock. Emits no `SignOut`; the caller emits one.
   *
   * @returns the `sub` of the session that ended, when known
   */
  resetSession(): string | undefined {
    const userId = this.refresh.identity();
    this.refresh.signOutNow(() => {
      this.emailChallenges.clear();
      this.clearLocalSession();
    });
    return userId;
  }

  /**
   * Where the page goes to end the hosted login's own session, when this browser still has a hosted
   * sign-in from the app; undefined otherwise. The hosted login keeps a session cookie on the Passflow
   * host that only a top-level visit to `/oidc/end_session` can end. With the stored ID token as
   * `id_token_hint` the server ends it at once and redirects to `post_logout_redirect_uri`, which
   * must match one of the app's registered redirect URLs: by default the address the hosted
   * sign-in landed on. Read before `logOut()`, which deletes what it is built from.
   *
   * When another user has signed in in the app itself since, the hint is the ID token of the hosted
   * sign-in, never the stored user's. Without that ID token, and in a cookie app, there is no address.
   *
   * The hosted login is on the ID token's issuer. A cookie app's `url` can be another host, so in
   * cookie mode the address comes from the token, and without a readable one there is none.
   */
  hostedEndSessionUrl(postLogoutRedirectUri?: string): string | undefined {
    const cookieMode = this.refreshMode() === 'cookie';
    let landedOn = this.hostedLanding();
    let idToken = this.storageManager.getToken(TokenType.id_token) ?? this.storageManager.getIdToken();
    if (!landedOn && !cookieMode) {
      // Another user's hosted sign-in: only its own ID token can name that session.
      idToken = this.storageManager.getHostedIdToken();
      if (idToken) landedOn = this.storageManager.getHostedSignIn();
    }
    if (!landedOn) return undefined;
    const base = cookieMode ? this.idTokenIssuer() : this.url;
    if (!base) return undefined;
    const params: Record<string, string> = { post_logout_redirect_uri: postLogoutRedirectUri ?? landedOn };
    if (this.appId) params.client_id = this.appId;
    if (idToken) params.id_token_hint = idToken;
    return `${base.replace(/\/+$/, '')}/oidc/end_session?${new URLSearchParams(params)}`;
  }

  /** Records a completed hosted sign-in. In BFF mode without the ID token: the page keeps no token of it there. */
  recordHostedSignIn(returnUrl: string, tokens: Tokens): void {
    const idToken = this.tokenDeliveryManager.isBFFMode() ? undefined : tokens.id_token;
    this.storageManager.setHostedSignIn(returnUrl, tokensSubject(tokens), idToken);
  }

  /** Where the stored user's hosted sign-in landed. Another user can have signed in in the app since. */
  private hostedLanding(): string | undefined {
    return this.storageManager.getHostedSignIn(tokensSubject(this.storageManager.getTokens()));
  }

  /** The `iss` of the stored cookie-mode ID token, when it is an http or https URL. */
  private idTokenIssuer(): string | undefined {
    const idToken = this.storageManager.getIdToken();
    if (!idToken) return undefined;
    try {
      return httpAddress(parseToken(idToken).iss);
    } catch {
      return undefined;
    }
  }

  /**
   * The logout API call. Server-side cleanup is best effort: every failure is ignored.
   *
   * @param hasLeft - whether the page has been left, which sends the logout itself
   * @returns the answer's `saml_logout_url` when it is an http or https URL
   */
  private async callLogoutApi(
    newestRefreshToken: string | undefined,
    postLogoutRedirectUri: string | undefined,
    hasLeft: () => boolean,
  ): Promise<string | undefined> {
    // BFF mode: call BFF logout endpoint to clear httpOnly cookies
    if (this.tokenDeliveryManager.isBFFMode() && this.tokenExchangeConfig?.logoutUrl) {
      try {
        await fetch(this.tokenExchangeConfig.logoutUrl, {
          method: 'POST',
          credentials: 'include', // Include httpOnly cookies
          keepalive: true, // Outlives the page
        });
      } catch (_error) {
        // Network error during logout - ignore and continue with local cleanup
      }
      return undefined;
    }
    // JSON mode, or BFF with no `logoutUrl`: the newest stored refresh token, read under the lock.
    const refreshToken = newestRefreshToken ?? this.storageManager.getToken(TokenType.refresh_token);
    const deviceId = this.storageManager.getDeviceId();
    // Read before the request: another user can sign in in another tab while it is under way.
    const tokens = this.storageManager.getTokens();
    try {
      const response = await this.authApi.logOut(deviceId, refreshToken, !this.appId, postLogoutRedirectUri);
      return response.status === 'ok' ? httpAddress(response.saml_logout_url) : undefined;
    } catch (error) {
      // Local cleanup follows whatever the answer. With none, the browser may have cancelled the request because
      // the page is being left, before `pagehide`: sent once more, in a way that outlives the page. A page that
      // was left has sent it already.
      if (httpStatusOf(error) === undefined && !hasLeft()) {
        this.authApi.logOutOnLeave({ cookies: false, tokens, deviceId });
      }
      return undefined;
    }
  }

  /** Deletes every local trace of the session (both delivery modes) and clears the token cache. */
  private clearLocalSession(): void {
    this.storageManager.deleteTokens();
    this.tokenDeliveryManager.reset();
    this.tokenCacheService.setTokensCache(undefined);
    this.tokenCacheService.stopTokenCheck?.();
  }

  /**
   * The session and user identity this client currently holds, or `undefined`
   * when none is readable.
   *
   * Read from the stored access token's claims, which is the same source every
   * other client-side session fact comes from. In a delivery mode that keeps
   * the access token out of reach — a cookie-mode or BFF session — there is
   * nothing to read and the answer is `undefined`.
   */
  readSessionPin(): UpgradeSessionPin | undefined {
    try {
      const token = this.storageManager.getToken(TokenType.access_token);
      if (!token) {
        return undefined;
      }
      return readSessionPin(parseToken(token) as { sub?: unknown; sid?: unknown });
    } catch {
      return undefined;
    }
  }

  /**
   * Refuses to APPLY tokens that belong to a different principal (§13.4
   * revision 6 / H2).
   *
   * Called immediately before the rotated tokens are written, which is the only
   * place the check cannot be bypassed: the epoch guard around `prepare` and
   * `commit` runs before the server call, and token application happens after
   * it returns, so a logout and re-login in between let user A's flight write
   * over user B's session.
   *
   * It throws `UpgradeSessionChangedError`, so the elevation terminates as
   * §13.3's `session changed mid-flight` on every surface — the outcome class
   * itself, not a transport failure that happens to carry the kind: this is the
   * only entry point into token application, so a caller holding the promise
   * directly (`AuthService.refreshToken`) must see the same `code` a waiter
   * behind the controller does. It does NOT invalidate
   * anything: `setSessionInvalid()` runs off a positive allow-list elsewhere,
   * and the live user is never logged out as a side effect of someone else's
   * abandoned flight. Fail-closed on token application, fail-open on session
   * state — two different axes.
   */
  private assertSessionPin(pin: UpgradeSessionPin | undefined): void {
    if (!pin) {
      // No pin was captured when the flight started, which means this delivery
      // mode exposes no readable identity at all. There is nothing to compare,
      // so the epoch guard is the only protection in force — stated, not
      // silently assumed.
      return;
    }
    if (sessionPinMatches(pin, this.readSessionPin())) {
      return;
    }
    // biome-ignore lint/suspicious/noConsole: §13.4 revision 6 / C41 requires one visible `warn` on this path. A discarded elevation that left no trace is indistinguishable from a feature that silently never fired, and this is the fail-open diagnostic rule the whole module is built on.
    console.warn(
      '[passflow] the session or user changed while a step-up upgrade was in flight; the elevated tokens were discarded and the live session was left untouched.',
    );
    throw new UpgradeSessionChangedError('The session changed during verification, so the elevated tokens were discarded');
  }

  /** The delivery mode the refresh transport sends in. BFF without a refresh URL has no endpoint: JSON, as before. */
  private refreshMode(): 'json' | 'cookie' | 'bff' {
    if (this.tokenDeliveryManager.isBFFMode() && this.tokenExchangeConfig?.refreshUrl) return 'bff';
    if (this.tokenDeliveryManager.isCookieMode()) return 'cookie';
    return 'json';
  }

  /**
   * The controller's events, onto the store. Only `notify` is used (plus the error dedupe), so a
   * store double with `notify` alone works.
   */
  private createRefreshEmit(): RefreshEmit {
    return <E extends keyof RefreshEventMap>(event: E, payload: RefreshEventMap[E]): void => {
      const store = this.subscribeStore;
      switch (event) {
        case 'refresh': {
          const { tokens, source } = payload as RefreshEventMap['refresh'];
          // Another tab renewed the cookies this tab shares.
          if (source === 'adopted' && this.refreshMode() === 'cookie') this.tokenDeliveryManager.setSessionValid();
          store.notify(PassflowEvent.Refresh, { tokens, parsedTokens: this.tokenCacheService.getParsedTokens(), source });
          return;
        }
        case 'signin': {
          const { tokens, origin } = payload as RefreshEventMap['signin'];
          store.notify(PassflowEvent.SignIn, { tokens, parsedTokens: this.tokenCacheService.getParsedTokens(), origin });
          return;
        }
        case 'error':
          notifyError(store, payload as RefreshEventMap['error']);
          return;
        case 'refresh:start':
          store.notify(PassflowEvent.RefreshStart, {});
          return;
        case 'token-cache-expired':
          store.notify(PassflowEvent.TokenCacheExpired, payload as RefreshEventMap['token-cache-expired']);
          return;
        case 'refresh:failing':
          store.notify(PassflowEvent.RefreshFailing, payload as RefreshEventMap['refresh:failing']);
          return;
        case 'refresh:recovered':
          store.notify(PassflowEvent.RefreshRecovered, payload as RefreshEventMap['refresh:recovered']);
          return;
        case 'session:expired':
          store.notify(PassflowEvent.SessionExpired, payload as RefreshEventMap['session:expired']);
          return;
        case 'signout':
          store.notify(PassflowEvent.SignOut, payload as RefreshEventMap['signout']);
          return;
        default:
          getDefaultLogger().warn(`[passflow] Unknown refresh event: ${String(event)}`);
      }
    };
  }

  /**
   * One refresh request in the current delivery mode, with no events and no saving (architecture
   * §3.2): the controller decides what an answer or a failure means.
   *
   * - JSON: `AuthAPI.refreshToken(stored refresh token, stored scopes, stored access token[, upgrade])`.
   * - Cookie: `AuthAPI.refreshByCookie([upgrade])`; the server reads the HttpOnly cookie.
   * - BFF: `POST tokenExchange.refreshUrl`. A non-OK answer becomes a `PassflowError` (status, and
   *   the body's `error.id` or `error.http.<status>`), so it is classified like any other answer.
   */
  private createRefreshTransport(): RefreshTransport {
    return {
      mode: () => this.refreshMode(),
      idTokenOnly: () => this.tokenDeliveryManager.isBFFMode(),
      send: async ({ tokens, upgrade }) => {
        const mode = this.refreshMode();
        if (mode === 'bff') return await this.sendBffRefresh();
        if (this.deviceKey) return await this.sendDeviceKeyRefresh(this.deviceKey, mode, tokens, upgrade);
        if (mode === 'cookie') return await this.authApi.refreshByCookie(upgrade);
        // The `upgrade` argument is passed only when there is one, rather than as an explicit
        // `undefined`: the ordinary refresh call stays byte-identical to what it was before step-up.
        const refresh = tokens?.refresh_token ?? '';
        const scopes = tokens?.scopes ?? this.scopes;
        const access = tokens?.access_token;
        return upgrade
          ? await this.authApi.refreshToken(refresh, scopes, access, upgrade)
          : await this.authApi.refreshToken(refresh, scopes, access);
      },
      applyOpaque: async (response) => {
        this.tokenDeliveryManager.setSessionValid();
        if (this.tokenDeliveryManager.isBFFMode()) {
          // The BFF keeps the access and refresh tokens; only the id token is local.
          if (response.id_token) this.storageManager.setIdToken(response.id_token);
          if (response.csrf_token) this.storageManager.setCsrfToken(response.csrf_token);
          return;
        }
        // Cookie mode: the id token and CSRF token, in the delivery mode the answer names. Cookie
        // storage holds no scopes, so the answer carries the configured ones for the cache the
        // controller writes next.
        response.scopes = this.scopes;
        await this.applyAuthResponse(response, this.scopes);
      },
      invalidate: (keepShared) => {
        // The end of a cookie/BFF session (last strike, successor timeout): §2.11.
        this.tokenDeliveryManager.setSessionInvalid();
        if (keepShared) return;
        this.storageManager.clearIdToken();
        this.storageManager.clearCsrfToken();
        this.storageManager.setAccessEnd(undefined);
      },
      assertPin: (pin) => this.assertSessionPin(pin),
      opaqueMarker: () => {
        const id = this.storageManager.getIdToken();
        const csrf = this.storageManager.getCsrfToken();
        return id === undefined && csrf === undefined ? undefined : `${id ?? ''}\n${csrf ?? ''}`;
      },
    };
  }

  /**
   * A JSON or cookie refresh with `PassflowConfig.deviceKey`: sent with credentials, and with a
   * proof by the enrolled key over the refresh challenge of the token presented. JSON mode works the
   * challenge out from the refresh token it sends; cookie mode uses the stored `refresh_challenge`
   * of the last answer. Each call (each retry, the upgrade commit) signs a new counter value.
   *
   * A device error from the server, or a key that cannot be read or sign, deletes the key; the
   * rejection carries an `error.device.*` id, which ends the session (`classify` row 0).
   */
  private async sendDeviceKeyRefresh(
    deviceKey: DeviceKeyService,
    mode: 'json' | 'cookie',
    tokens: Tokens | undefined,
    upgrade: UpgradeRefreshField | undefined,
  ): Promise<PassflowAuthorizationResponse> {
    const refresh = tokens?.refresh_token ?? '';
    let device: RefreshDeviceArg = {};
    if (deviceKey.supported) {
      try {
        const jti =
          mode === 'json' ? refresh && (await refreshChallengeOf(refresh)) : this.storageManager.getRefreshChallenge();
        const proof = jti ? await deviceKey.proof('refresh', jti) : undefined;
        if (proof) device = { proof };
      } catch (error) {
        await deviceKey.clear().catch(() => undefined);
        throw new PassflowError(
          {
            id: DeviceKeyErrorId.proofUnavailable,
            message: 'The device key could not sign the refresh. Sign in again.',
            status: 0,
            location: PassflowEndpointPaths.refresh,
            time: new Date().toISOString(),
          },
          { cause: error },
        );
      }
    }
    try {
      if (mode === 'cookie') return await this.authApi.refreshByCookie(upgrade, device);
      return await this.authApi.refreshToken(refresh, tokens?.scopes ?? this.scopes, tokens?.access_token, upgrade, device);
    } catch (error) {
      if (isDeviceErrorId(engineErrorId(error))) await deviceKey.clear().catch(() => undefined);
      throw error;
    }
  }

  /**
   * A `use: "sign_in"` proof over a new challenge, when the device key is enrolled; undefined
   * otherwise. A failed challenge request or signature also answers undefined: the sign-in goes on
   * without a proof and the key stays.
   */
  private async signInProof(): Promise<string | undefined> {
    const deviceKey = this.deviceKey;
    if (!deviceKey || !this.appId) return undefined;
    try {
      if (!(await deviceKey.isEnrolled())) return undefined;
      const { challenge } = await this.authApi.deviceChallenge();
      return await deviceKey.proof('sign_in', challenge);
    } catch {
      return undefined;
    }
  }

  /**
   * Creates this browser's device key when there is none and enrols it for the signed-in session:
   * a challenge, a `use: "enrol"` proof, `POST /user/device/key`. The server needs a second factor
   * in the last 10 minutes (else 403 `error.device.key.step_up_required`).
   *
   * Any failure emits one `Error` (operation `device-key.enrol`) and rejects. On
   * `error.device.key.reused` the server has reset the device and ended the session: the key is
   * deleted and this tab signs out (`SignOut`; with `hostedSession: true` the state turns
   * `signed-out`) first.
   */
  async enrolDeviceKey(): Promise<void> {
    try {
      const deviceKey = this.deviceKey;
      const enrol = this.enrolDeviceKeyRequest;
      if (!deviceKey || !enrol) throw new Error('Device keys are off: set deviceKey: true in the Passflow config');
      if (!deviceKey.supported) throw new Error(DEVICE_KEY_UNSUPPORTED_MESSAGE);
      // The server takes the hosted session's enrolment for the session's app, whatever app this page signs in to.
      const appId = this.hostedSession?.sessionAppId();
      if (this.hostedSession && !appId) throw unsupported('enrolDeviceKey');
      const { challenge } = await this.authApi.deviceChallenge(appId);
      const proof = await deviceKey.enrolProof(challenge);
      await enrol({ proof, key_storage: 'software' }, appId);
      await deviceKey.markEnrolled();
    } catch (error) {
      const id = engineErrorId(error);
      if (id === DeviceKeyErrorId.keyReused) {
        await this.deviceKey?.clear().catch(() => undefined);
        if (this.hostedSession) {
          this.hostedSession.setSignedOut();
        } else {
          const userId = this.resetSession();
          this.subscribeStore.notify(
            PassflowEvent.SignOut,
            userId === undefined ? { origin: 'this-tab' } : { origin: 'this-tab', userId },
          );
        }
      }
      notifyError(this.subscribeStore, {
        operation: 'device-key.enrol',
        message: error instanceof Error ? error.message : 'Device key enrolment failed',
        originalError: error,
        code: id,
      });
      throw error;
    }
  }

  /**
   * Called by `TwoFactorService` once a sign-in's second factor has completed and its tokens are
   * applied: enrols the device key, which also binds the new session to it. A failure is already
   * reported as an `Error` event and does not change the sign-in's result. With
   * `hostedSession: true` the enrolment waits for `SignIn`: see `notifySignedIn`.
   */
  async secondFactorCompleted(): Promise<void> {
    if (!this.deviceKey || this.hostedSession) return;
    await this.enrolDeviceKey().catch(() => undefined);
  }

  /** The BFF refresh endpoint. A non-OK answer becomes a `PassflowError`; a network failure rejects as is. */
  private async sendBffRefresh(): Promise<PassflowAuthorizationResponse> {
    const url = this.tokenExchangeConfig?.refreshUrl ?? '';
    const response = await fetch(url, {
      method: 'POST',
      credentials: 'include', // Include httpOnly cookies
    });
    if (!response.ok) {
      let id: string | undefined;
      let message: string | undefined;
      let connection_id: string | undefined;
      try {
        const body = (await response.json()) as
          | { error?: { id?: unknown; message?: unknown; connection_id?: unknown } }
          | undefined;
        if (typeof body?.error?.id === 'string') id = body.error.id;
        if (typeof body?.error?.message === 'string') message = body.error.message;
        if (typeof body?.error?.connection_id === 'string') connection_id = body.error.connection_id;
      } catch {
        // No JSON body: the status decides.
      }
      const error = new PassflowError({
        id: id ?? `error.http.${response.status}`,
        message: message ?? 'BFF token refresh failed',
        status: response.status,
        location: url,
        time: new Date().toISOString(),
        connection_id,
      });
      throw withRetryAfter(error, response);
    }
    return (await response.json()) as PassflowAuthorizationResponse;
  }

  /**
   * Refreshes the session, optionally committing an assurance upgrade.
   *
   * Both go through the refresh controller, the one place this instance sends `/auth/refresh`: it
   * coordinates with other tabs, saves with a compare-and-set, classifies failures and emits the
   * events. A plain refresh is "fresh": it is satisfied only by tokens from a request
   * sent at or after the call. A failure keeps the tokens unless it really ends the session.
   *
   * The upgrade commit is the one path that is never classified: any failure rejects with the
   * error unchanged and keeps the tokens, because a 4xx there is the server rejecting the PROOF,
   * not the session (logging the user out for mistyping six digits is the defect this flow exists
   * to fix). The upgrade transport classifies those failures itself. The session pin is checked
   * when the answer arrives, before anything is applied: see `assertSessionPin`.
   */
  async refreshToken(upgrade?: UpgradeRefreshField, pin?: UpgradeSessionPin): Promise<PassflowAuthorizationResponse> {
    // BFF mode cannot carry an upgrade, and the refusal has to come BEFORE any event or network
    // call: the BFF refresh endpoint is the customer's own, posted to with an empty body, so there
    // is nowhere to put `{upgrade:{...}}` without a customer-backend change. Refusing early is what
    // lets the UI show "unavailable" instead of asking for a code that can never be submitted.
    if (upgrade && this.tokenDeliveryManager.isBFFMode()) {
      throw new UpgradeTransportError({
        kind: 'unavailable',
        message: 'Step-up verification cannot be committed through a BFF refresh endpoint',
      });
    }

    if (upgrade) return await this.refresh.commitUpgrade(upgrade, pin);

    // JSON mode with nothing stored: nothing to send (one Error, as before). An ended session is
    // the controller's to answer (`error.refresh.session_ended`), and cookie/BFF modes have no
    // readable refresh token at all: both go straight to the controller.
    if (this.refreshMode() === 'json' && !this.refresh.ended) {
      const stored = this.storageManager.getTokens();
      if (!stored?.refresh_token) {
        const error = new Error(stored ? 'No refresh token found' : 'No tokens found');
        notifyError(this.subscribeStore, {
          operation: 'refresh',
          source: 'refresh-token',
          message: error.message,
          originalError: error,
        });
        throw error;
      }
    }
    return await this.refresh.refresh({ trigger: 'refresh-token', fresh: true });
  }

  async sendPasswordResetEmail(
    payload: PassflowSendPasswordResetEmailPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowSuccessResponse> {
    try {
      return await this.authApi.sendPasswordResetEmail(payload, ...optionArg(options));
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'password-reset.send',
        message: error instanceof Error ? error.message : 'Failed to send password reset email',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  /**
   * Joins a tenant with an invitation and goes on with the same session: the join issues an access
   * token (and an ID token with `openid`), never a refresh token, so the stored refresh token and
   * scopes are kept and the refresh controller is not reset. On a PKCE app the code the join answers
   * with is exchanged with the verifier. An emailed-code step is returned as it is, with the
   * verifier kept; `verifyEmailCode` finishes it as a sign-in. Emits no event beyond that step's
   * `EmailVerificationRequired`, and reports no error: the caller does.
   *
   * With `hostedSession: true` the join goes with the cookie and answers only the tenant's id.
   */
  async joinInvitation(
    join: (codeChallenge?: string) => Promise<PassflowAuthorizationResponse>,
    scopes: string[],
  ): Promise<PassflowAuthorizationResponse> {
    if (this.hostedSession) return await join();
    const pkce = await this.startPkce();
    const answer = await join(pkce?.challenge);
    if (this.handleEmailVerificationStep(answer, 'join-invitation', undefined, pkce, scopes)) {
      return answer;
    }
    const response = await this.exchangeCode(answer, pkce);
    await this.applyAuthResponse(response, scopes);
    return response;
  }

  async resetPassword(newPassword: string, scopes?: string[], token?: string): Promise<PassflowAuthorizationResponse> {
    this.subscribeStore.notify(PassflowEvent.SignInStart, {});
    // An explicit token wins; then the query, as before; then a hash route's query.
    const resetToken = token ?? readResetToken(this.platform.getCurrentUrl());
    const sscopes = scopes ?? this.scopes;

    try {
      const pkce = await this.startPkce();
      const answer = pkce
        ? await this.authApi.resetPassword(newPassword, sscopes, resetToken, pkce.challenge)
        : await this.authApi.resetPassword(newPassword, sscopes, resetToken);
      // Only the password is changed: nobody is signed in, and the stored session is not touched.
      if (isPasswordChanged(answer)) return answer;
      if (this.handleEmailVerificationStep(answer, 'reset-password', emailFromResetToken(resetToken), pkce, sscopes)) {
        return answer;
      }
      if (this.handlePendingSecondFactor(answer, undefined, pkce, sscopes)) {
        return answer;
      }

      const exchanged = await this.exchangeCode(answer, pkce);
      if (this.handlePendingSecondFactor(exchanged)) {
        return this.withHostedRedirect(answer, exchanged);
      }

      // The reset link's redirect is on the code's answer: the exchange returns only tokens.
      const redirect = this.redirectOf(answer, exchanged);
      const response = redirect ? { ...exchanged, redirect_url: redirect } : exchanged;
      if (!(await this.processAuthResponse(response, sscopes))) return response;
      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens: response,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
      });
      await this.submitSessionCheck();
      return response;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'password-reset.complete',
        message: error instanceof Error ? error.message : 'Password reset failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  async passkeyRegister(
    payload: PassflowPasskeyRegisterStartPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    if (!this.platform.passkeys) throw new Error('Passkeys are not supported on this platform');
    this.subscribeStore.notify(PassflowEvent.RegisterStart, {});
    const deviceId = this.deviceService.getDeviceId();
    const os = getOSFromDeviceType(this.platform.getDeviceType());
    payload.scopes = payload.scopes ?? this.scopes;
    payload.create_tenant = this.createTenantForNewUser;

    try {
      const pkce = await this.startPkce();
      const { challenge_id, publicKey } = await this.authApi.passkeyRegisterStart(
        pkce ? { ...payload, code_challenge: pkce.challenge } : payload,
        deviceId,
        os,
        !this.appId,
        ...optionArg(options),
      );
      // The server sends user.id as base64url already: pass the options through unchanged.
      const webauthn = await this.platform.passkeys.startRegistration(publicKey);
      if (!webauthn) throw new Error('Passkey registration was not completed');

      const answer = await this.authApi.passkeyRegisterComplete(
        webauthn,
        deviceId,
        challenge_id,
        !this.appId,
        ...optionArg(options),
      );
      if (this.handleEmailVerificationStep(answer, 'sign-up', undefined, pkce, payload.scopes)) {
        return answer;
      }
      if (this.handlePendingSecondFactor(answer, undefined, pkce, payload.scopes)) {
        return answer;
      }

      const responseRegisterComplete = await this.exchangeCode(answer, pkce, options);
      if (this.handlePendingSecondFactor(responseRegisterComplete)) {
        return responseRegisterComplete;
      }

      if (!(await this.processAuthResponse(responseRegisterComplete, payload.scopes))) return responseRegisterComplete;
      this.notifyRegisteredAndSignedIn(responseRegisterComplete);
      await this.submitSessionCheck();
      return responseRegisterComplete;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'passkey.register',
        message: error instanceof Error ? error.message : 'Passkey registration failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  async passkeyAuthenticate(
    payload: PassflowPasskeyAuthenticateStartPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    if (!this.platform.passkeys) throw new Error('Passkeys are not supported on this platform');
    this.subscribeStore.notify(PassflowEvent.SignInStart, {});
    const deviceId = this.deviceService.getDeviceId();
    const os = getOSFromDeviceType(this.platform.getDeviceType());
    payload.scopes = payload.scopes ?? this.scopes;

    try {
      const pkce = await this.startPkce();
      const { challenge_id, publicKey } = await this.authApi.passkeyAuthenticateStart(
        pkce ? { ...payload, code_challenge: pkce.challenge } : payload,
        deviceId,
        os,
        !this.appId,
        ...optionArg(options),
      );
      const webauthn = await this.platform.passkeys.startAuthentication(publicKey);
      if (!webauthn) throw new Error('Passkey authentication was not completed');

      // Fetched after the ceremony, so the short-lived challenge cannot expire while the user picks a passkey.
      const proof = await this.signInProof();
      const answer = proof
        ? await this.authApi.passkeyAuthenticateComplete(webauthn, deviceId, challenge_id, !this.appId, options, proof)
        : await this.authApi.passkeyAuthenticateComplete(webauthn, deviceId, challenge_id, !this.appId, ...optionArg(options));
      if (this.handleEmailVerificationStep(answer, 'sign-in', undefined, pkce, payload.scopes)) {
        return answer;
      }
      if (this.handlePendingSecondFactor(answer, undefined, pkce, payload.scopes)) {
        return answer;
      }

      const responseAuthenticateComplete = await this.exchangeCode(answer, pkce, options);
      if (this.handlePendingSecondFactor(responseAuthenticateComplete)) {
        return responseAuthenticateComplete;
      }

      if (
        this.hostedSession ||
        'access_token' in responseAuthenticateComplete ||
        this.deliversByCookie(responseAuthenticateComplete)
      ) {
        if (!(await this.processAuthResponse(responseAuthenticateComplete, payload.scopes)))
          return responseAuthenticateComplete;
        this.subscribeStore.notify(PassflowEvent.SignIn, {
          tokens: responseAuthenticateComplete,
          parsedTokens: this.tokenCacheService.getParsedTokens(),
        });
        await this.submitSessionCheck();
      }

      return responseAuthenticateComplete;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'passkey.authenticate',
        message: error instanceof Error ? error.message : 'Passkey authentication failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  async securityKeyRegister(
    payload: PassflowSecurityKeyRegisterStartPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    if (!this.platform.passkeys) throw new Error('Security keys are not supported on this platform');
    this.subscribeStore.notify(PassflowEvent.RegisterStart, {});
    const deviceId = this.deviceService.getDeviceId();
    const os = getOSFromDeviceType(this.platform.getDeviceType());
    const scopes = payload.scopes ?? this.scopes;
    const body: PassflowSecurityKeyRegisterStartPayload = { ...payload, scopes, create_tenant: this.createTenantForNewUser };

    try {
      const pkce = await this.startPkce();
      const { challenge_id, publicKey } = await this.authApi.securityKeyRegisterStart(
        pkce ? { ...body, code_challenge: pkce.challenge } : body,
        deviceId,
        os,
        ...optionArg(options),
      );
      // The server sends user.id as base64url already: pass the options through unchanged.
      const webauthn = await this.platform.passkeys.startRegistration(publicKey);
      if (!webauthn) throw new Error('Security key registration was not completed');

      const answer = await this.authApi.securityKeyRegisterComplete(webauthn, deviceId, challenge_id, ...optionArg(options));
      if (this.handleEmailVerificationStep(answer, 'sign-up', payload.email, pkce, scopes)) {
        return answer;
      }
      if (this.handlePendingSecondFactor(answer, undefined, pkce, scopes)) {
        return answer;
      }

      const responseRegisterComplete = await this.exchangeCode(answer, pkce, options);
      if (this.handlePendingSecondFactor(responseRegisterComplete)) {
        return responseRegisterComplete;
      }

      if (!(await this.processAuthResponse(responseRegisterComplete, scopes))) return responseRegisterComplete;
      this.notifyRegisteredAndSignedIn(responseRegisterComplete);
      await this.submitSessionCheck();
      return responseRegisterComplete;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'security-key.register',
        message: error instanceof Error ? error.message : 'Security key registration failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  async securityKeyAuthenticate(
    payload: PassflowSecurityKeyAuthenticateStartPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    if (!this.platform.passkeys) throw new Error('Security keys are not supported on this platform');
    this.subscribeStore.notify(PassflowEvent.SignInStart, {});
    const deviceId = this.deviceService.getDeviceId();
    const os = getOSFromDeviceType(this.platform.getDeviceType());
    const scopes = payload.scopes ?? this.scopes;
    const body: PassflowSecurityKeyAuthenticateStartPayload = { ...payload, scopes };

    try {
      const pkce = await this.startPkce();
      const { challenge_id, publicKey } = await this.authApi.securityKeyAuthenticateStart(
        pkce ? { ...body, code_challenge: pkce.challenge } : body,
        deviceId,
        os,
        ...optionArg(options),
      );
      const webauthn = await this.platform.passkeys.startAuthentication(publicKey);
      if (!webauthn) throw new Error('Security key authentication was not completed');

      // Fetched after the ceremony, so the short-lived challenge cannot expire while the user touches the key.
      const proof = await this.signInProof();
      const answer = proof
        ? await this.authApi.securityKeyAuthenticateComplete(webauthn, deviceId, challenge_id, options, proof)
        : await this.authApi.securityKeyAuthenticateComplete(webauthn, deviceId, challenge_id, ...optionArg(options));
      if (this.handleEmailVerificationStep(answer, 'sign-in', payload.email, pkce, scopes)) {
        return answer;
      }
      if (this.handlePendingSecondFactor(answer, undefined, pkce, scopes)) {
        return answer;
      }

      const responseAuthenticateComplete = await this.exchangeCode(answer, pkce, options);
      if (this.handlePendingSecondFactor(responseAuthenticateComplete)) {
        return responseAuthenticateComplete;
      }

      if (
        this.hostedSession ||
        'access_token' in responseAuthenticateComplete ||
        this.deliversByCookie(responseAuthenticateComplete)
      ) {
        if (!(await this.processAuthResponse(responseAuthenticateComplete, scopes))) return responseAuthenticateComplete;
        this.subscribeStore.notify(PassflowEvent.SignIn, {
          tokens: responseAuthenticateComplete,
          parsedTokens: this.tokenCacheService.getParsedTokens(),
        });
        await this.submitSessionCheck();
      }

      return responseAuthenticateComplete;
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'security-key.authenticate',
        message: error instanceof Error ? error.message : 'Security key authentication failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  /**
   * The app's `google` block when the browser's own Google sign-in can be used here; undefined
   * when the platform lacks it, the settings cannot be read or have no block, or the app gets its
   * tokens as cookies and this page is on another origin than the Passflow server.
   */
  private async googleNativeSettings(): Promise<AppSettingsGoogle | undefined> {
    if (!this.platform.identityCredentials) return undefined;
    const settings = await (this.readAppSettings?.() ?? Promise.resolve(undefined)).catch(() => undefined);
    const google = settings?.google;
    if (!google?.client_id) return undefined;
    if (google.token_delivery === 'cookie') {
      let serverOrigin: string;
      try {
        serverOrigin = new URL(this.url).origin;
      } catch {
        return undefined;
      }
      if (serverOrigin !== this.platform.getCurrentUrl()?.origin) return undefined;
    }
    return google;
  }

  /** Whether `googleNativeSignIn` can be used on this page. Never throws. */
  async googleNativeAvailable(): Promise<boolean> {
    try {
      return !!(await this.googleNativeSettings());
    } catch {
      return false;
    }
  }

  async googleNativeSignIn(
    payload: PassflowGoogleNativePayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    const { mode, signal } = payload;
    let phase: NativeSignInPhase = 'start';
    try {
      const google = await this.googleNativeSettings();
      const identityCredentials = this.platform.identityCredentials;
      if (!google || !identityCredentials) throw new NativeSignInError('unsupported');
      throwIfAborted(signal);

      const scopes = payload.scopes ?? this.scopes;
      const pkce = await this.startPkce();
      throwIfAborted(signal);
      const body: PassflowFederatedNativeStartBody = {
        device: this.deviceService.getDeviceId(),
        mode,
        scopes,
        ...(payload.redirect_url ? { redirect_url: payload.redirect_url } : {}),
        ...(payload.create_tenant !== undefined ? { create_tenant: payload.create_tenant } : {}),
        ...(payload.invite_token ? { invite_token: payload.invite_token } : {}),
        ...(payload.parent_challenge_id ? { parent_challenge_id: payload.parent_challenge_id } : {}),
        ...(pkce ? { code_challenge: pkce.challenge, code_challenge_method: 'S256' as const } : {}),
      };
      const start = await this.authApi.federatedNativeStart('google', body, options, signal);
      throwIfAborted(signal);

      phase = 'provider';
      let idToken: string;
      try {
        idToken = await identityCredentials.get({
          mode,
          configURL: mode === 'active' ? google.fedcm_active_config_url : google.fedcm_passive_config_url,
          clientId: google.client_id,
          nonce: start.nonce,
          ...(signal ? { signal } : {}),
        });
      } catch (error) {
        throw error instanceof NativeSignInError
          ? error
          : new NativeSignInError('dismissed', error instanceof Error ? error.message : undefined);
      }
      // An abort that came with the token wins: the token is dropped and nothing is posted.
      throwIfAborted(signal);

      // The cut point: from here the sign-in runs to the server's answer and the signal is ignored.
      phase = 'complete';
      payload.onToken?.();
      this.subscribeStore.notify(PassflowEvent.SignInStart, { provider: 'google' });

      const completeBody = { challenge_id: start.challenge_id, id_token: idToken };
      const proof = await this.signInProof();
      const answer = proof
        ? await this.authApi.federatedNativeComplete('google', completeBody, options, proof)
        : await this.authApi.federatedNativeComplete('google', completeBody, ...optionArg(options));
      if (this.handleEmailVerificationStep(answer, 'sign-in', undefined, pkce, scopes)) {
        return answer;
      }
      if (this.handlePendingSecondFactor(answer, undefined, pkce, scopes)) {
        return answer;
      }

      const response = await this.exchangeCode(answer, pkce, options);
      if (this.handlePendingSecondFactor(response)) {
        return response;
      }

      // An OIDC continuation (`redirect_url` or `form_post`) carries no session and is returned as is.
      if (this.hostedSession || response.access_token || response.id_token || response.token_delivery) {
        if (!(await this.processAuthResponse(response, scopes))) return response;
        this.subscribeStore.notify(PassflowEvent.SignIn, {
          tokens: response,
          parsedTokens: this.tokenCacheService.getParsedTokens(),
        });
        await this.submitSessionCheck();
      }

      return response;
    } catch (error) {
      if (shouldReportNative(error, phase, mode, signal)) {
        const errorPayload: OperationErrorPayload = {
          operation: 'federated.native',
          message: error instanceof Error ? error.message : 'Google sign-in failed',
          originalError: error,
          code: error instanceof PassflowError ? error.id : undefined,
        };
        notifyError(this.subscribeStore, errorPayload);
      }
      // Before the ID token, an abort rejects with the signal's reason whatever step it stopped.
      if (phase !== 'complete') throwIfAborted(signal);
      throw error;
    }
  }

  /**
   * Whether a federated start goes out as a POST (`AuthAPI.federatedStart`) rather than as a
   * navigation to `createFederatedAuthUrl`: on a `human_only` app, whose start must carry the
   * anti-bot header; when the settings carry `attack_protection.challenge: true`, so a forced
   * challenge can be answered and the start resent; and for an agent tool, whose start must carry
   * its own header. A header cannot ride a navigation. Unknown or unreadable settings keep the
   * navigation.
   */
  private async usesFederatedPost(options?: PassflowAuthOptions): Promise<boolean> {
    if (options?.agentTool === true) return true;
    try {
      const settings = await this.readAppSettings?.();
      return settings?.bot_mode === 'human_only' || settings?.attack_protection?.challenge === true;
    } catch {
      return false;
    }
  }

  /** The body of a POST federated start: the same fields the GET start sends as query parameters. */
  private federatedStartBody(
    payload: Omit<PassflowFederatedAuthExtendedPayload, 'provider'>,
    scopes: string[],
  ): PassflowFederatedStartBody {
    return {
      redirect_url: payload.redirect_url ?? this.platform.getCurrentUrl()?.origin ?? '',
      scopes,
      ...(payload.device ? { device: payload.device } : {}),
      ...(payload.create_tenant ? { create_tenant: payload.create_tenant } : {}),
      ...(payload.invite_token ? { invite_token: payload.invite_token } : {}),
      ...(payload.parent_challenge_id ? { parent_challenge_id: payload.parent_challenge_id } : {}),
      ...(payload.code_challenge ? { code_challenge: payload.code_challenge } : {}),
      ...(payload.code_challenge_method ? { code_challenge_method: payload.code_challenge_method } : {}),
      ...(payload.state ? { state: payload.state } : {}),
    };
  }

  /**
   * The GET start URL. A `human_only` app refuses a start by navigation (403
   * `error.api.anti_bot.required`), and a navigation cannot pass a forced challenge when the app's
   * attack protection may ask for one; `federatedAuthWithPopup` and `federatedAuthWithRedirect`
   * POST the start in both cases instead.
   */
  createFederatedAuthUrl(payload: PassflowFederatedAuthExtendedPayload): string {
    if (!this.appId) throw new Error(FEDERATED_APP_ID_MESSAGE);
    const url = new URL(`/auth/federated/start/${payload.provider}`, this.url);
    url.search = new URLSearchParams(this.federatedStartQuery(payload, payload.scopes ?? this.scopes, this.appId)).toString();
    return url.toString();
  }

  /** The query of a GET start: the same fields `federatedStartBody` sends in a POST, as strings. */
  private federatedStartQuery(
    payload: Omit<PassflowFederatedAuthExtendedPayload, 'provider'>,
    scopes: string[],
    appId: string,
  ): Record<string, string> {
    return {
      scopes: scopes.join(' '),
      redirect_url: payload.redirect_url ?? this.platform.getCurrentUrl()?.origin ?? '',
      appId,
      ...(payload.invite_token ? { invite_token: payload.invite_token } : {}),
      ...(payload.create_tenant ? { create_tenant: payload.create_tenant.toString() } : {}),
      ...(payload.device ? { device: payload.device } : {}),
      ...(payload.code_challenge ? { code_challenge: payload.code_challenge } : {}),
      ...(payload.code_challenge_method ? { code_challenge_method: payload.code_challenge_method } : {}),
      ...(payload.state ? { state: payload.state } : {}),
      ...(payload.parent_challenge_id ? { parent_challenge_id: payload.parent_challenge_id } : {}),
    };
  }

  async federatedAuthWithPopup(payload: PassflowFederatedAuthPayload, options?: PassflowAuthOptions): Promise<void> {
    this.subscribeStore.notify(PassflowEvent.SignInStart, { provider: payload.provider });
    if (!this.appId) throw new Error(FEDERATED_APP_ID_MESSAGE);
    const sscopes = payload.scopes ?? this.scopes;
    const deviceId = this.deviceService.getDeviceId();

    try {
      // Cleared before the popup opens: a same-origin popup starts with a copy of sessionStorage.
      this.forgetFederatedSlot();
      const popupOptions = {
        mode: 'popup' as const,
        expectedReturnOrigin: this.platform.getCurrentUrl()?.origin ?? '',
      };
      // Everything that awaits (the settings read, the PKCE pair, a POST start with its anti-bot
      // solve) happens inside this promise, so the window below opens in the click's task.
      const prepared = (async () => {
        const pkce = await this.startPkce();
        const start: PassflowFederatedAuthExtendedPayload = {
          ...payload,
          scopes: sscopes,
          device: deviceId,
          ...(pkce ? { code_challenge: pkce.challenge, code_challenge_method: 'S256' as const } : {}),
        };
        const url = (await this.usesFederatedPost(options))
          ? startAddress(
              (await this.authApi.federatedStart(payload.provider, this.federatedStartBody(start, sscopes), options)).auth_url,
              'federated',
            )
          : this.createFederatedAuthUrl(start);
        return { url, pkce };
      })();
      // The slot is written after the window exists, so the popup's own SDK holds no copy and
      // cannot race this tab for the code, and before the URL is followed, so a blocked popup's
      // redirect still lands with it.
      let pkce: PkcePair | undefined;
      const remember = (pair: PkcePair | undefined) => {
        pkce = pair;
        if (pair) {
          this.rememberFederatedSlot(pair.verifier, sscopes, payload.provider);
        }
      };
      let opened: Promise<AuthCallbackResult>;
      if (this.platform.openPendingAuthUrl) {
        opened = this.platform.openPendingAuthUrl(
          prepared.then((ready) => {
            remember(ready.pkce);
            return ready.url;
          }),
          popupOptions,
        );
      } else {
        // An adapter with no pending window (native): it has no user-gesture rule to keep.
        const ready = await prepared;
        opened = this.platform.openAuthUrl(ready.url, popupOptions);
        remember(ready.pkce);
      }
      const result = await opened;
      this.forgetFederatedSlot();

      // A sign-in that owes its second factor comes back with the 2FA token
      // in the fragment, never the query, and with no tokens. Nothing is saved
      // and the page is not navigated: it stays to ask for the factor. On a PKCE
      // app the 2FA token carries this sign-in's challenge, so the popup's
      // verifier is kept for the code the second factor answers with.
      const hashParams = new URLSearchParams(result.callbackHash.replace(/^#/, ''));
      if (this.handlePendingSecondFactor({ tfa_token: hashParams.get('tfa_token') ?? undefined }, undefined, pkce, sscopes)) {
        return;
      }

      const urlParams = new URLSearchParams(result.callbackSearch);
      const code = urlParams.get('code');
      // Tokens from the query, else from the fragment.
      const tokenParams = urlParams.get('access_token') ? urlParams : hashParams;
      const access_token = tokenParams.get('access_token') || '';
      const refresh_token = tokenParams.get('refresh_token') || '';
      const id_token = tokenParams.get('id_token') || '';

      let tokensData: PassflowAuthorizationResponse = {
        access_token,
        refresh_token: refresh_token || undefined,
        id_token: id_token || undefined,
        scopes: sscopes,
      };
      if (pkce) {
        // An SDK-mode app answers with a code; tokens in the URL are not accepted from it.
        if (!code) throw tokensInUrlNotAllowed();
        tokensData = await this.authApi.pkceExchange(code, pkce.verifier, ...optionArg(options));
        if (this.handlePendingSecondFactor(tokensData)) {
          return;
        }
      } else {
        if (!(await this.isSimpleModeApp())) throw tokensInUrlNotAllowed();
        await verifyUrlTokens(this.url, this.appId, tokensData);
      }

      await this.completeAuthResponse(tokensData, sscopes);
      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens: tokensData,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
      });
      this.platform.navigateTo(this.platform.getCurrentUrl()?.origin ?? '');
    } catch (error) {
      this.forgetFederatedSlot();
      if (error instanceof PassflowOidcError && error.code === 'TOKENS_IN_URL_NOT_ALLOWED') {
        notifyError(this.subscribeStore, {
          operation: 'tokens.from-url',
          message: error.message,
          code: error.code,
          originalError: error,
        });
        return;
      }
      const errorPayload: OperationErrorPayload = {
        operation: 'federated.popup',
        message: error instanceof Error ? error.message : 'Authentication failed',
        code: error instanceof PopupClosedError ? 'POPUP_CLOSED' : 'AUTH_FAILED',
        originalError: error,
      };
      notifyError(this.subscribeStore, errorPayload);
    }
  }

  federatedAuthWithRedirect(payload: PassflowFederatedAuthPayload, options?: PassflowAuthOptions): void {
    this.redirectToSignIn(payload, payload.provider, 'federated.redirect', async (start, scopes) =>
      (await this.usesFederatedPost(options))
        ? startAddress(
            (await this.authApi.federatedStart(payload.provider, this.federatedStartBody(start, scopes), options)).auth_url,
            'federated',
          )
        : this.createFederatedAuthUrl(start),
    );
  }

  /**
   * The SSO start: always a POST, so a refusal is an `Error` on this page. The page then goes to
   * `auth_url` as answered: an address on the Passflow server, which sets the sign-in's cookie on a
   * top-level visit and goes on to the identity provider. The landing is the federated one.
   */
  ssoWithRedirect(payload: PassflowSsoAuthPayload, options?: PassflowAuthOptions): void {
    this.redirectToSignIn(payload, SSO_PROVIDER, 'sso.redirect', async (start, scopes) => {
      const { connection_id, login_hint } = payload;
      const body = { connection_id, ...(login_hint ? { login_hint } : {}), ...this.federatedStartBody(start, scopes) };
      return startAddress((await this.authApi.ssoStart(body, options)).auth_url, 'SSO');
    });
  }

  /** Leaves the page for the address `startAt` answers, and keeps the PKCE verifier for the landing. */
  private redirectToSignIn<P extends Omit<PassflowFederatedAuthPayload, 'provider'>>(
    payload: P,
    provider: string,
    operation: RedirectOperation,
    startAt: (start: P & { device: string }, scopes: string[]) => Promise<string>,
  ): void {
    this.subscribeStore.notify(PassflowEvent.SignInStart, { provider });
    if (!this.appId) throw new Error(provider === SSO_PROVIDER ? 'AppId is required for SSO' : FEDERATED_APP_ID_MESSAGE);
    const scopes = payload.scopes ?? this.scopes;
    const device = this.deviceService.getDeviceId();

    this.startPkce()
      .then(async (pkce) => {
        const challenge = pkce ? { code_challenge: pkce.challenge, code_challenge_method: 'S256' as const } : {};
        const url = await startAt({ ...payload, scopes, device, ...challenge }, scopes);
        if (pkce) {
          this.rememberFederatedSlot(pkce.verifier, scopes, provider);
        } else {
          this.forgetFederatedSlot();
        }
        this.platform.navigateTo(url);
      })
      .catch((error: unknown) => this.reportFederatedRedirectFailure(error, operation));
  }

  /**
   * Takes the slot for a `?code=` landing and exchanges the code in the background. `SignIn`,
   * `TwoFactorRequired` or an `Error` with operation `federated.redirect` reports the outcome.
   *
   * @returns false with no appId yet, or with no live slot: the slot stays for the instance built
   * after app-id discovery, and a code this tab did not ask for is not exchanged
   */
  handleFederatedCode(code: string): boolean {
    if (!this.appId) {
      return false;
    }
    const slot = this.readFederatedSlot();
    if (!slot) {
      return false;
    }
    this.forgetFederatedSlot();
    this.finishFederatedLanding(code, slot);
    return true;
  }

  /**
   * A `#tfa_token` landing of a federated sign-in: the token goes to the second factor through
   * `TwoFactorRequired`. A live slot (a PKCE sign-in this tab started) becomes the pending PKCE
   * sign-in, because the server issued the 2FA token with that sign-in's challenge: the code the
   * second factor answers with is exchanged with the slot's verifier. The slot is taken. With no
   * live slot any earlier pending verifier is dropped, since the second factor then answers with
   * tokens.
   *
   * Unlike `handleFederatedCode`, this needs no appId: nothing is exchanged here, and the pending
   * verifier is kept in sessionStorage for the instance built after app-id discovery.
   */
  handleFederatedTwoFactor(tfaToken: string): void {
    const slot = this.readFederatedSlot();
    if (slot) {
      this.forgetFederatedSlot();
    }
    this.handlePendingSecondFactor({ tfa_token: tfaToken }, undefined, slot, slot?.scopes);
  }

  /**
   * A federated sign-in on the hosted login page that waits for an emailed code. The verifier of the
   * sign-in this tab started, if any, becomes the pending PKCE sign-in, as for a second factor;
   * `verifyEmailCode` finishes it.
   */
  handleFederatedEmailCode(challengeId: string): void {
    const slot = this.readFederatedSlot();
    if (slot) {
      this.forgetFederatedSlot();
    }
    this.handleEmailVerificationStep(
      { email_verification_required: true, challenge_id: challengeId },
      'sign-in',
      undefined,
      slot,
      slot?.scopes ?? this.scopes,
    );
  }

  /** Reports a landing's code that this tab cannot exchange. */
  refuseFederatedCode(): void {
    this.reportFederatedRedirectFailure(new Error(VERIFIER_GONE_MESSAGE));
  }

  private async finishFederatedLanding(code: string, slot: FederatedPkceSlot): Promise<void> {
    try {
      const tokens = await this.authApi.pkceExchange(code, slot.verifier);
      if (this.handlePendingSecondFactor(tokens)) {
        return;
      }
      if (!(await this.processAuthResponse(tokens, slot.scopes))) {
        throw new Error(slot.provider === SSO_PROVIDER ? 'SSO sign-in failed' : 'Federated sign-in failed');
      }
      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
        source: 'federated-landing',
        ...(slot.provider ? { provider: slot.provider } : {}),
      });
      await this.submitSessionCheck();
    } catch (error) {
      this.reportFederatedRedirectFailure(error);
    }
  }

  private reportFederatedRedirectFailure(error: unknown, operation: RedirectOperation = 'federated.redirect'): void {
    const errorPayload: OperationErrorPayload = {
      operation,
      message: error instanceof Error ? error.message : `${operation === 'sso.redirect' ? 'SSO' : 'Federated'} sign-in failed`,
      originalError: error,
      code: error instanceof PassflowError ? error.id : undefined,
    };
    notifyError(this.subscribeStore, errorPayload);
  }

  /**
   * Sends the user to hosted sign-in at `/oidc/authorize` with PKCE, whatever the app's
   * `pkce_enabled` says: `state` is generated here, and `redirect_uri` = `redirectUrl` or this
   * page's origin and pathname. `acrValues` and `maxAge` are sent as `acr_values` and `max_age`.
   * An app that delivers its tokens in cookies is refused (`COOKIE_DELIVERY_NOT_SUPPORTED`).
   *
   * Every failure is one `Error` with operation `auth-redirect` and a rejection; nothing navigates.
   */
  async authRedirect(options: AuthRedirectOptions = {}): Promise<void> {
    try {
      const { url, appId, redirectUrl, scopes, state, maxAge, prompt, connection } = options;
      const acrValues = options.acrValues || undefined;
      if (
        (url !== undefined && normaliseUrl(url) !== normaliseUrl(this.url)) ||
        (appId !== undefined && appId !== (this.appId ?? ''))
      ) {
        throw new PassflowOidcError(
          'OVERRIDE_NOT_SUPPORTED',
          "authRedirect() signs in to this instance's url and appId; create a Passflow instance for another server or app",
        );
      }

      if (maxAge !== undefined && !(Number.isSafeInteger(maxAge) && maxAge >= 0)) {
        throw new PassflowOidcError('INVALID_MAX_AGE', 'maxAge must be a non-negative integer number of seconds');
      }

      if (!this.appId) {
        throw new PassflowOidcError('APP_ID_MISSING', 'authRedirect() needs an app id: set appId, or call setAppId() first');
      }

      const settings = await this.readAppSettings?.();
      if (this.deliversByCookie(settings)) return hostedSignInOfCookieApp();
      if (settings?.public_client === false) {
        throw new PassflowOidcError('CONFIDENTIAL_CLIENT', confidentialClientMessage(settings.type));
      }
      const current = this.platform.getCurrentUrl();
      const target = await startOidcAuthorization({
        url: this.url,
        clientId: this.appId,
        redirectUri: redirectUrl ?? (current ? current.origin + current.pathname : ''),
        scopes: scopes ?? this.scopes,
        acrValues,
        maxAge,
        prompt,
        connection,
        appState: state,
      });
      this.platform.navigateTo(target);
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'auth-redirect',
        message: error instanceof Error ? error.message : 'Failed to redirect to auth page',
        originalError: error,
        code: error instanceof PassflowOidcError ? error.code : error instanceof PassflowError ? error.id : undefined,
      };
      notifyError(this.subscribeStore, errorPayload);
      throw error;
    }
  }

  /**
   * Takes a hosted sign-in landing (`?code=&state=`, or `?error=&state=`).
   *
   * @returns false with no app id yet, or with no slot in this tab: nothing is touched and no event
   * follows. true when this tab holds a slot: the URL is cleaned now, and `SignIn` with
   * `source: 'oidc-landing'` or one `Error` with operation `oidc.redirect` follows after an await.
   */
  handleOidcLanding(currentUrl: CurrentUrlInfo): boolean {
    if (!this.appId) return false;
    const params = new URLSearchParams(currentUrl.search);
    const code = params.get('code');
    const state = params.get('state');
    const error = params.get('error');
    const errorDescription = params.get('error_description');
    if (params.get('user_state') || state === null || (!code && !error)) return false;

    const read = readOidcSlot();
    if (read.status === 'none') return false;

    forgetOidcSlot();
    for (const name of ['code', 'state', 'iss', 'error', 'error_description']) params.delete(name);
    const rest = params.toString();
    this.platform.replaceUrl(currentUrl.pathname + (rest ? `?${rest}` : '') + currentUrl.hash);

    this.finishOidcLanding(async () => {
      if (read.status === 'unusable') {
        throw new PassflowOidcError('VERIFIER_MISSING', 'This sign-in has expired or its proof key is gone. Sign in again.');
      }
      if (read.slot.state !== state) {
        throw new PassflowOidcError('STATE_MISMATCH', 'The sign-in answer does not belong to this sign-in. Sign in again.');
      }
      if (error || !code) {
        throw new PassflowOidcError(
          error ?? 'TOKEN_EXCHANGE_FAILED',
          sanitizeErrorMessage(errorDescription || error || 'Sign in again.'),
        );
      }
      return {
        tokens: await redeemOidcCode(this.url, code, read.slot),
        scopes: read.slot.scopes,
        returnUrl: read.slot.redirectUri,
        state: read.slot.appState,
      };
    });
    return true;
  }

  private async finishOidcLanding(
    redeem: () => Promise<{ tokens: Tokens; scopes: string[]; returnUrl: string; state?: string }>,
  ): Promise<void> {
    try {
      // Every outcome comes after an await, so a subscriber attached right after this call sees it.
      await Promise.resolve();
      const { tokens, scopes, returnUrl, state } = await redeem();
      await this.processAuthResponse(tokens, scopes);
      this.recordHostedSignIn(returnUrl, tokens);
      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
        source: 'oidc-landing',
        ...(state ? { state } : {}),
      });
      await this.submitSessionCheck();
    } catch (error) {
      notifyError(this.subscribeStore, {
        operation: 'oidc.redirect',
        message: error instanceof Error ? error.message : 'Sign-in failed',
        code: error instanceof PassflowOidcError ? error.code : undefined,
        originalError: error,
      });
    }
  }

  /**
   * Check if user is authenticated
   * CRITICAL: Cookie/BFF mode checks ID token + session state, NOT access_token
   */
  isAuthenticated(parsedTokens: ParsedTokens): boolean {
    if (this.hostedSession) return this.hostedSession.state.status === 'signed-in';
    try {
      if (this.tokenDeliveryManager.isCookieMode() || this.tokenDeliveryManager.isBFFMode()) {
        // The stored ID token can be another tab's newer session.
        if (this.refresh.ended) return false;
        // Cookie/BFF mode: Check for ID token presence + session validity
        const hasIdToken = !!parsedTokens?.id_token || !!this.storageManager.getIdToken();
        const sessionValid = this.tokenDeliveryManager.isSessionValid();
        const sessionUnknown = this.tokenDeliveryManager.isSessionUnknown();

        // Trust session if:
        // 1. We have ID token (proves we authenticated at some point)
        // 2. Session is valid (haven't received 401) OR
        // 3. Session is unknown (haven't tried yet, optimistic)
        return hasIdToken && (sessionValid || sessionUnknown);
      }

      // JSON mode: existing logic (check access/refresh token expiry)
      if (!parsedTokens || !parsedTokens.access_token) return false;

      return (
        !isTokenExpired(parsedTokens.access_token) ||
        (parsedTokens.refresh_token !== undefined && !isTokenExpired(parsedTokens.refresh_token))
      );
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'auth.is-authenticated',
        message: error instanceof Error ? error.message : 'Failed to check authentication status',
        originalError: error,
      };
      notifyError(this.subscribeStore, errorPayload);
      return false;
    }
  }

  /**
   * Handle session check and callbacks
   */
  async submitSessionCheck(doRefresh = false): Promise<Tokens | undefined> {
    // The callbacks are about tokens, and the hosted login page has none.
    if (this.hostedSession) return undefined;
    let tokens;
    let parsedTokens;
    try {
      tokens = await this.getTokens(doRefresh);
      parsedTokens = this.tokenCacheService.getParsedTokens();
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'session.check',
        message: error instanceof Error || error instanceof PassflowError ? error.message : 'Session check failed',
        originalError: error,
      };
      notifyError(this.subscribeStore, errorPayload);
      tokens = undefined;
    }

    if (tokens && this.sessionCallbacks.createSession) {
      await this.sessionCallbacks.createSession({ tokens, parsedTokens });
    }

    if (!tokens && this.sessionCallbacks.expiredSession) {
      await this.sessionCallbacks.expiredSession();
    }

    return tokens;
  }

  /**
   * `getTokens(true)` / `session({ doRefresh: true })` (architecture §2.8): starts or joins a
   * refresh, then resolves with the cached tokens whatever the outcome: the kept tokens after a
   * transient, blocked or auth-with-strikes-left failure, `undefined` once the session ended. The
   * failure itself was reported by the controller, so it is not reported again here.
   */
  private async refreshForSession(): Promise<Tokens | undefined> {
    try {
      await this.refresh.refresh({ trigger: 'session' });
    } catch {
      // Reported by the controller (Error{refresh}); the cache says what is left.
    }
    return this.tokenCacheService.getTokens();
  }

  /**
   * Before a call to the app's own backend in cookie mode: refreshes when the session is marked
   * invalid or the access cookie ends within 30 s. Never rejects and never waits for a scheduled
   * retry: after a failed refresh the cookie may still be good, and the controller has reported it.
   */
  async ensureCookieAccess(): Promise<void> {
    if (!this.storageManager.getIdToken()) return;
    const end = this.storageManager.getAccessEnd();
    const ending = end !== undefined && end - Date.now() < PRE_REQUEST_REFRESH_WINDOW_S * 1000;
    if (!ending && !this.tokenDeliveryManager.isSessionInvalid()) return;
    await this.refresh.ensureFresh({ trigger: 'pre-request', allowStale: true }).catch(() => undefined);
  }

  /**
   * Get tokens and refresh if needed
   * Cookie/BFF mode: Returns ID token only (access/refresh in HttpOnly cookies)
   * JSON mode: Returns all tokens from localStorage
   */
  async getTokens(doRefresh: boolean): Promise<Tokens | undefined> {
    try {
      // Cookie/BFF mode: Server manages access/refresh tokens in HttpOnly cookies
      if (this.tokenDeliveryManager.isCookieMode() || this.tokenDeliveryManager.isBFFMode()) {
        if (this.refresh.ended) return undefined;
        const tokens = this.storageManager.getTokens();
        // In cookie/BFF mode, we only have ID token in localStorage
        if (!tokens?.id_token) return undefined;

        // If session is invalid and refresh requested, try refresh
        if (this.tokenDeliveryManager.isSessionInvalid() && doRefresh) {
          const kept = await this.refreshForSession();
          // An invalid session's ID token is in storage only, so a failed refresh leaves the cache empty.
          return kept ?? (this.refresh.ended ? undefined : this.storageManager.getTokens());
        }

        // Return tokens (ID token only, access/refresh are in cookies)
        return tokens;
      }

      // JSON mode: Existing behavior
      const tokens = this.storageManager.getTokens();
      // we have no token in storage
      if (!tokens || !tokens.access_token) return undefined;

      const access = parseToken(tokens.access_token);

      if (isTokenExpired(access)) {
        // we have an expired token: refresh it when asked (kept tokens if that fails)
        if (doRefresh) {
          const kept = await this.refreshForSession();
          // An expired access token with no refresh token is not a session.
          const refreshable = !!kept?.refresh_token || !!this.storageManager.getTokens()?.refresh_token;
          return refreshable || !this.tokenCacheService.isExpired() ? kept : undefined;
        }

        // we need return undefined here, because we have expired token and we no need to refresh it
        return undefined;
      } else {
        return tokens;
      }
    } catch (error) {
      const errorPayload: OperationErrorPayload = {
        operation: 'tokens.get',
        message: error instanceof Error ? error.message : 'Failed to get tokens',
        originalError: error,
      };
      notifyError(this.subscribeStore, errorPayload);
      return undefined;
    }
  }
}
