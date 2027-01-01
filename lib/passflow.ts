import type { AxiosInstance } from 'axios';
import { type AntiBot, createAntiBot } from './anti-bot/anti-bot';
import type { AntiBotTokenProvider, AntiBotTokenRequest } from './anti-bot/types';
import {
  type AddressChangeProof,
  type AddressChangeProofResponse,
  AppAPI,
  type AppSettings,
  AuthAPI,
  BankLockAPI,
  type BankLockHoldable,
  type FederatedSignInMode,
  InvitationAPI,
  type InvitationDeleteResponse,
  type InvitationsPaginatedList,
  type InviteLinkResponse,
  isPasswordChanged,
  type PassflowAuthOptions,
  type PassflowAuthorizationResponse,
  type PassflowConfig,
  type PassflowEmailCodePayload,
  PassflowError,
  PassflowFederatedAuthPayload,
  type PassflowGoogleNativePayload,
  type PassflowPasskeyAuthenticateStartPayload,
  type PassflowPasskeyRegisterStartPayload,
  type PassflowPasskeySettings,
  type PassflowPasswordlessResponse,
  type PassflowPasswordlessSignInCompletePayload,
  type PassflowPasswordlessSignInPayload,
  type PassflowPasswordPolicySettings,
  type PassflowProfileUpdate,
  type PassflowRevokeOtherSessionsResponse,
  type PassflowSecurityKeyAuthenticateStartPayload,
  type PassflowSecurityKeyRegisterStartPayload,
  type PassflowSendPasswordResetEmailPayload,
  type PassflowSessionUser,
  type PassflowSettingsAll,
  type PassflowSignInPayload,
  type PassflowSignUpPayload,
  type PassflowSsoAuthPayload,
  type PassflowSsoCompanyLogin,
  type PassflowSsoLoginPage,
  type PassflowSuccessResponse,
  type PassflowTenantResponse,
  type PassflowUserPasskey,
  type PassflowUserSession,
  type PassflowValidationResponse,
  type PasswordlessApprovalInfo,
  type PasswordlessWaitResult,
  type RequestInviteLinkPayload,
  type RequestInviteLinkResponse,
  resolveUpgradeDomain,
  SettingAPI,
  TenantAPI,
  TwoFactorApiClient,
  type TwoFactorCodeMethod,
  type TwoFactorCompletionOptions,
  type TwoFactorConfirmResponse,
  type TwoFactorDisableResponse,
  type TwoFactorEnrollmentConfirmOptions,
  type TwoFactorEnrollmentConfirmResponse,
  type TwoFactorEnrollmentResponse,
  type TwoFactorMethod,
  type TwoFactorRecoveryResponse,
  type TwoFactorRegenerateResponse,
  type TwoFactorSetupLinkResponse,
  type TwoFactorSetupResponse,
  type TwoFactorStatusResponse,
  type TwoFactorTrustedDevice,
  type TwoFactorVerifyResponse,
  UpgradeAPI,
  type UpgradeDomain,
  UserAPI,
} from './api';
import { type AxiosClient, type AxiosUpgradeHandler, isCancelledByBrowser, sessionEndedError } from './api/axios-client';
import { RecoveryAPI } from './api/recovery';
import { createRiskIds, type RiskIdProvider, type RiskIds } from './attack-protection/risk-ids';
import { DEFAULT_SCOPES, PASSFLOW_CLOUD_URL, SDK_VERSION } from './constants';
import { DeviceService } from './device';
import { createDeviceKeyService, type DeviceKeyService, type DevicePushProofUse, deviceKeyDbName } from './device-key';
import { notifyError } from './error-report';
import { GoogleSignInRule } from './google-sign-in-rule';
import { createHostedSession } from './hosted-session/session';
import { deviceIdOnlyStorage } from './hosted-session/storage';
import {
  HOSTED_SESSION_REQUIRED_ERROR_ID,
  type HostedSession,
  type HostedSessionCore,
  type HostedSessionState,
  unsupported,
} from './hosted-session/types';
import { PassflowOidcError, tokensInUrlNotAllowed } from './oidc';
import type { CurrentUrlInfo, PlatformAdapter } from './platform';
import { webAdapter } from './platform';
import { localCoordination, resolveCoordination } from './refresh/resolve';
import {
  type AuthRedirectOptions,
  AuthService,
  BankLockService,
  InvitationService,
  type LogOutOptions,
  type LogOutResult,
  RecoveryService,
  TenantService,
  TokenCacheService,
  TwoFactorService,
  UserService,
} from './services';
import { StorageManager } from './storage';
import {
  type OperationErrorPayload,
  PassflowEvent,
  type PassflowOperation,
  PassflowStore,
  type PassflowSubscriber,
} from './store';
import { isTokenExpired, parseToken, sessionMembership, TokenType, type UserMembership } from './token';
import { isOpaqueMode, TokenDeliveryMode } from './token/delivery-manager';
import { verifyUrlTokens } from './token/verify';
import type { ParsedTokens, SessionParams, Tokens } from './types';
import {
  type AssuranceBar,
  type CreateClientConfig,
  createUpgradeClient,
  createUpgradeFacade,
  type FetchLike,
  type ResponseInterceptorHost,
  readAcrValues,
  type UpgradeFacade,
  UpgradeSessionChangedError,
  type WithAuthOptions,
} from './upgrade';
import { COOKIE_SESSION } from './upgrade/attach-token';
import { isValidJWTFormat, sanitizeErrorMessage } from './utils/validation';

/** The bar an `acr` value states, or undefined when there is none. */
const barOfAcr = (acrValues: string | undefined): AssuranceBar | undefined => {
  if (!acrValues) {
    return undefined;
  }
  const level = readAcrValues(acrValues).level;
  return level === undefined ? { acrValues } : { acrValues, level };
};

export class Passflow {
  /**
   * SDK version string.
   * Useful for debugging and reporting version-specific issues.
   * @example
   * ```typescript
   * console.log('Using Passflow SDK version:', Passflow.version);
   * ```
   */
  static readonly version: string = SDK_VERSION;

  // API clients
  private authApi: AuthAPI;
  private appApi: AppAPI;
  private userApi: UserAPI;
  private settingApi: SettingAPI;
  private tenantApi: TenantAPI;
  private invitationApi: InvitationAPI;
  private twoFactorApi: TwoFactorApiClient;
  private upgradeApi: UpgradeAPI;
  private bankLockApi: BankLockAPI;

  // Configuration
  private scopes: string[];
  private createTenantForNewUser: boolean;
  private doRefreshTokens = false;
  private deferFederatedLanding: boolean;

  // Services
  private deviceService: DeviceService;
  private storageManager: StorageManager;
  private subscribeStore: PassflowStore;
  private authService: AuthService;
  private userService: UserService;
  private tenantService: TenantService;
  private invitationService: InvitationService;
  private tokenCacheService: TokenCacheService;
  private twoFactorService: TwoFactorService;
  private antiBot: AntiBot;
  private riskIds: RiskIds;
  /** This instance's device key: present with `deviceKey: true` outside BFF mode. */
  private readonly deviceKeyService: DeviceKeyService | undefined;

  // Public services
  public tenant: TenantService;
  public twoFactor: TwoFactorService;
  /** A tenant's bank lock: held requests, their signatures and vetoes, and the user's bank-lock keys. */
  public bankLock: BankLockService;
  /** Account recovery for a person who cannot log in. It signs nobody in. */
  public recovery: RecoveryService;

  /** The hosted login page's cookie session. Set only with `hostedSession: true`. */
  readonly hostedSession?: HostedSession;
  /** The same object, with what the rest of this class needs from it. */
  private readonly hosted?: HostedSessionCore;

  /** `PassflowConfig.federatedSignInMode`, or its default `'native'`. */
  readonly federatedSignInMode: FederatedSignInMode;
  private readonly googleSignInRule: GoogleSignInRule;

  /**
   * Step-up (assurance upgrade) wiring. Always present, inert until
   * `enable({ prompt })` is called — constructing a `Passflow` must never patch
   * a global or install a prompt.
   */
  readonly upgrade: UpgradeFacade;

  /**
   * Step-up of the hosted sign-in session, the HttpOnly cookie the hosted login page holds. Same
   * surface as `upgrade`, over `POST /auth/session/upgrade/start` and `POST /auth/session/upgrade`:
   * no bearer is sent, and the server issues nothing, so no tokens are stored. Never touches the
   * token session that `upgrade` steps up.
   *
   * Use only `enable({ prompt })`, called once, then `elevate(challenge, { kind: 'imperative' })`.
   * Do not pass `interceptFetch` and do not use `withAuth` or `attachAuth`: each of them would step
   * up the cookie session on a challenge from an unrelated call.
   *
   * With `hostedSession: true` there is only the cookie session: this is the same object as
   * `upgrade`, and none of these limits apply.
   */
  readonly hostedUpgrade: UpgradeFacade;

  /**
   * Passflow's own API as an interception scope ("domain 1"), resolved ONCE
   * here from `PassflowConfig.url` so no adapter or wrapper ever derives it.
   * `null` when no `url` was configured, which is empty — never a throw, and
   * never silent: the first parseable challenge then names `url` as the fix.
   */
  private readonly upgradeDomain: UpgradeDomain | null;

  // Session callbacks
  private createSessionCallback?: ({ tokens, parsedTokens }: { tokens?: Tokens; parsedTokens?: ParsedTokens }) => Promise<void>;
  private expiredSessionCallback?: () => Promise<void>;

  // The app's settings, read once per appId
  private appSettingsRead?: Promise<AppSettings>;

  // State
  error?: Error;
  private platform: PlatformAdapter;
  get origin(): string {
    return this.platform.getCurrentUrl()?.origin ?? '';
  }
  url: string;
  appId?: string;

  constructor(config: PassflowConfig) {
    const { url, appId, scopes } = config;
    const isHosted = config.hostedSession === true;
    // A BFF holds app tokens, and the hosted login page has none.
    const tokenExchange = isHosted ? undefined : config.tokenExchange;
    this.url = url || PASSFLOW_CLOUD_URL;
    this.appId = appId;
    this.platform = config.platform ?? webAdapter;
    this.deferFederatedLanding = config.deferFederatedLanding ?? false;
    this.federatedSignInMode = config.federatedSignInMode ?? 'native';
    this.googleSignInRule = new GoogleSignInRule(this.federatedSignInMode);

    // Initialize single StorageManager instance
    this.storageManager = new StorageManager({
      prefix: config.keyStoragePrefix ?? '',
      storage: isHosted ? deviceIdOnlyStorage(this.platform.storage, config.keyStoragePrefix ?? '') : this.platform.storage,
      appId,
    });

    // Initialize single DeviceService instance with shared StorageManager
    this.deviceService = new DeviceService(this.storageManager);

    // Initialize API clients with shared instances
    this.authApi = new AuthAPI(config, this.storageManager, this.deviceService);
    this.appApi = new AppAPI(config, this.storageManager, this.deviceService);
    this.userApi = new UserAPI(config, this.storageManager, this.deviceService);
    this.settingApi = new SettingAPI(config, this.storageManager, this.deviceService);
    this.tenantApi = new TenantAPI(config, this.storageManager, this.deviceService);
    this.invitationApi = new InvitationAPI(config, this.storageManager, this.deviceService);
    this.twoFactorApi = new TwoFactorApiClient(config, this.storageManager, this.deviceService);
    this.upgradeApi = new UpgradeAPI(config, this.storageManager, this.deviceService);
    this.bankLockApi = new BankLockAPI(config, this.storageManager, this.deviceService);
    this.upgradeDomain = resolveUpgradeDomain(isHosted ? this.url : config.url);

    // Initialize PassflowStore
    this.subscribeStore = new PassflowStore();

    if (isHosted) {
      this.hosted = createHostedSession({
        url: this.url,
        readInfo: () => this.authApi.sessionInfo(),
        configAppId: () => this.appId,
        deviceId: () => this.deviceService.getDeviceId(),
        store: this.subscribeStore,
      });
      this.hostedSession = this.hosted;
    }
    const hosted = this.hosted;

    this.tokenCacheService = new TokenCacheService(this.storageManager, this.authApi, this.subscribeStore, this.platform);

    this.scopes = scopes ?? DEFAULT_SCOPES;
    this.createTenantForNewUser = config.createTenantForNewUser ?? false;

    // How this instance coordinates token refresh with the other tabs. The refresh
    // controller is created by AuthService, which owns the delivery mode its transport needs.
    // The hosted login page never refreshes, so it opens no channel and watches no storage.
    const coordination = hosted
      ? localCoordination(config.keyStoragePrefix)
      : resolveCoordination(config.refreshCoordination, this.platform, config.keyStoragePrefix, {
          tokenKeys: () => this.storageManager.tokenKeys(),
        });

    // Device-key proofs, opt-in. Never in BFF mode: the BFF holds the refresh token, so the SDK
    // could bind a session at sign-in that the BFF cannot refresh.
    this.deviceKeyService =
      config.deviceKey === true && !tokenExchange?.enabled
        ? createDeviceKeyService({
            dbName: deviceKeyDbName(config.keyStoragePrefix),
            deviceId: () => this.deviceService.getDeviceId(),
          })
        : undefined;
    const deviceKey = this.deviceKeyService;

    // Initialize domain services with dependencies
    this.authService = new AuthService(
      this.authApi,
      this.deviceService,
      this.storageManager,
      this.subscribeStore,
      this.tokenCacheService,
      this.scopes,
      this.createTenantForNewUser,
      this.url,
      // Read when a check runs: session() sets the callbacks after this constructor.
      {
        createSession: async (session) => {
          await this.createSessionCallback?.(session);
        },
        expiredSession: async () => {
          await this.expiredSessionCallback?.();
        },
      },
      this.appId ?? '',
      tokenExchange,
      this.platform,
      () => this.readPkceEnabled(),
      {
        coordination,
        ...(config.refreshStrikes !== undefined ? { strikes: config.refreshStrikes } : {}),
        ...(deviceKey ? { deviceKey, enrolDeviceKeyRequest: (body, forApp) => this.userApi.enrolDeviceKey(body, forApp) } : {}),
        ...(hosted ? { hostedSession: hosted } : {}),
      },
      () => this.readAppSettings(),
    );

    // The anti-bot value of covered sign-in calls. Only the auth client sends them.
    this.antiBot = createAntiBot({
      readSettings: () => this.readAppSettings(),
      fetchChallenge: ({ identifier, device }) =>
        device
          ? this.authApi.deviceAntiBotChallenge(
              { user_code: device.userCode, ...(identifier ? { identifier } : {}) },
              device.csrfToken,
            )
          : this.authApi.antiBotChallenge(identifier ? { identifier } : {}),
      store: this.subscribeStore,
      ...(config.antiBotWorkerUrl ? { workerUrl: config.antiBotWorkerUrl } : {}),
    });
    this.authApi.setAntiBotHandler((mark) => this.antiBot.headerFor(mark));

    // The browser risk providers' ids on sign-in and sign-up, from the same cached settings read.
    this.riskIds = createRiskIds({ readSettings: () => this.readAppSettings() });
    this.authApi.setRiskIdHandler((operation) => this.riskIds.headersFor(operation));

    // getTokensWithRefresh() refreshes through the same controller.
    this.tokenCacheService.attachRefreshController(this.authService.refresh);
    // The pre-request refresh of every API client this instance owns asks the same controller.
    for (const client of this.axiosClients()) {
      if (hosted) {
        client.setHostedSession(hosted);
      } else {
        client.setRefreshHandler((request) => this.authService.refresh.ensureFresh(request));
        client.setSessionEnded(() => this.authService.refresh.ended);
        client.setSessionUser(() => this.authService.refresh.identity());
      }
    }

    this.userService = new UserService(this.userApi, this.deviceService, this.platform);

    this.tenantService = new TenantService(this.tenantApi, this.scopes);
    this.tenant = this.tenantService;

    this.invitationService = new InvitationService(this.invitationApi);

    this.twoFactorService = new TwoFactorService(this.twoFactorApi, this.subscribeStore, this.authService, {
      stepTokenInMemory: isHosted,
    });
    this.twoFactor = this.twoFactorService;

    this.bankLock = new BankLockService(this.bankLockApi, this.platform);

    // On the auth client: it has the anti-bot handler of the covered calls.
    this.recovery = new RecoveryService(new RecoveryAPI(this.authApi['axiosClient']), this.subscribeStore, this.platform, () =>
      this.twoFactorService.clearPartialAuthState(),
    );

    const upgradeCommon = {
      platform: this.platform,
      passflowDomain: this.upgradeDomain,
      ...(config.upgrade?.factors ? { factors: config.upgrade.factors } : {}),
      ...(config.upgrade?.relyingPartyId ? { relyingPartyId: () => config.upgrade?.relyingPartyId } : {}),
    };

    if (hosted) {
      this.upgrade = this.createHostedUpgrade(hosted, upgradeCommon);
      this.hostedUpgrade = this.upgrade;
    } else {
      this.upgrade = createUpgradeFacade({
        ...upgradeCommon,
        // The prepare round. The commit round is `/auth/refresh`, which must go
        // through AuthService: it is the only path that STORES the rotated tokens,
        // so posting directly would elevate the session on the server and leave
        // the client holding stale ones.
        startUpgrade: (payload) => this.upgradeApi.startUpgrade(payload),
        commitRefresh: async (upgrade, pin) => {
          await this.authService.refreshToken(upgrade, pin);
        },
        // The identity the flight is pinned to, read once when it starts. The
        // check itself lives inside `refreshToken`, immediately before the
        // rotated tokens are applied — see `AuthService.assertSessionPin`.
        readSessionPin: () => this.authService.readSessionPin(),
        canCommit: () =>
          this.authService['tokenDeliveryManager'].isBFFMode()
            ? { ok: false, reason: 'Step-up verification cannot be committed through a BFF refresh endpoint' }
            : { ok: true },
        markSessionInvalid: () => this.authService['tokenDeliveryManager'].setSessionInvalid(),
        readObtainedBar: () => this.readAssuranceBar(),
        // §5.5's credential swap. Called twice by the core — before the elevation
        // and after it — so returning the CURRENT token both times is what makes
        // `{from: stale, to: fresh}` come out right, and exact-match on `from` is
        // what proves the outgoing header was ours.
        authorizationSwap: () => {
          const token = this.storageManager.getToken(TokenType.access_token);
          return token ? { from: `Bearer ${token}`, to: `Bearer ${token}` } : undefined;
        },
        attachInternalSeam: (factory) => this.attachUpgradeSeam(factory),
        onSessionChange: (listener) => this.subscribeToSessionChange(listener),
        // A refresh that fails leaves the expired token in storage; that one is never sent.
        readAccessToken: async () => {
          const cookieMode = this.getDeliveryMode() === TokenDeliveryMode.Cookie;
          if (cookieMode) await this.authService.ensureCookieAccess();
          // In an ended tab the cookies may be another user's. After a sign-out they are only when a user
          // signed in since: then a cookie or BFF mode and an ID token are stored.
          const { ended, signedOut } = this.authService.refresh;
          if (ended && (cookieMode || isOpaqueMode(this.storageManager.getDeliveryMode()))) {
            if (!signedOut || this.storageManager.getIdToken()) throw sessionEndedError();
          }
          if (cookieMode) return this.isAuthenticated() ? COOKIE_SESSION : undefined;
          const token = (await this.getTokens(true))?.access_token;
          return token && !isTokenExpired(parseToken(token)) ? token : undefined;
        },
      });

      // Second facade with its own controller. No seam on the SDK clients, no session-change hook
      // and no credential swap: those belong to the token session.
      this.hostedUpgrade = createUpgradeFacade({
        ...upgradeCommon,
        startUpgrade: (payload) => this.upgradeApi.startHostedUpgrade(payload),
        commitRefresh: (upgrade) => this.upgradeApi.commitHostedUpgrade(upgrade),
        canCommit: () => ({ ok: true }),
        readSessionPin: () => undefined,
        readObtainedBar: () => undefined,
        // The bar reached is unreadable here, so a repeat of a proved challenge is refused instead.
        stopRepeatedElevation: { subscribe: (listener) => this.subscribeToSessionChange(listener) },
        markSessionInvalid: () => {
          // A failed hosted commit is about the cookie session; the token session stays as it is.
        },
      });
    }

    // Check for tokens in query params if configured
    if (config.parseQueryParams) {
      this.checkAndSetTokens();
    }

    this.setTokensToCacheFromLocalStorage();
  }

  /**
   * The current app's settings, `undefined` while there is no app id. A sign-in asks before a
   * passkey ceremony, where a round-trip eats into the browser's user-gesture window, and
   * `authRedirect()`, the URL-token reader and `getAppSettings()` ask too, so one read is kept for
   * the appId. A failed read is not kept: the next caller asks again.
   */
  private readAppSettings(): Promise<AppSettings | undefined> {
    if (!this.appId) {
      return Promise.resolve(undefined);
    }
    if (!this.appSettingsRead) {
      const read = this.appApi.getAppSettings();
      this.appSettingsRead = read;
      read.catch(() => {
        if (this.appSettingsRead === read) {
          this.appSettingsRead = undefined;
        }
      });
    }
    return this.appSettingsRead;
  }

  /** Whether the current app wants PKCE; `false` while there is no app id. */
  private readPkceEnabled(): Promise<boolean> {
    return this.readAppSettings().then((settings) => settings?.pkce_enabled ?? false);
  }

  /**
   * Update the appId and propagate it to all API clients.
   * This ensures that all future API requests use the new appId in their headers.
   *
   * @param appId - The new application ID to set
   *
   * @example
   * ```typescript
   * // Update appId after discovery
   * passflow.setAppId('discovered-app-id-123');
   * ```
   */
  setAppId(appId: string): void {
    if (appId === this.appId) return;
    this.appId = appId;
    this.storageManager.setAppId(appId);
    this.appSettingsRead = undefined;

    // Update all API clients
    this.authApi.setAppId(appId);
    this.appApi.setAppId(appId);
    this.userApi.setAppId(appId);
    this.settingApi.setAppId(appId);
    this.tenantApi.setAppId(appId);
    this.invitationApi.setAppId(appId);
    this.twoFactorApi.setAppId(appId);
    this.upgradeApi.setAppId(appId);
    this.bankLockApi.setAppId(appId);

    this.authService.setAppId(appId);
    // A recovery belongs to the app it was started in.
    this.recovery.cancel();

    // The cached tokens were the previous app's: the cache now holds what is stored for this one.
    this.tokenCacheService.setTokensCache(undefined);
    this.setTokensToCacheFromLocalStorage();
  }

  /**
   * Wraps a `fetch`, returning a new function that adds the access token and handles step-up.
   *
   * A request for the page's own origin or one in `options.origins` (compared exactly: scheme, host
   * and port) that has no `Authorization` header gets `Bearer <access token>`, refreshed first when
   * it has expired. Any other origin, a request with its own header, and a request with no
   * signed-in user go out as given.
   *
   * In a cookie app the same requests go with credentials and `X-Passflow-CSRF: 1` instead of a
   * token, unless they set their own. The session is refreshed first when the access cookie is about
   * to end; when that fails and the session goes on, the request is sent anyway.
   *
   * With `hostedSession: true` it adds no token: a request for the Passflow server's own origin goes
   * with the session cookie and its headers, any other goes out as given, and `origins` is not read.
   * A 401 that says the session is gone turns `hostedSession.state` to `signed-out`.
   *
   * Installs nothing and touches no global — this is the SSR- and
   * React-Native-safe surface. Two verbs exist because the semantics genuinely
   * differ: an axios interceptor mutates, a fetch wrapper returns, and one name
   * would hide which happened.
   *
   * A challenge from Passflow's own API is handled with no further
   * configuration; a challenge from the developer's own backend needs that
   * backend declared via `upgrade.enable({ backend })`.
   *
   * @example
   * ```typescript
   * const authedFetch = passflow.withAuth(fetch, { origins: ['https://api.example.com'] });
   * const res = await authedFetch('https://api.example.com/transfer', { method: 'POST' });
   * if (!res.ok && isUpgradeCancelled(res)) {
   *   // the user declined the step-up — not an authorization failure
   * }
   * ```
   */
  withAuth(next?: FetchLike, options?: WithAuthOptions): FetchLike {
    return this.upgrade.withAuth(next, options);
  }

  /**
   * Attaches step-up handling to an axios instance the caller already owns,
   * **mutating** it, and returns a `detach()` disposer.
   *
   * With `hostedSession: true` it adds no token and reads no `origins`: a request for the Passflow
   * server's own origin goes with the session cookie and its headers, and a 401 that says the session
   * is gone turns `hostedSession.state` to `signed-out`.
   *
   * It also adds a request interceptor with `withAuth`'s rule: a request for the
   * page's own origin or one in `options.origins` (exact scheme, host and port,
   * `baseURL` joined as axios does) that has no `Authorization` header gets
   * `Bearer <access token>`, or credentials and `X-Passflow-CSRF: 1` in a cookie app. The disposer
   * removes both interceptors.
   *
   * The parameter is typed structurally — duck-typed on
   * `interceptors.response.use` — so this package's axios version is not a
   * constraint on the caller's. It returns the disposer rather than the
   * instance on purpose: it mutates, so returning the instance would read as if
   * it had built something.
   *
   * @example
   * ```typescript
   * const api = axios.create({ baseURL: 'https://api.example.com' });
   * const detach = passflow.attachAuth(api, { origins: ['https://api.example.com'] });
   * ```
   */
  attachAuth(instance: ResponseInterceptorHost, options?: WithAuthOptions): () => void {
    return this.upgrade.attachAuth(instance, options);
  }

  /**
   * Builds a ready axios instance with step-up handling and the access token
   * (as `attachAuth`, with `options.origins`) already wired, for a caller with no
   * HTTP client of their own.
   *
   * Pure passthrough of axios' own create options, so `baseURL`, `headers`,
   * `timeout` and `adapter` stay the caller's. A `baseURL` is NOT read as a
   * declared backend — that would derive an interception scope through a side
   * door; declare it with `upgrade.enable({ backend })`.
   *
   * With `hostedSession: true` it adds the session cookie and its headers in place of the token, only
   * for the Passflow server's own origin, as `attachAuth` does then.
   *
   * @example
   * ```typescript
   * const api = passflow.createClient({ baseURL: 'https://api.example.com' }, { origins: ['https://api.example.com'] });
   * ```
   */
  createClient(config?: CreateClientConfig, options?: WithAuthOptions): AxiosInstance {
    return createUpgradeClient(config, (instance) => this.upgrade.attachAuth(instance, options));
  }

  /**
   * The assurance bar the session currently holds, read from the `acr` claim of
   * the stored access token, or of the ID token in cookie mode, which keeps no access token.
   *
   * The server scores `acr` and is the only authority; this is the client-side
   * read of what it last said, and it is what lets an `insufficient` outcome
   * report a real `obtained` bar instead of the bar the ceremony was ranked for.
   */
  private readAssuranceBar(): AssuranceBar | undefined {
    const token =
      this.getDeliveryMode() === TokenDeliveryMode.Cookie
        ? this.storageManager.getIdToken()
        : this.storageManager.getToken(TokenType.access_token);
    if (!token) {
      return undefined;
    }
    try {
      const claims = parseToken(token) as { acr?: unknown; auth_time?: unknown };
      return barOfAcr(typeof claims.acr === 'string' ? claims.acr : undefined);
    } catch {
      // An unparseable token tells us nothing about the bar, and guessing one
      // would be worse than reporting the ranked approximation.
      return undefined;
    }
  }

  /**
   * The one step-up facade with `hostedSession: true`: the cookie session's two rounds, wired to the
   * SDK's own clients and to the helpers as the token session's facade is.
   */
  private createHostedUpgrade(
    hosted: HostedSessionCore,
    common: Pick<Parameters<typeof createUpgradeFacade>[0], 'platform' | 'passflowDomain' | 'factors' | 'relyingPartyId'>,
  ): UpgradeFacade {
    const onSessionChange = (listener: () => void) => this.subscribeToHostedSessionChange(hosted, listener);
    return createUpgradeFacade({
      ...common,
      startUpgrade: async (payload) => {
        try {
          return await this.upgradeApi.startHostedUpgrade(payload, hosted.sessionAppId());
        } catch (error) {
          // Unmapped, the prompt would take it for a spent challenge and ask again.
          if (error instanceof PassflowError && error.id === HOSTED_SESSION_REQUIRED_ERROR_ID) {
            throw new UpgradeSessionChangedError();
          }
          throw error;
        }
      },
      commitRefresh: async (upgrade, pin) => {
        await this.upgradeApi.commitHostedUpgrade(upgrade, hosted.sessionAppId());
        await hosted.confirmAfterStepUp(pin?.sub);
      },
      canCommit: () => ({ ok: true }),
      readSessionPin: () => {
        const sub = hosted.sessionSub();
        return sub ? { sub } : undefined;
      },
      readObtainedBar: () => (hosted.state.status === 'signed-in' ? barOfAcr(hosted.state.session.acr) : undefined),
      // Only while the session was never read is the bar unreadable.
      stopRepeatedElevation: { subscribe: onSessionChange, active: () => hosted.state.status === 'loading' },
      markSessionInvalid: () => hosted.setSignedOut(),
      attachInternalSeam: (factory) => this.attachUpgradeSeam(factory),
      onSessionChange,
      hostedRequests: hosted.requests,
      rejectSessionChanged: true,
      readSender: () => hosted.sessionSub(),
    });
  }

  /** Every axios client this instance owns, which is every surface a Passflow 401 can arrive on. */
  private axiosClients(): AxiosClient[] {
    return [
      this.authApi['axiosClient'],
      this.appApi['axiosClient'],
      this.userApi['axiosClient'],
      this.settingApi['axiosClient'],
      this.tenantApi['axiosClient'],
      this.invitationApi['axiosClient'],
      this.twoFactorApi['axiosClient'],
      this.upgradeApi['axiosClient'],
      this.bankLockApi['axiosClient'],
    ];
  }

  /**
   * Installs (or clears) §4.4's internal seam on every one of the SDK's own
   * clients.
   *
   * Each client gets a handler bound to its OWN `replay`, so a replayed request
   * goes back out through the instance that issued it. The seam is consulted
   * inside the existing error interceptor, which is where it has to live: axios
   * runs response interceptors FIFO and that handler converts the `AxiosError`
   * into a `PassflowError` with no headers and no config, so anything
   * registered afterwards is structurally too late.
   */
  private attachUpgradeSeam(
    factory: ((reissue: (config: unknown) => Promise<unknown>) => (error: unknown) => Promise<unknown>) | undefined,
  ): void {
    for (const client of this.axiosClients()) {
      if (!factory) {
        client.setUpgradeInterceptor(undefined);
        continue;
      }
      const handler = factory((config) => client.replay(config as Parameters<AxiosClient['replay']>[0]));
      client.setUpgradeInterceptor(handler as unknown as AxiosUpgradeHandler);
    }
  }

  /**
   * Notifies on a session change, which the facade answers by discarding its
   * controller.
   *
   * `SignIn` and `SignOut` both count: a challenge is server-bound to the
   * session's `sid`, so an elevation abandoned across either boundary must never
   * elevate the NEW session.
   */
  private subscribeToSessionChange(listener: () => void): () => void {
    const subscriber: PassflowSubscriber = {
      onAuthChange: () => listener(),
    };
    this.subscribeStore.subscribe(subscriber, [PassflowEvent.SignIn, PassflowEvent.SignOut]);
    return () => this.subscribeStore.unsubscribe(subscriber);
  }

  /**
   * `subscribeToSessionChange` for the hosted session: a sign-out, or another person than the one
   * read last. The read after a step-up's own commit names the same person, so it does not count.
   */
  private subscribeToHostedSessionChange(hosted: HostedSessionCore, listener: () => void): () => void {
    let sub = hosted.sessionSub();
    const subscriber: PassflowSubscriber = {
      onAuthChange: (_event, payload) => {
        const { state } = payload as { state: HostedSessionState };
        if (state.status === 'signed-out') {
          sub = undefined;
          listener();
        } else if (state.status === 'signed-in') {
          const previous = sub;
          sub = state.session.sub;
          if (previous !== undefined && previous !== sub) listener();
        }
      },
    };
    this.subscribeStore.subscribe(subscriber, [PassflowEvent.HostedSessionChanged]);
    return () => this.subscribeStore.unsubscribe(subscriber);
  }

  // Session management
  /**
   * Configure session callbacks and check current session status.
   *
   * **WARNING**: Calling this method multiple times will overwrite previously registered callbacks.
   * Only the most recent `createSession` and `expiredSession` callbacks will be active.
   *
   * @param params - Session configuration parameters
   * @param params.createSession - Callback invoked when a valid session exists or is created
   * @param params.expiredSession - Callback invoked when no valid session exists
   * @param params.doRefresh - Whether to automatically refresh expired tokens (default: false)
   * @returns Promise that resolves when session check is complete
   *
   * @example
   * ```typescript
   * await passflow.session({
   *   createSession: async ({ tokens, parsedTokens }) => {
   *     console.log('User is authenticated', parsedTokens?.access_token?.sub);
   *     // Initialize user session in your app
   *   },
   *   expiredSession: async () => {
   *     console.log('User session expired');
   *     // Redirect to login or show login modal
   *   },
   *   doRefresh: true // Automatically refresh tokens if expired
   * });
   * ```
   *
   * With `hostedSession: true` neither callback runs: read `hostedSession.state`.
   */
  session: ({ createSession, expiredSession, doRefresh }: SessionParams) => Promise<void> = async ({
    createSession,
    expiredSession,
    doRefresh = false,
  }) => {
    this.createSessionCallback = createSession;
    this.expiredSessionCallback = expiredSession;
    this.doRefreshTokens = doRefresh;

    await this.submitSessionCheck();
  };

  private async submitSessionCheck() {
    if (this.hosted) return;
    let tokens;
    let parsedTokens;
    try {
      tokens = await this.authService.getTokens(this.doRefreshTokens);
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

    if (tokens && this.createSessionCallback) {
      await this.createSessionCallback({ tokens, parsedTokens });
    }

    if (!tokens && this.expiredSessionCallback) {
      await this.expiredSessionCallback();
    }
  }

  // Event subscription
  /**
   * Subscribe to Passflow authentication events.
   *
   * @param subscriber - Subscriber function that receives event type and payload
   * @param events - Optional array of specific events to listen for. If omitted, subscribes to all events.
   *
   * @example
   * ```typescript
   * // Subscribe to all events
   * passflow.subscribe((event, payload) => {
   *   console.log('Event:', event, payload);
   * });
   *
   * // Subscribe to specific events only
   * passflow.subscribe(
   *   (event, payload) => {
   *     if (event === PassflowEvent.SignIn) {
   *       console.log('User signed in', payload.tokens);
   *     }
   *   },
   *   [PassflowEvent.SignIn, PassflowEvent.SignOut]
   * );
   * ```
   */
  subscribe(subscriber: PassflowSubscriber, events?: PassflowEvent[]) {
    this.subscribeStore.subscribe(subscriber, events);

    // Initialize token cache service and token event listener
    this.tokenCacheService.initialize();
  }

  /**
   * Unsubscribe from Passflow authentication events.
   *
   * @param subscriber - The subscriber function to remove
   * @param events - Optional array of specific events to unsubscribe from. If omitted, unsubscribes from all events.
   *
   * @example
   * ```typescript
   * const subscriber = (event, payload) => console.log(event, payload);
   *
   * // Subscribe
   * passflow.subscribe(subscriber);
   *
   * // Later, unsubscribe
   * passflow.unsubscribe(subscriber);
   * ```
   */
  unsubscribe(subscriber: PassflowSubscriber, events?: PassflowEvent[]) {
    this.subscribeStore.unsubscribe(subscriber, events);
  }

  // Token handling
  /**
   * Handle OAuth redirect callback and take tokens from the URL query or fragment.
   * This method should be called on the redirect page after authentication.
   *
   * The tokens are removed from the URL at once. Core accepts URL tokens only for apps in Simple
   * mode: the app settings are read (`pkce_enabled` must be `false`; an SDK-mode app, no app id or
   * a failed read is refused with code `TOKENS_IN_URL_NOT_ALLOWED`), then the tokens are verified in
   * the background against the configured server's published keys and this app id. `SignIn` with
   * `source: 'tokens-in-url'` (tokens saved; `state` set when the URL carried one), or `Error` with
   * operation `tokens.from-url` (nothing saved), reports the outcome, so subscribe first.
   *
   * @example
   * ```typescript
   * // On your redirect page (e.g., /auth/callback)
   * passflow.subscribe(
   *   { onAuthChange: (event, payload) => console.log(event, payload) },
   *   [PassflowEvent.SignIn, PassflowEvent.Error],
   * );
   * passflow.handleTokensRedirect();
   * ```
   *
   * A PKCE federated landing (`?code=&user_state=`) or a hosted sign-in landing
   * (`?code=&state=`) returns `undefined` and finishes in the background: `SignIn`,
   * `TwoFactorRequired` or `Error` is the signal. With `deferFederatedLanding` it is left to
   * `completeFederatedLanding()`.
   *
   * With `hostedSession: true` it takes no tokens and no landing: it reads only `?error=`. Call
   * `completeFederatedLanding()` for a landing.
   */
  handleTokensRedirect(): void {
    this.checkAndSetTokens();
  }

  /**
   * Takes a landing on this page, for an instance built with `deferFederatedLanding`: a PKCE
   * federated landing (`?code=&user_state=`), else a hosted sign-in landing
   * (`?code=&state=`). The code is exchanged in the background, so subscribe first:
   * - federated: `SignIn` with `source: 'federated-landing'`, `TwoFactorRequired`, or `Error` with
   *   operation `federated.redirect`;
   * - hosted sign-in: `SignIn` with `source: 'oidc-landing'`, or one `Error` with operation
   *   `oidc.redirect` (also for a landing refused here, such as a `state` this tab did not send).
   *
   * @returns true when this tab started that sign-in: the URL is cleaned at once and the outcome
   * arrives by event. On false, neither the URL nor the stored proof key has changed and no event
   * follows, so an instance that has its app id can still take it.
   *
   * With `hostedSession: true` only this method takes a landing, never the constructor or
   * `handleTokensRedirect`, there is no hosted sign-in landing, and tokens in the URL are not read. It
   * also takes `#tfa_token=` (`TwoFactorRequired`), `#challenge_id=&email_verification_required=true`
   * (`EmailVerificationRequired`, finished by `verifyEmailCode`) and a `code` this tab cannot
   * exchange (`Error` with operation `federated.redirect`).
   */
  completeFederatedLanding(): boolean {
    if (this.hosted) {
      return (
        this.takeFederatedLanding() ||
        this.adoptTwoFactorTokenFromUrl(this.platform.getCurrentUrl()) ||
        this.takeEmailCodeLanding() ||
        this.refuseFederatedCode()
      );
    }
    return this.takeFederatedLanding() || this.takeOidcLanding();
  }

  private checkAndSetTokens(): void {
    // Tokens in the URL are left alone, and a landing waits for `completeFederatedLanding()`.
    if (this.hosted) {
      this.error = this.checkErrorsFromURL();
      return;
    }

    // Cache the URL once to avoid redundant calls (especially for async/expensive adapters)
    const currentUrl = this.platform.getCurrentUrl();

    // Check query params first, then fall back to hash
    // React SDK may put tokens in hash (more secure), while some OAuth flows use query params
    let urlParams = new URLSearchParams(currentUrl?.search ?? '');

    // If no access_token in query params, check hash
    if (!urlParams.get('access_token') && currentUrl?.hash) {
      // Hash format: #access_token=xxx&refresh_token=yyy
      const hashParams = new URLSearchParams(currentUrl.hash.substring(1));
      if (hashParams.get('access_token')) {
        urlParams = hashParams;
      }
    }

    // A sign-in that owes its second factor lands with `#tfa_token=` and no
    // tokens (a federated GET callback on a non-PKCE app).
    if (!urlParams.get('access_token') && this.adoptTwoFactorTokenFromUrl(currentUrl)) {
      this.error = undefined;
      return undefined;
    }

    const access_token = urlParams.get('access_token');
    const refresh_token = urlParams.get('refresh_token');
    const id_token = urlParams.get('id_token');
    const state = urlParams.get('state') ?? undefined;
    const scopes: string[] = urlParams.get('scopes')?.split(',') ?? this.scopes;

    if (access_token) {
      // Validate JWT format for access_token
      if (!isValidJWTFormat(access_token)) {
        const errorPayload: OperationErrorPayload = {
          operation: 'tokens.from-url',
          message: 'Invalid access token format received',
          code: 'INVALID_TOKEN_FORMAT',
        };
        notifyError(this.subscribeStore, errorPayload);
        this.cleanupUrlParams(currentUrl);
        return undefined;
      }

      // Validate optional refresh_token if present
      if (refresh_token && !isValidJWTFormat(refresh_token)) {
        const errorPayload: OperationErrorPayload = {
          operation: 'tokens.from-url',
          message: 'Invalid refresh token format received',
          code: 'INVALID_TOKEN_FORMAT',
        };
        notifyError(this.subscribeStore, errorPayload);
        this.cleanupUrlParams(currentUrl);
        return undefined;
      }

      // Validate optional id_token if present
      if (id_token && !isValidJWTFormat(id_token)) {
        const errorPayload: OperationErrorPayload = {
          operation: 'tokens.from-url',
          message: 'Invalid ID token format received',
          code: 'INVALID_TOKEN_FORMAT',
        };
        notifyError(this.subscribeStore, errorPayload);
        this.cleanupUrlParams(currentUrl);
        return undefined;
      }

      const tokens: Tokens = {
        access_token,
        refresh_token: refresh_token ?? undefined,
        id_token: id_token ?? undefined,
        scopes,
      };

      this.cleanupUrlParams(currentUrl);
      this.error = undefined;
      // Core accepts URL tokens only for apps in Simple mode (`pkce_enabled === false`); an SDK-mode
      // app, an unknown mode (no app id, a failed settings read) is refused. A refusal, or a failure
      // to verify or to save the tokens, is one `tokens.from-url` Error; what runs after SignIn
      // (subscribers, the session check) reports its own failures.
      this.readAppSettings()
        .catch(() => undefined)
        .then((settings) => {
          if (settings?.pkce_enabled !== false || this.authService.deliversByCookie(settings)) throw tokensInUrlNotAllowed();
          return verifyUrlTokens(this.url, this.appId, tokens);
        })
        .then(() => {
          // URL tokens mean we're in JSON mode, not cookie/BFF mode
          // Clear any stored delivery mode to ensure consistent behavior
          this.storageManager.clearDeliveryMode();
          this.storageManager.saveTokens(tokens, undefined, { replace: true });
          if (currentUrl) this.authService.recordHostedSignIn(currentUrl.origin + currentUrl.pathname, tokens);
          this.tokenCacheService.setTokensCache(tokens);
          this.authService.refresh.sessionStarted();
        })
        .then(
          () => {
            this.subscribeStore.notify(PassflowEvent.SignIn, {
              tokens,
              parsedTokens: this.getParsedTokens(),
              source: 'tokens-in-url',
              ...(state ? { state } : {}),
            });
            return this.submitSessionCheck();
          },
          (error: unknown) =>
            notifyError(this.subscribeStore, {
              operation: 'tokens.from-url',
              message: error instanceof Error ? error.message : 'Tokens in the URL could not be verified',
              code: error instanceof PassflowOidcError ? error.code : 'TOKEN_NOT_VERIFIED',
              originalError: error,
            }),
        );
      return undefined;
    } else {
      this.cleanupUrlParams(currentUrl);
      if (!this.deferFederatedLanding && !this.takeFederatedLanding()) {
        this.takeOidcLanding();
      }
      this.error = this.checkErrorsFromURL();
    }
    return undefined;
  }

  /**
   * Removes only `code` and `user_state`, and only once the code is taken, so `appid` and
   * `redirectto` stay for the login page. A code this tab did not ask for leaves the URL as it is.
   */
  private takeFederatedLanding(): boolean {
    const currentUrl = this.platform.getCurrentUrl();
    if (!currentUrl) return false;

    const urlParams = new URLSearchParams(currentUrl.search);
    const code = urlParams.get('code');
    // The hosted login page takes no tokens from the URL, so it does not look for them.
    const hasTokens =
      !this.hosted && (urlParams.get('access_token') || new URLSearchParams(currentUrl.hash?.substring(1)).get('access_token'));
    if (hasTokens || !code || !urlParams.get('user_state') || !this.authService.handleFederatedCode(code)) {
      return false;
    }

    this.replaceQuery(currentUrl, urlParams, ['code', 'user_state'], currentUrl.hash);
    return true;
  }

  /** Rewrites the page's address: `query` without `names`, and `hash` as given. */
  private replaceQuery(url: CurrentUrlInfo, query: URLSearchParams, names: string[], hash: string): void {
    for (const name of names) query.delete(name);
    const rest = query.toString();
    this.platform.replaceUrl(url.pathname + (rest ? `?${rest}` : '') + hash);
  }

  /**
   * A federated sign-in on the hosted login page whose account has no proved email: the server mailed
   * a code and lands here with its challenge in the fragment.
   */
  private takeEmailCodeLanding(): boolean {
    const currentUrl = this.platform.getCurrentUrl();
    if (!currentUrl?.hash) return false;
    const fragment = new URLSearchParams(currentUrl.hash.substring(1));
    const challengeId = fragment.get('challenge_id');
    if (!challengeId || fragment.get('email_verification_required') !== 'true') return false;

    fragment.delete('challenge_id');
    fragment.delete('email_verification_required');
    const rest = fragment.toString();
    this.replaceQuery(currentUrl, new URLSearchParams(currentUrl.search), ['user_state'], rest ? `#${rest}` : '');
    this.authService.handleFederatedEmailCode(challengeId);
    return true;
  }

  /** A `code` on the hosted login page that this tab cannot exchange: the page must not wait for it. */
  private refuseFederatedCode(): boolean {
    const currentUrl = this.platform.getCurrentUrl();
    // With no app id yet the code waits for the instance built once the page knows it.
    if (!currentUrl || !this.appId) return false;
    const query = new URLSearchParams(currentUrl.search);
    if (!query.get('code')) return false;
    this.replaceQuery(currentUrl, query, ['code', 'user_state'], currentUrl.hash);
    this.authService.refuseFederatedCode();
    return true;
  }

  /** A hosted sign-in landing (`?code=&state=`); see `completeFederatedLanding()`. */
  private takeOidcLanding(): boolean {
    const currentUrl = this.platform.getCurrentUrl();
    return currentUrl ? this.authService.handleOidcLanding(currentUrl) : false;
  }

  /**
   * Adopts a `#tfa_token=` fragment: the 2FA token goes to the TwoFactorService
   * through `TwoFactorRequired`, exactly as a password sign-in's does, and the
   * token and `user_state` leave the URL. Nothing is saved as a session. After a
   * PKCE federated sign-in this tab started, its verifier becomes the pending PKCE
   * sign-in, so the code the second factor answers with is exchanged.
   *
   * @returns true when the URL carried a 2FA token
   */
  private adoptTwoFactorTokenFromUrl(currentUrl: CurrentUrlInfo | null): boolean {
    if (!currentUrl?.hash) return false;
    const hashParams = new URLSearchParams(currentUrl.hash.substring(1));
    const tfaToken = hashParams.get('tfa_token');
    if (!tfaToken) return false;

    hashParams.delete('tfa_token');
    const rest = hashParams.toString();
    const query = new URLSearchParams(currentUrl.search);
    query.delete('user_state');
    const search = query.toString();
    this.platform.replaceUrl(currentUrl.pathname + (search ? `?${search}` : '') + (rest ? `#${rest}` : ''));

    if (!isValidJWTFormat(tfaToken)) {
      const errorPayload: OperationErrorPayload = {
        operation: 'tokens.from-url',
        message: 'Invalid 2FA token format received',
        code: 'INVALID_TOKEN_FORMAT',
      };
      notifyError(this.subscribeStore, errorPayload);
      return true;
    }

    this.authService.handleFederatedTwoFactor(tfaToken);
    return true;
  }

  private checkErrorsFromURL(): Error | undefined {
    const urlParams = new URLSearchParams(this.platform.getCurrentUrl()?.search ?? '');
    const error = urlParams.get('error');
    if (error) {
      // Sanitize error message to prevent XSS
      const sanitized = sanitizeErrorMessage(error);
      return new Error(sanitized);
    }
    return undefined;
  }

  /**
   * When a token appears in the query or the fragment, removes every token, `client_challenge` and
   * `user_state` from the query, and those and `state` from whichever part carried the tokens, in
   * one history replace. Other params stay, in the query and in the fragment.
   */
  private cleanupUrlParams(url: CurrentUrlInfo | null): void {
    if (!url) return; // no URL context (SSR or unsupported environment)

    const names = ['access_token', 'refresh_token', 'id_token'];
    const query = new URLSearchParams(url.search);
    const hash = new URLSearchParams(url.hash?.substring(1));
    const queryHasTokens = names.some((name) => query.get(name));
    const hashHasTokens = names.some((name) => hash.get(name));
    if (!hashHasTokens && !queryHasTokens) return;

    const landing = [...names, 'client_challenge', 'user_state'];
    for (const name of [...landing, ...(queryHasTokens ? ['state'] : [])]) query.delete(name);
    const rest = query.toString();
    let fragment = url.hash ?? '';
    if (hashHasTokens) {
      for (const name of [...landing, 'state']) hash.delete(name);
      const hashRest = hash.toString();
      fragment = hashRest ? `#${hashRest}` : '';
    }
    this.platform.replaceUrl(url.pathname + (rest ? `?${rest}` : '') + fragment);
  }

  private setTokensToCacheFromLocalStorage(): void {
    let tokens = this.storageManager.getTokens();

    // If tokens don't have access_token, check for inconsistent state
    // This can happen if delivery_mode is set to BFF but tokens were actually saved in JSON mode
    if (!tokens?.access_token) {
      const deliveryMode = this.storageManager.getDeliveryMode();
      if (deliveryMode) {
        // Delivery mode is set (cookie/BFF mode)
        // Check if this is legitimate cookie mode or stale state

        if (tokens?.id_token && this.storageManager.hasCookieModeIdToken()) {
          // Legitimate cookie/BFF mode: we have id_token from cookie mode storage
          // Access token is in HttpOnly cookies, not localStorage - this is valid
          // An invalid session's claims stay out of the cache until a check or a refresh succeeds
          if (!this.tokenCacheService.isStoredSessionInvalid?.()) this.tokenCacheService.setTokensCache(tokens);
          return;
        }

        // Check if there are JSON mode tokens that should be used instead
        if (this.storageManager.hasJsonModeTokens()) {
          // Stale state: delivery_mode is set but JSON tokens exist
          // Clear delivery mode and use JSON tokens
          this.storageManager.clearDeliveryMode();
          tokens = this.storageManager.getTokens();
        } else {
          // No valid tokens in either mode - clean up completely
          this.storageManager.deleteTokens();
          return;
        }
      }
    }

    if (tokens) {
      this.tokenCacheService.setTokensCache(tokens);
    }
  }

  /**
   * Get cached tokens from memory without triggering a refresh.
   *
   * @returns Cached tokens or undefined if not cached
   *
   * @example
   * ```typescript
   * const tokens = passflow.getCachedTokens();
   * if (tokens) {
   *   console.log('Access token:', tokens.access_token);
   * }
   * ```
   */
  getCachedTokens() {
    return this.tokenCacheService.getTokens();
  }

  /**
   * Get cached tokens from memory and automatically refresh if expired.
   *
   * @returns Promise resolving to tokens or undefined
   *
   * @example
   * ```typescript
   * const tokens = await passflow.getTokensWithRefresh();
   * // Tokens are guaranteed to be valid or undefined
   * ```
   */
  getTokensWithRefresh() {
    return this.tokenCacheService.getTokensWithRefresh();
  }

  /**
   * Get parsed JWT tokens with decoded claims.
   *
   * @returns Parsed token objects with decoded payloads
   *
   * @example
   * ```typescript
   * const parsed = passflow.getParsedTokens();
   * if (parsed?.access_token) {
   *   console.log('User ID:', parsed.access_token.sub);
   *   console.log('Expires at:', new Date(parsed.access_token.exp * 1000));
   * }
   * ```
   */
  getParsedTokens() {
    return this.tokenCacheService.getParsedTokens();
  }

  /**
   * The signed-in user's tenant membership: from the ID token, else from the access token.
   * Under the default scopes and claim lists the ID token carries `tenants`: it needs `openid` and a
   * tenant scope (`tenant:all` names every tenant, `tenant:<id>` one). The access token carries it
   * only when an app or resource claim list names `tenants`. `undefined` means neither token carries
   * membership: the scopes or claim lists leave it out, or the user belongs to no tenant (the server
   * omits an empty claim). Display data: the server authorizes every tenant call.
   *
   * @example
   * ```typescript
   * const tenants = passflow.getMembership()?.tenants ?? [];
   * const admin = tenants.some((t) => t.roles.includes('admin'));
   * ```
   */
  getMembership(): UserMembership | undefined {
    return sessionMembership(this.tokenCacheService.getParsedTokens());
  }

  /**
   * Check if the cached tokens are expired.
   *
   * @returns True if tokens are expired, false otherwise
   *
   * @example
   * ```typescript
   * if (passflow.areTokensExpired()) {
   *   await passflow.refreshToken();
   * }
   * ```
   */
  areTokensExpired() {
    return this.tokenCacheService.isExpired();
  }

  // Auth delegation methods
  /**
   * Check if the user is currently authenticated with valid tokens.
   *
   * @returns True if user has valid, non-expired tokens
   *
   * @example
   * ```typescript
   * if (passflow.isAuthenticated()) {
   *   console.log('User is logged in');
   * } else {
   *   console.log('User needs to sign in');
   * }
   * ```
   */
  isAuthenticated(): boolean {
    if (this.hosted) return this.hosted.state.status === 'signed-in';
    // Cookie/BFF: no access token is readable; the id token and the session state decide.
    const mode = this.getDeliveryMode();
    if (mode === TokenDeliveryMode.Cookie || mode === TokenDeliveryMode.BFF) {
      return this.authService.isAuthenticated(this.tokenCacheService.getParsedTokens() ?? {});
    }
    const tokens = this.storageManager.getTokens();
    if (!tokens || !tokens.access_token) return false;

    // Use cached parsed tokens instead of re-parsing
    const parsedTokens = this.tokenCacheService.getParsedTokens();
    if (!parsedTokens) return false;

    return this.authService.isAuthenticated(parsedTokens);
  }

  /**
   * Sign in a user with email/username and password.
   *
   * @param payload - Sign-in credentials and options
   * @param payload.email - User's email or username
   * @param payload.password - User's password
   * @param payload.scopes - Optional scopes to request (defaults to SDK scopes)
   * @returns Promise with authorization response containing tokens
   * May answer an email verification step instead of tokens: check it with
   * `isEmailVerificationStep(response)`. With a `challenge_id`, finish with `verifyEmailCode`.
   * @throws {PassflowError} If authentication fails
   *
   * @example
   * ```typescript
   * try {
   *   const response = await passflow.signIn({
   *     email: 'user@example.com',
   *     password: 'secure-password'
   *   });
   *   console.log('Signed in successfully', response.access_token);
   * } catch (error) {
   *   console.error('Sign in failed', error.message);
   * }
   * ```
   */
  async signIn(payload: PassflowSignInPayload, options?: PassflowAuthOptions): Promise<PassflowAuthorizationResponse> {
    const response = await this.authService.signIn(payload, options);

    return response;
  }

  /**
   * Register a new user account with a password.
   *
   * @param payload - Registration details
   * @param payload.user - The new user: `password` and at least one of `email`, `phone_number` or
   *   `username`. A username alone is enough.
   * @param payload.scopes - Optional scopes to request
   * @returns Promise with authorization response containing tokens
   * May answer an email verification step instead of tokens: check it with
   * `isEmailVerificationStep(response)`. With a `challenge_id`, finish with `verifyEmailCode`.
   * @throws {PassflowError} If registration fails
   *
   * @example
   * ```typescript
   * try {
   *   const response = await passflow.signUp({
   *     user: { username: 'newuser', password: 'secure-password' },
   *   });
   *   console.log('Account created', response.access_token);
   * } catch (error) {
   *   console.error('Sign up failed', error.message);
   * }
   * ```
   */
  async signUp(payload: PassflowSignUpPayload, options?: PassflowAuthOptions): Promise<PassflowAuthorizationResponse> {
    const response = await this.authService.signUp(payload, options);

    return response;
  }

  /**
   * Initiate passwordless authentication by sending a magic link or OTP.
   *
   * @param payload - Passwordless sign-in configuration
   * @param payload.email - User's email address
   * @param payload.method - Delivery method ('email' or 'sms')
   * @returns Promise with response indicating if the code was sent
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * // Send magic link via email
   * const response = await passflow.passwordlessSignIn({
   *   email: 'user@example.com',
   *   method: 'email'
   * });
   * console.log('Magic link sent:', response.success);
   * ```
   */
  passwordlessSignIn(
    payload: PassflowPasswordlessSignInPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowPasswordlessResponse> {
    return this.authService.passwordlessSignIn(payload, options);
  }

  /**
   * Complete passwordless authentication by verifying the OTP or token.
   *
   * @param payload - Verification payload
   * @param payload.email - User's email address
   * @param payload.code - Verification code from email/SMS
   * @param payload.scopes - Optional scopes to request
   * @returns Promise with validation response containing tokens
   * @throws {PassflowError} If verification fails
   *
   * @example
   * ```typescript
   * try {
   *   const response = await passflow.passwordlessSignInComplete({
   *     email: 'user@example.com',
   *     code: '123456'
   *   });
   *   console.log('Passwordless sign-in complete', response.access_token);
   * } catch (error) {
   *   console.error('Invalid code', error.message);
   * }
   * ```
   */
  async passwordlessSignInComplete(
    payload: PassflowPasswordlessSignInCompletePayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowValidationResponse> {
    const response = await this.authService.passwordlessSignInComplete(payload, options);

    return response;
  }

  /**
   * Waits for a magic-link sign-in this tab started to be approved on another device, then
   * finishes it here. Polls every 3 s until the challenge expires; network errors, 429 and 5xx keep
   * polling. Emits `SignIn` or `TwoFactorRequired` as any other sign-in does.
   *
   * Aborting rejects with `signal.reason` and keeps the sign-in, so a later call can wait again.
   * Once the approval has been read, the token exchange finishes regardless of the signal.
   *
   * @param challengeId - The `challenge_id` from `passwordlessSignIn`
   * @param options - Optional `signal` to stop waiting
   * @returns `signed-in` with the tokens (under an OIDC parent with only `redirect_url` or
   * `form_post`), or `second-factor-required`, `denied`, `expired`, `completed`
   * @throws When this tab no longer holds the sign-in, on a refused status poll, or on a failed exchange
   *
   * @example
   * ```typescript
   * const { challenge_id } = await passflow.passwordlessSignIn(payload);
   * const pending = passflow.getPendingPasswordlessSignIn(challenge_id);
   * if (pending) {
   *   showCode(pending.matchCode);
   *   const result = await passflow.waitForPasswordlessSignIn(challenge_id);
   * }
   * ```
   */
  waitForPasswordlessSignIn(challengeId: string, options?: { signal?: AbortSignal }): Promise<PasswordlessWaitResult> {
    return this.authService.waitForPasswordlessSignIn(challengeId, options);
  }

  /**
   * The code to show while waiting for approval on another device.
   *
   * @param challengeId - The `challenge_id` from `passwordlessSignIn`
   * @returns The match code and expiry (epoch milliseconds), or `undefined` unless this tab started
   * that sign-in and it can be approved from another device
   */
  getPendingPasswordlessSignIn(challengeId: string): { matchCode: string; expiresAt: number } | undefined {
    return this.authService.getPendingPasswordlessSignIn(challengeId);
  }

  /**
   * Reads what the device that opened a magic link shows before approving: app, requesting browser
   * and OS, location, time and attempts left. It holds no identity and changes nothing on the server.
   *
   * @param challengeId - The `challenge_id` from the link
   * @returns The approval context
   * @throws {PassflowError} If the challenge is unknown or cannot be approved
   */
  getPasswordlessApproval(challengeId: string): Promise<PasswordlessApprovalInfo> {
    return this.authService.getPasswordlessApproval(challengeId);
  }

  /**
   * Approves or denies a waiting sign-in from the device that opened the magic link. The tab that
   * started the sign-in finishes it; this device gets no tokens.
   *
   * @param challengeId - The `challenge_id` from the link
   * @param otp - The one-time code from the link
   * @param approve - `true` to approve, `false` to deny
   * @param matchCode - The code the user read from the waiting tab. Needed to approve.
   * @throws {PassflowError} If the code is wrong, the sign-in is expired or already decided
   */
  decidePasswordlessApproval(challengeId: string, otp: string, approve: boolean, matchCode?: string): Promise<void> {
    return this.authService.decidePasswordlessApproval(challengeId, otp, approve, matchCode);
  }

  /**
   * Finishes a sign-up, sign-in or password change that answered with `email_verification_required`
   * and a `challenge_id`, using the code the user received by email. Answers like `signIn`: a new
   * token pair, or a `tfa_token` when a second factor is owed (`isTwoFactorVerificationRequired()`
   * is then true).
   *
   * Emits `Register` for a challenge this instance got from `signUp`, and `SignIn` otherwise. The
   * challenges are remembered in memory only, so a code typed in another tab or after the
   * `Passflow` instance was recreated emits `SignIn`, even for a sign-up.
   *
   * @param payload.challenge_id - The `challenge_id` from the email verification step
   * @param payload.otp - The code from the email
   * @throws {PassflowError} wrong, expired or spent code (`error.otp.*`), unknown challenge (`error.not.found`)
   *
   * @example
   * ```typescript
   * const step = await passflow.signUp({ user: { email, password } });
   * if (isEmailVerificationStep(step) && step.challenge_id) {
   *   const response = await passflow.verifyEmailCode({ challenge_id: step.challenge_id, otp: '123456' });
   * }
   * ```
   */
  async verifyEmailCode(payload: PassflowEmailCodePayload): Promise<PassflowAuthorizationResponse> {
    return await this.authService.verifyEmailCode(payload);
  }

  /**
   * Centralized error handler for all public methods.
   * Creates proper ErrorPayload, distinguishes PassflowError from generic Error,
   * notifies error event, and re-throws the error.
   *
   * Reports at most once per error object: when a service already reported it (a 2FA wrapper,
   * a sign-in), the service's more specific report stands and nothing is added here.
   *
   * @param error - The error to handle
   * @param operation - The operation that failed (`ErrorPayload.operation`)
   * @param context - Context description for the fallback message
   * @throws The original error after handling
   */
  /**
   * Asks the server whether this app may redirect to `url`.
   *
   * Navigate to the address it resolves to, not the one passed in. Treat any rejection as a refusal.
   *
   * @param url - The address to check
   * @returns The address to navigate to
   * @throws {PassflowError} `error.app.redirect.url.not.registered` when refused, or a request error
   */
  async checkRedirectUrl(url: string): Promise<string> {
    try {
      return await this.authService.checkRedirectUrl(url);
    } catch (error) {
      this.handleError(error, 'redirect.check', 'Redirect check');
    }
  }

  /**
   * Sets the token provider for an app in `human_only` bot mode that uses its own anti-bot
   * provider (Turnstile, hCaptcha, reCAPTCHA). Before each covered sign-in request the SDK calls it
   * with `{ action: 'passflow_auth', operation, provider, siteKey }` and sends the token it resolves
   * with in `X-Passflow-Anti-Bot`. Not called on a `bot_friendly` app, nor with the built-in check.
   *
   * It is also called on any app when the server's attack protection answers a covered call with
   * a 403 that names one of these providers: `provider` and `siteKey` then come from that answer,
   * so the widget to render may differ from the app's own. The call is sent again once with the
   * token. `undefined` removes it.
   *
   * @example
   * ```typescript
   * passflow.setAntiBotTokenProvider(({ provider, siteKey }) => renderWidget(provider, siteKey));
   * ```
   */
  setAntiBotTokenProvider(provider: AntiBotTokenProvider | undefined): void {
    this.antiBot.setTokenProvider(provider);
  }

  /**
   * Sets the function that gives the id of each browser risk provider the app has on
   * (`attack_protection` in the app settings): the Fingerprint agent's `event_id`, the Stytch
   * telemetry id, the Castle request token. Before each `signIn` and `signUp` request (a resend
   * included) the SDK calls it once per provider with that provider's public values, and sends the
   * id in `X-Passflow-Fingerprint-Event`, `X-Passflow-Stytch-Telemetry` or `X-Passflow-Castle-Token`.
   * The request waits for it.
   *
   * A rejection or `''` sends no header for that provider and the sign-in goes on; so does an app
   * with a provider on and no function set (a warning is logged). The SDK loads no vendor script.
   * `undefined` removes it.
   *
   * @example
   * ```typescript
   * passflow.setRiskIdProvider(async (context) => {
   *   switch (context.provider) {
   *     case 'fingerprint':
   *       return (await fingerprintAgent.get()).event_id;
   *     case 'stytch':
   *       return stytch.getTelemetryId({ publicToken: context.publicToken });
   *     case 'castle':
   *       return castle.createRequestToken();
   *   }
   * });
   * ```
   */
  setRiskIdProvider(provider: RiskIdProvider | undefined): void {
    this.riskIds.setProvider(provider);
  }

  /**
   * A fresh `X-Passflow-Anti-Bot` value for a request the SDK does not send itself:
   * `POST /auth/session/exchange`, `/oidc/device/authenticate`, `/oidc/device/passkey/start`.
   * `undefined` when the app is not `human_only`: send no header then. A value is accepted once.
   *
   * The device page has no app id: it passes `settings` from `GET /oidc/device/info` and
   * `device: { userCode, csrfToken }`, and this instance must have `url` set to the page's origin.
   *
   * @throws {PassflowError} When the challenge, the solve or the token provider fails
   */
  async antiBotToken(request: AntiBotTokenRequest): Promise<string | undefined> {
    try {
      return (await this.antiBot.headerFor(request))?.value;
    } catch (error) {
      this.handleError(error, 'anti-bot.token', 'Anti-bot token');
    }
  }

  private handleError(error: unknown, operation: PassflowOperation, context: string): never {
    // Not a failure to report: the page is being left. The caller still gets the rejection.
    if (isCancelledByBrowser(error)) throw error;
    const errorPayload: OperationErrorPayload = {
      operation,
      message: error instanceof Error ? error.message : `${context} failed`,
      originalError: error,
      code: error instanceof PassflowError ? error.id : undefined,
    };
    notifyError(this.subscribeStore, errorPayload);
    throw error;
  }

  /**
   * Sign out the current user and clear all tokens.
   *
   * When this browser still has a hosted sign-in (`authRedirect()`) from the app, also one followed
   * by another user's sign-in with the app's own form, the page then leaves for the server's
   * `/oidc/end_session`, which ends the hosted login's own session and sends the browser to
   * `options.postLogoutRedirectUri`, by default the address the hosted sign-in landed on. Code after
   * `await logOut()` may then not run. With no hosted sign-in before, a user who signed in in the app
   * itself stays on the page. In a cookie app only the stored user's own hosted sign-in counts.
   *
   * The page may navigate, reload or close right after the call: the logout request is then finished by the
   * browser. After a hosted sign-in await it instead, and do not navigate yourself: another navigation takes the
   * place of the `/oidc/end_session` visit. Offline only this browser is signed out.
   *
   * A session from a SAML connection with SP-initiated logout also has a session at the identity
   * provider. The server then answers with its logout address, returned as `samlLogoutUrl` after
   * the local session is cleared. With `followSamlLogout: true` the page goes there after the one
   * `SignOut`, instead of `/oidc/end_session`: the session already ended at the logout request,
   * so the `/oidc/end_session` visit could no longer send the identity provider a LogoutRequest.
   * Without the option, or without a `samlLogoutUrl`, a hosted sign-in still goes to
   * `/oidc/end_session`.
   *
   * In a cookie app only the server can end the session, so a failed logout request rejects with one
   * `Error`, no `SignOut`, and nothing local is cleared. A repeat is safe. After a 403
   * `error.api.origin.not.allowed` it gets the same answer until the app's `origins` list the page.
   * Without `followSamlLogout` the identity provider's own session stays open; the app's cookies are
   * gone already.
   *
   * @param options.postLogoutRedirectUri - where to return after a hosted sign-out; must match one
   * of the app's registered redirect URLs. It is also sent in the logout request, and after a SAML
   * single logout the server returns the browser there (Passflow server v0.137.1 or later; older
   * servers ignore it). After a hosted sign-in the logout request carries the same return address
   * the `/oidc/end_session` visit uses: this one, else the address the hosted sign-in landed on
   * @param options.followSamlLogout - navigate to the SAML identity provider's logout address when
   * the server returns one
   * @returns `{ samlLogoutUrl }` when the server returned the identity provider's logout address,
   * `{}` otherwise
   * @throws {PassflowError} If sign-out request fails
   *
   * @example
   * ```typescript
   * try {
   *   await passflow.logOut();
   *   console.log('User signed out successfully');
   *   // Redirect to login page
   * } catch (error) {
   *   console.error('Sign out failed', error.message);
   * }
   * ```
   */
  async logOut(options: LogOutOptions = {}): Promise<LogOutResult> {
    return await this.endSession(options);
  }

  /** `logOut()`. `requestSent`: the server has already ended the session and cleared the app's cookies. */
  private async endSession(options: LogOutOptions, requestSent = false): Promise<LogOutResult> {
    if (this.hosted) throw unsupported('logOut');
    try {
      const endSessionUrl = this.authService.hostedEndSessionUrl(options.postLogoutRedirectUri);
      // Under the refresh lock: logs out the newest token, deletes storage, clears the cache.
      const { userId, samlLogoutUrl } = await this.authService.logOut(
        options.postLogoutRedirectUri,
        ...(requestSent ? [{ requestSent }] : []),
      );
      const leaveTo = options.followSamlLogout && samlLogoutUrl ? samlLogoutUrl : endSessionUrl;
      try {
        this.twoFactorService.clearPartialAuthState();
        // Exactly one SignOut, after the cache is cleared; also when the session had already ended.
        this.notifySignedOut(userId);
        await this.submitSessionCheck();
      } finally {
        // A hosted sign-in also left a session on the hosted login; only a visit there ends it.
        // The record it is built from is already deleted, so it goes even when app code threw.
        if (leaveTo) this.platform.navigateTo(leaveTo);
      }
      return samlLogoutUrl ? { samlLogoutUrl } : {};
    } catch (error) {
      this.handleError(error, 'log-out', 'Log out');
    }
  }

  /**
   * Initiate federated authentication (OAuth) with a popup window.
   *
   * @param payload - Federated authentication configuration
   * @param payload.provider - OAuth provider (e.g., 'google', 'github', 'microsoft')
   * @param payload.scopes - Optional scopes to request
   *
   * @example
   * ```typescript
   * // Sign in with Google using a popup
   * passflow.federatedAuthWithPopup({
   *   provider: 'google'
   * });
   *
   * // Listen for the result via subscribe
   * passflow.subscribe((event, payload) => {
   *   if (event === PassflowEvent.SignIn) {
   *     console.log('OAuth sign-in successful', payload.tokens);
   *   }
   * });
   * ```
   */
  federatedAuthWithPopup(payload: PassflowFederatedAuthPayload, options?: PassflowAuthOptions): void {
    if (this.hosted) throw unsupported('federatedAuthWithPopup');
    this.authService.federatedAuthWithPopup(payload, options);
  }

  /**
   * Initiate federated authentication (OAuth) with a full-page redirect.
   *
   * @param payload - Federated authentication configuration
   * @param payload.provider - OAuth provider (e.g., 'google', 'github', 'microsoft')
   * @param payload.scopes - Optional scopes to request
   * @param payload.redirectUrl - URL to redirect to after authentication
   *
   * @example
   * ```typescript
   * // Sign in with GitHub using redirect
   * passflow.federatedAuthWithRedirect({
   *   provider: 'github',
   *   redirectUrl: window.location.origin + '/auth/callback'
   * });
   * ```
   */
  federatedAuthWithRedirect(payload: PassflowFederatedAuthPayload, options?: PassflowAuthOptions): void {
    this.authService.federatedAuthWithRedirect(payload, options);
  }

  /**
   * Whether an email belongs to a company with a login of its own.
   *
   * Ask once, when the user submits the email, and before `passwordlessSignIn`: that call never says
   * that a company login is needed. The answer does not say whether an account exists. The email goes in
   * the request body only: no event and no error holds it. The call is never anti-bot covered.
   *
   * @param email - The address the user submitted
   * @returns `none`; or `possible` (offer the company's login beside the other ways) or `required` (open
   * it at once) with the `connection_id` for `ssoWithRedirect`
   * @throws {PassflowError} When the call fails, also on a server without it. Go on as with `none`, except on
   * 503 `error.rate_limit.unavailable`: ask the user to try again later
   *
   * @example
   * ```typescript
   * const answer = await passflow.ssoCompanyLogin(email); // docs/sso.md shows what to do when it fails
   * if (answer.company_login === 'required') {
   *   passflow.ssoWithRedirect({ connection_id: answer.connection_id, redirect_url, login_hint: email });
   * }
   * ```
   */
  async ssoCompanyLogin(email: string): Promise<PassflowSsoCompanyLogin> {
    try {
      return await this.authApi.ssoCompanyLogin(email);
    } catch (error) {
      this.handleError(error, 'sso.company-login', 'SSO company login');
    }
  }

  /**
   * What a connection's own login page shows: the company's name and the connection's button.
   *
   * A company's connection is not in `AppSettings.sso.connections`; its login page is reached by a
   * link that carries the connection id. The call is never anti-bot covered.
   *
   * @param connectionId - The connection id from the page's address
   * @returns `{ company, connection }`; `company` is absent for a connection of the whole service
   * @throws {PassflowError} `SSO_LOGIN_PAGE_NOT_FOUND_ERROR_ID` for every reason the page is not
   * available
   *
   * @example
   * ```typescript
   * const { company, connection } = await passflow.ssoLoginPage(connectionId);
   * showButton(`Sign in to ${company ?? 'your account'} with ${connection.name}`);
   * ```
   */
  async ssoLoginPage(connectionId: string): Promise<PassflowSsoLoginPage> {
    try {
      return await this.authApi.ssoLoginPage(connectionId);
    } catch (error) {
      this.handleError(error, 'sso.login-page', 'SSO login page');
    }
  }

  /**
   * Sign in through an SSO connection with a full-page redirect. There is no popup form.
   *
   * The start is a POST on every app. The page then goes to the address the server answered, exactly
   * as answered: always an address on the Passflow server, which sets the sign-in's cookie and goes on
   * to the identity provider. It works only as a top-level navigation, which this method does. The
   * server needs its public address set (`general.host`); without it, it refuses the start.
   *
   * The sign-in ends as a federated redirect does: `SignIn` with `source: 'federated-landing'` and
   * `provider: 'sso'`, `TwoFactorRequired`, or an `Error` with operation `federated.redirect`. A
   * failed start stays on the page and emits one `Error` with operation `sso.redirect`.
   *
   * @param payload - Which connection, and the federated start fields
   * @param payload.connection_id - From `AppSettings.sso.connections` or `ssoLoginPage()`
   * @param payload.login_hint - The user's email, passed to the identity provider
   * @param payload.parent_challenge_id - With it the server ignores `redirect_url` and `state`
   * @param options - `agentTool` sends `X-Passflow-Agent-Tool: 1`
   * @throws {Error} When the SDK has no app id
   *
   * @example
   * ```typescript
   * const { sso } = await passflow.getAppSettings();
   * const [connection] = sso?.connections ?? [];
   * if (sso?.enabled && connection) {
   *   passflow.ssoWithRedirect({
   *     connection_id: connection.id,
   *     redirect_url: window.location.origin + '/auth/callback',
   *   });
   * }
   * ```
   */
  ssoWithRedirect(payload: PassflowSsoAuthPayload, options?: PassflowAuthOptions): void {
    this.authService.ssoWithRedirect(payload, options);
  }

  /**
   * Reset the SDK state by clearing all tokens and optionally throwing an error.
   *
   * It sends no request. In a cookie app use `logOut()`: `reset()` leaves the cookies, and a later
   * `logOut()` then no longer clears them either.
   *
   * @param error - Optional error message to throw after reset
   * @throws {Error} If error message is provided
   *
   * @example
   * ```typescript
   * // Clear tokens without error
   * passflow.reset();
   *
   * // Clear tokens and throw error
   * try {
   *   passflow.reset('Session expired');
   * } catch (error) {
   *   console.error('Reset error:', error.message);
   * }
   * ```
   */
  reset(error?: string) {
    if (this.hosted) throw unsupported('reset');
    // Synchronous: no API call, no lock. Stops this tab's refresh, tells the other tabs, deletes
    // storage and clears the cache before the one SignOut.
    this.notifySignedOut(this.authService.resetSession());
    if (error) {
      this.error = new Error(error);
      const errorPayload: OperationErrorPayload = {
        operation: 'reset',
        message: error,
        code: 'RESET_ERROR',
      };
      notifyError(this.subscribeStore, errorPayload);
      throw this.error;
    }
  }

  /** The one `SignOut` of `logOut()`/`reset()` in this tab. */
  private notifySignedOut(userId: string | undefined): void {
    this.subscribeStore.notify(
      PassflowEvent.SignOut,
      userId === undefined ? { origin: 'this-tab' } : { origin: 'this-tab', userId },
    );
  }

  /**
   * Releases what this instance holds for token refresh: leaves the refresh lock queue, cancels
   * every refresh timer and the token check, removes its storage and foreground listeners, closes
   * its BroadcastChannel, and rejects pending refresh callers with `PassflowRefreshError`
   * (`error.refresh.disposed`). Afterwards the instance must not be used.
   *
   * The SDK never calls it by itself, not on `beforeunload` (it fires before a cancellable
   * "Leave site?" prompt and before a page enters the back/forward cache) nor on `pagehide`:
   * document teardown already releases the page's locks and channels. Call it when an SPA tears
   * the instance down, and in tests.
   *
   * @example
   * ```typescript
   * passflow.dispose();
   * ```
   */
  dispose(): void {
    this.authService.refresh.dispose();
    this.tokenCacheService.destroy();
  }

  /**
   * Refresh the access token using the refresh token.
   *
   * @returns Promise with new authorization response containing refreshed tokens
   * @throws {Error} JSON mode with no stored refresh token (`No tokens found` / `No refresh token found`)
   * @throws {PassflowRefreshError} `error.refresh.session_ended` and the other ends, once the session ended
   * @throws {PassflowError} If refresh request fails
   *
   * @example
   * ```typescript
   * try {
   *   const response = await passflow.refreshToken();
   *   console.log('Token refreshed', response.access_token);
   * } catch (error) {
   *   console.error('Failed to refresh token', error.message);
   *   // Redirect to login
   * }
   * ```
   */
  async refreshToken(): Promise<PassflowAuthorizationResponse> {
    if (this.hosted) throw unsupported('refreshToken');
    // The no-token rejections ('No tokens found' / 'No refresh token found') are JSON mode's and
    // live in AuthService: cookie and BFF modes have no readable refresh token, and an ended
    // session rejects with `error.refresh.session_ended`.
    // The refresh path reports its own failure, once (Error{refresh}); nothing is added here.
    return await this.authService.refreshToken();
  }

  /**
   * Creates (if needed) and enrols this browser's device key for the signed-in session, which binds
   * the session to the key. Needs `deviceKey: true` in the config and a second factor in the last
   * 10 minutes. A sign-in that completes a second factor already enrols automatically.
   *
   * @throws {PassflowError} `error.device.key.step_up_required` (403) without a recent second
   *   factor; `error.device.key.reused` (401) when the server reset the device: the key is deleted
   *   and this tab is signed out. Every failure also emits an `Error` with operation `device-key.enrol`.
   * @throws {Error} with the option off, in BFF mode, or without IndexedDB and WebCrypto
   */
  async enrolDeviceKey(): Promise<void> {
    await this.authService.enrolDeviceKey();
  }

  /**
   * A device proof for a push-approval request, signed by this browser's enrolled device key with
   * the next counter value. `jti` is the challenge from `POST /auth/device/challenge` for
   * `push_enrol`, and `pushChallengeOf(challengeId, number)` for the others. Send it with the
   * device id (`getDeviceId()`) in `X-Passflow-DeviceId`.
   *
   * @returns undefined with the `deviceKey` option off, in BFF mode, without IndexedDB and
   *   WebCrypto, or when no enrolled key is stored
   * @throws {Error} when IndexedDB or WebCrypto fails while reading the key or signing
   */
  async devicePushProof(use: DevicePushProofUse, jti: string): Promise<string | undefined> {
    return await this.deviceKeyService?.proof(use, jti);
  }

  /**
   * Send a password reset email to the user.
   *
   * @param payload - Password reset request
   * @param payload.email - User's email address
   * @returns Promise with success response
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * try {
   *   await passflow.sendPasswordResetEmail({
   *     email: 'user@example.com'
   *   });
   *   console.log('Password reset email sent');
   * } catch (error) {
   *   console.error('Failed to send reset email', error.message);
   * }
   * ```
   */
  sendPasswordResetEmail(
    payload: PassflowSendPasswordResetEmailPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowSuccessResponse> {
    return this.authService.sendPasswordResetEmail(payload, options);
  }

  /**
   * Reset password using a reset token (typically from URL after clicking email link).
   *
   * @param newPassword - The new password to set
   * @param scopes - Optional scopes to request after reset
   * @param resetToken - The reset link's token. Without it the token is read from `?token=` in
   *   `location.search`, then from a hash route's query (`#/reset?token=…`). Pass it when your
   *   router keeps the link's query somewhere else (memory router).
   * @returns Promise with `{ status: 'password_changed', redirect_url? }`: the password is changed, no
   * tokens come with it, and the user signs in with the new one. Check it with `isPasswordChanged(response)`.
   * A password sign-up finished from its emailed link ends on the same call and still signs in, as a
   * reset does on an older server: then the answer has a new token pair. Keep both branches.
   * May answer an email verification step instead of tokens: check it with
   * `isEmailVerificationStep(response)`. With a `challenge_id`, finish with `verifyEmailCode`.
   * @throws {PassflowError} If reset fails
   *
   * @example
   * ```typescript
   * // On password reset page (e.g., /reset-password?token=xyz)
   * try {
   *   const response = await passflow.resetPassword('new-secure-password');
   *   if (isPasswordChanged(response)) showSignIn('Your password is changed.');
   * } catch (error) {
   *   console.error('Password reset failed', error.message);
   * }
   * ```
   */
  async resetPassword(newPassword: string, scopes?: string[], resetToken?: string): Promise<PassflowAuthorizationResponse> {
    const response = await this.authService.resetPassword(newPassword, scopes, resetToken);
    // A sign-in that waits for its second factor began with the old password.
    if (isPasswordChanged(response)) this.twoFactorService.clearPartialAuthState();

    return response;
  }

  // App settings
  /**
   * Get application settings and configuration.
   *
   * Read once per app id and kept for this instance (sign-in, `authRedirect()` and the URL-token
   * reader use the same read); a failed read is not kept, so the next call asks again.
   *
   * @returns Promise with app settings including branding, features, and config
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const settings = await passflow.getAppSettings();
   * console.log('App name:', settings.name);
   * console.log('Passwordless enabled:', settings.passwordless_enabled);
   * ```
   */
  async getAppSettings(): Promise<AppSettings> {
    try {
      return (await this.readAppSettings()) ?? (await this.appApi.getAppSettings());
    } catch (error) {
      this.handleError(error, 'settings.app', 'Get app settings');
    }
  }

  /**
   * Get all Passflow settings including password policy, passkey settings, etc.
   *
   * @returns Promise with all settings
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const settings = await passflow.getSettingsAll();
   * console.log('Password policy:', settings.password_policy);
   * console.log('Passkey settings:', settings.passkey);
   * ```
   */
  async getSettingsAll(): Promise<PassflowSettingsAll> {
    try {
      return await this.settingApi.getSettingsAll();
    } catch (error) {
      this.handleError(error, 'settings.all', 'Get all settings');
    }
  }

  /**
   * Get password policy settings (min length, complexity requirements, etc.).
   *
   * @returns Promise with password policy configuration
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const policy = await passflow.getPasswordPolicySettings();
   * console.log('Min length:', policy.min_length);
   * console.log('Require uppercase:', policy.require_uppercase);
   * ```
   */
  async getPasswordPolicySettings(): Promise<PassflowPasswordPolicySettings> {
    try {
      return await this.settingApi.getPasswordPolicySettings();
    } catch (error) {
      this.handleError(error, 'settings.password-policy', 'Get password policy settings');
    }
  }

  /**
   * Get passkey (WebAuthn) configuration settings.
   *
   * @returns Promise with passkey settings
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const passkeySettings = await passflow.getPasskeySettings();
   * console.log('Passkeys enabled:', passkeySettings.enabled);
   * console.log('User verification:', passkeySettings.user_verification);
   * ```
   */
  async getPasskeySettings(): Promise<PassflowPasskeySettings> {
    try {
      return await this.settingApi.getPasskeySettings();
    } catch (error) {
      this.handleError(error, 'settings.passkey', 'Get passkey settings');
    }
  }

  // Passkey methods
  /**
   * Register a new user with a passkey (WebAuthn).
   *
   * @param payload - Passkey registration configuration
   * @param payload.email - User's email address
   * @param payload.username - Optional username
   * @param payload.scopes - Optional scopes to request
   * @returns Promise with authorization response containing tokens
   * @throws {PassflowError} If passkey registration fails
   *
   * @example
   * ```typescript
   * try {
   *   const response = await passflow.passkeyRegister({
   *     email: 'user@example.com',
   *     username: 'myusername'
   *   });
   *   console.log('Passkey registered', response.access_token);
   * } catch (error) {
   *   console.error('Passkey registration failed', error.message);
   * }
   * ```
   */
  async passkeyRegister(
    payload: PassflowPasskeyRegisterStartPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    const response = await this.authService.passkeyRegister(payload, options);

    return response;
  }

  /**
   * Authenticate a user with a passkey (WebAuthn).
   *
   * @param payload - Passkey authentication configuration
   * @param payload.email - Optional user email to pre-fill
   * @param payload.scopes - Optional scopes to request
   * @returns Promise with authorization response containing tokens
   * @throws {PassflowError} If passkey authentication fails
   *
   * @example
   * ```typescript
   * try {
   *   // Let user select from available passkeys
   *   const response = await passflow.passkeyAuthenticate({});
   *   console.log('Passkey sign-in successful', response.access_token);
   * } catch (error) {
   *   console.error('Passkey authentication failed', error.message);
   * }
   * ```
   */
  async passkeyAuthenticate(
    payload: PassflowPasskeyAuthenticateStartPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    const response = await this.authService.passkeyAuthenticate(payload, options);

    return response;
  }

  // Security key methods
  /**
   * Sign up a new user with a security key: a WebAuthn credential the user picks after typing an
   * email, phone or username. Needs an app whose `security_keys` is `sign_in`.
   *
   * @param payload - The passkey sign-up fields plus exactly one of `email`, `phone` or `username`
   * @param payload.relying_party_id - The relying party id the key is created for
   * @param payload.redirect_url - A registered redirect URL, or empty
   * @param payload.scopes - Optional scopes to request
   * @param options - Optional call options
   * @returns Promise with the authorization response: tokens, a second-factor step or an email code step
   * @throws {PassflowError} If the security key sign-up fails
   *
   * @example
   * ```typescript
   * try {
   *   const response = await passflow.securityKeyRegister({
   *     email: 'user@example.com',
   *     relying_party_id: window.location.hostname,
   *     redirect_url: '',
   *     scopes: ['openid', 'offline', 'email'],
   *   });
   *   console.log('Signed up with a security key', response.access_token);
   * } catch (error) {
   *   console.error('Security key sign-up failed', error.message);
   * }
   * ```
   */
  async securityKeyRegister(
    payload: PassflowSecurityKeyRegisterStartPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    const response = await this.authService.securityKeyRegister(payload, options);

    return response;
  }

  /**
   * Sign in with a security key the user picks after typing an email, phone or username (or for a
   * known user id). Needs an app whose `security_keys` is `sign_in`.
   *
   * @param payload - Exactly one of `email`, `phone`, `username` or `user_id`, plus the relying party id
   * @param payload.relying_party_id - The relying party id the key was created for
   * @param payload.scopes - Optional scopes to request
   * @param options - Optional call options
   * @returns Promise with the authorization response: tokens or a second-factor step
   * @throws {PassflowError} If the security key sign-in fails
   *
   * @example
   * ```typescript
   * try {
   *   const response = await passflow.securityKeyAuthenticate({
   *     email: 'user@example.com',
   *     relying_party_id: window.location.hostname,
   *   });
   *   console.log('Signed in with a security key', response.access_token);
   * } catch (error) {
   *   console.error('Security key sign-in failed', error.message);
   * }
   * ```
   */
  async securityKeyAuthenticate(
    payload: PassflowSecurityKeyAuthenticateStartPayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    const response = await this.authService.securityKeyAuthenticate(payload, options);

    return response;
  }

  /**
   * Whether `googleNativeSignIn` can be used on this page: the browser has its own Google sign-in
   * (FedCM with `mode` and `params`), the app's settings carry a `google` block, and the app does
   * not get its tokens as cookies while this page is on another origin than the Passflow server.
   * Never throws: any failure answers `false`.
   */
  googleNativeAvailable(): Promise<boolean> {
    return this.authService.googleNativeAvailable();
  }

  /**
   * What a Google sign-in does now, by `federatedSignInMode` and how earlier clicks on this instance
   * ended. `'native'`: call `googleNativeSignIn`. `'redirect'`: call `federatedAuthWithRedirect`.
   * `'none'`: open nothing.
   *
   * It does not check availability: when `googleNativeAvailable()` answers `false`, a click redirects
   * and a page open does nothing.
   *
   * @param trigger - `'click'`: the user clicked a button. `'page-open'`: offered when the page opens
   */
  googleSignInMethod(trigger: 'click'): 'native' | 'redirect';
  googleSignInMethod(trigger: 'page-open'): 'native' | 'none';
  googleSignInMethod(trigger: 'click' | 'page-open'): 'native' | 'redirect' | 'none' {
    return this.googleSignInRule.method(trigger);
  }

  /**
   * Whether the same click must redirect now, after its `googleNativeSignIn({ mode: 'active' })`
   * rejected with `error`. Never call it for a page-open attempt.
   */
  googleSignInNeedsRedirect(error: unknown): boolean {
    return this.googleSignInRule.needsRedirect(error);
  }

  /**
   * Signs in with Google through the browser's own account picker (FedCM), without leaving the
   * page. The picker is always shown: the user chooses the account.
   *
   * The result has the shapes every sign-in has:
   * - tokens (saved, a `SignIn` event emitted);
   * - `tfa_token`: a second factor is owed (a `TwoFactorRequired` event emitted);
   * - `email_verification_required`: the email must be proven first, finish with `verifyEmailCode`;
   * - under an OIDC parent: `redirect_url` or `form_post`, with `sign_in_method` when the sign-in
   *   completed, as the server sent it.
   *
   * It rejects with `NativeSignInError` when Google returned no token, and emits no `Error` event
   * for it. `reason`:
   * - `'unsupported'`: this page cannot use the native sign-in, or the click's activation ran out;
   * - `'provider'`: Google refused after the user chose an account;
   * - `'dismissed'`: the user closed the picker, or the browser would not show it.
   *
   * The call opens the picker in every `federatedSignInMode`. Ask `googleSignInMethod` before it,
   * and `googleSignInNeedsRedirect` after a click's call rejected. This call records what a failed
   * click (`mode: 'active'`) changes for later clicks, in memory: per `Passflow` instance, until
   * the page loads again. A page-open call (`mode: 'passive'`) is never remembered and must never
   * fall back to a redirect: on any rejection, leave the page as it is.
   *
   * `mode: 'passive'` (offered when the page opens) stays silent until the user has chosen an
   * account: a refused start emits no `Error` event. A refused complete emits one in both modes,
   * with operation `'federated.native'`.
   *
   * `payload.signal` aborts the call until Google returns the ID token: nothing is sent to the
   * complete route, no event is emitted, and the call rejects with the signal's reason (an
   * `AbortError` `DOMException` when the signal has none). Once the token is in hand,
   * `payload.onToken` is called once and the call runs to the server's answer, ignoring the signal.
   *
   * @example
   * ```typescript
   * // At page load: const available = await passflow.googleNativeAvailable();
   * async function onGoogleClick() {
   *   const redirect = () => passflow.federatedAuthWithRedirect({ provider: 'google' });
   *   if (!available || passflow.googleSignInMethod('click') === 'redirect') return redirect();
   *   try {
   *     await passflow.googleNativeSignIn({ mode: 'active' });
   *   } catch (error) {
   *     if (passflow.googleSignInNeedsRedirect(error)) return redirect();
   *     // The user closed the picker, or the browser would not show it: leave the page as it is.
   *     if (error instanceof NativeSignInError) return;
   *     // The server refused the sign-in: show the error to the user.
   *     throw error;
   *   }
   * }
   * ```
   */
  async googleNativeSignIn(
    payload: PassflowGoogleNativePayload,
    options?: PassflowAuthOptions,
  ): Promise<PassflowAuthorizationResponse> {
    try {
      return await this.authService.googleNativeSignIn(payload, options);
    } catch (error) {
      if (payload.mode === 'active') this.googleSignInRule.clickFailed(error);
      throw error;
    }
  }

  // Token management
  /**
   * Manually set tokens (useful after custom authentication flows).
   * This will save tokens to storage, update cache, and trigger SignIn event.
   *
   * The tokens replace the stored session: in JSON mode a refresh token, ID token or scope list
   * that is not passed is removed from storage. Pass every token you want to keep; read the
   * current ones with `getTokens()`. In cookie and BFF modes only the ID token is stored, and the
   * stored one stays when none is passed. The tokens passed here are your own: in a cookie app too
   * they are in the `SignIn` payload and the token cache.
   *
   * @param tokensData - Tokens object to set
   * @param tokensData.access_token - JWT access token
   * @param tokensData.refresh_token - Optional refresh token
   * @param tokensData.id_token - Optional ID token
   * @param tokensData.scopes - Token scopes
   *
   * @example
   * ```typescript
   * // Set tokens from a custom auth flow
   * passflow.setTokens({
   *   access_token: 'eyJhbGci...',
   *   refresh_token: 'eyJhbGci...',
   *   id_token: 'eyJhbGci...',
   *   scopes: ['openid', 'offline', 'email']
   * });
   * ```
   *
   * @throws {PassflowError} In a cookie app's tab whose session has ended, when `tokensData` has no `id_token`
   */
  setTokens(tokensData: Tokens): void {
    if (this.hosted) throw unsupported('setTokens');
    // BFF mode: setTokens() sets the delivery mode again.
    this.authService.setBffModeIfConfigured();
    // Cookie and BFF modes keep only the id token locally, under the key the next load reads;
    // saving the JSON keys there would be dropped as stale state on the next page load.
    const mode = this.getDeliveryMode();
    const opaque = mode === TokenDeliveryMode.Cookie || mode === TokenDeliveryMode.BFF;
    // The stored ID token can be another user's in a tab whose session has ended.
    if (mode === TokenDeliveryMode.Cookie && this.authService.refresh.ended && !tokensData.id_token) throw sessionEndedError();
    // There the stored ID token stays when none is passed, so the save does not replace.
    this.storageManager.saveTokens(tokensData, opaque ? mode : undefined, opaque ? undefined : { replace: true });
    this.tokenCacheService.setTokensCache(tokensData);
    // A new session: the refresh controller starts over on these tokens.
    this.authService.refresh.sessionStarted();
    this.subscribeStore.notify(PassflowEvent.SignIn, {
      tokens: tokensData,
      parsedTokens: this.tokenCacheService.getParsedTokens(),
    });
  }

  /**
   * Get current tokens from storage, optionally refreshing if expired.
   *
   * @param doRefresh - If true, automatically refresh expired tokens (default: false)
   * @returns Promise with tokens or undefined if not authenticated
   *
   * @example
   * ```typescript
   * // Get tokens without refresh
   * const tokens = await passflow.getTokens();
   *
   * // Get tokens and auto-refresh if expired
   * const freshTokens = await passflow.getTokens(true);
   * ```
   */
  async getTokens(doRefresh = false): Promise<Tokens | undefined> {
    return await this.authService.getTokens(doRefresh);
  }

  /**
   * Get a specific token from storage by type.
   *
   * @param tokenType - Type of token to retrieve ('access_token', 'refresh_token', 'id_token')
   * @returns Token string or undefined if not found
   *
   * @example
   * ```typescript
   * const accessToken = passflow.getToken('access_token');
   * if (accessToken) {
   *   // Use token for API calls
   *   fetch('/api/data', {
   *     headers: { Authorization: `Bearer ${accessToken}` }
   *   });
   * }
   * ```
   */
  getToken(tokenType: TokenType): string | undefined {
    return this.storageManager.getToken(tokenType);
  }

  // User passkey methods delegated to UserService
  /**
   * Get list of passkeys registered for the current user.
   *
   * @returns Promise with array of user's passkeys
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const passkeys = await passflow.getUserPasskeys();
   * passkeys.forEach(passkey => {
   *   console.log('Passkey:', passkey.name, passkey.id);
   * });
   * ```
   */
  async getUserPasskeys() {
    try {
      return await this.userService.getUserPasskeys();
    } catch (error) {
      this.handleError(error, 'passkey.list', 'Get user passkeys');
    }
  }

  /**
   * Rename a user's passkey to a friendly name.
   *
   * @param name - New friendly name for the passkey
   * @param passkeyId - ID of the passkey to rename
   * @returns Promise with success response
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * await passflow.renameUserPasskey('My MacBook Pro', 'passkey-123');
   * console.log('Passkey renamed successfully');
   * ```
   */
  async renameUserPasskey(name: string, passkeyId: string): Promise<PassflowSuccessResponse> {
    try {
      return await this.userService.renameUserPasskey(name, passkeyId);
    } catch (error) {
      this.handleError(error, 'passkey.rename', 'Rename user passkey');
    }
  }

  /**
   * Delete a passkey from the user's account.
   *
   * @param passkeyId - ID of the passkey to delete
   * @returns Promise with success response
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * await passflow.deleteUserPasskey('passkey-123');
   * console.log('Passkey deleted successfully');
   * ```
   */
  async deleteUserPasskey(passkeyId: string): Promise<PassflowSuccessResponse> {
    try {
      return await this.userService.deleteUserPasskey(passkeyId);
    } catch (error) {
      this.handleError(error, 'passkey.delete', 'Delete user passkey');
    }
  }

  /**
   * Add a new passkey to the current user's account (requires active session).
   *
   * @param options - Optional passkey configuration
   * @param options.relyingPartyId - Optional RP ID for the passkey
   * @param options.passkeyUsername - Optional username to associate with passkey
   * @param options.passkeyDisplayName - Optional display name for the passkey
   * @returns Promise that resolves when passkey is added
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * // Add passkey with default settings
   * await passflow.addUserPasskey();
   *
   * // Add passkey with custom display name
   * await passflow.addUserPasskey({
   *   passkeyDisplayName: 'My iPhone'
   * });
   * ```
   */
  async addUserPasskey(options?: {
    relyingPartyId?: string;
    passkeyUsername?: string;
    passkeyDisplayName?: string;
  }): Promise<void> {
    try {
      return await this.userService.addUserPasskey(options);
    } catch (error) {
      this.handleError(error, 'passkey.add', 'Add user passkey');
    }
  }

  // User security key methods delegated to UserService
  /**
   * Get list of security keys registered for the current user.
   *
   * @returns Promise with array of user's security keys
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const keys = await passflow.getUserSecurityKeys();
   * keys.forEach(key => {
   *   console.log('Security key:', key.name, key.id);
   * });
   * ```
   */
  async getUserSecurityKeys(): Promise<PassflowUserPasskey[]> {
    try {
      return await this.userService.getUserSecurityKeys();
    } catch (error) {
      this.handleError(error, 'security-key.list', 'Get user security keys');
    }
  }

  /**
   * Rename a user's security key to a friendly name.
   *
   * @param name - New friendly name for the security key
   * @param securityKeyId - ID of the security key to rename
   * @returns Promise with success response
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * await passflow.renameUserSecurityKey('Office YubiKey', 'key-123');
   * console.log('Security key renamed successfully');
   * ```
   */
  async renameUserSecurityKey(name: string, securityKeyId: string): Promise<PassflowSuccessResponse> {
    try {
      return await this.userService.renameUserSecurityKey(name, securityKeyId);
    } catch (error) {
      this.handleError(error, 'security-key.rename', 'Rename user security key');
    }
  }

  /**
   * Delete a security key from the user's account.
   *
   * @param securityKeyId - ID of the security key to delete
   * @returns Promise with success response
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * await passflow.deleteUserSecurityKey('key-123');
   * console.log('Security key deleted successfully');
   * ```
   */
  async deleteUserSecurityKey(securityKeyId: string): Promise<PassflowSuccessResponse> {
    try {
      return await this.userService.deleteUserSecurityKey(securityKeyId);
    } catch (error) {
      this.handleError(error, 'security-key.delete', 'Delete user security key');
    }
  }

  /**
   * Add a new security key to the current user's account (requires active session). Refused when
   * the app's `security_keys` is `off`.
   *
   * @param options - Optional security key configuration
   * @param options.relyingPartyId - Optional RP ID for the security key
   * @param options.passkeyUsername - Optional username to associate with the security key
   * @param options.passkeyDisplayName - Optional display name for the security key
   * @returns Promise that resolves when the security key is added
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * await passflow.addUserSecurityKey({
   *   passkeyDisplayName: 'Office YubiKey'
   * });
   * ```
   */
  async addUserSecurityKey(options?: {
    relyingPartyId?: string;
    passkeyUsername?: string;
    passkeyDisplayName?: string;
  }): Promise<void> {
    try {
      return await this.userService.addUserSecurityKey(options);
    } catch (error) {
      this.handleError(error, 'security-key.add', 'Add user security key');
    }
  }

  // User session methods delegated to UserService
  /**
   * List the current user's signed-in sessions, one per sign-in on any device or app.
   * The session making the request has `current: true`.
   *
   * @returns Promise with array of the user's sessions
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const sessions = await passflow.listSessions();
   * sessions.forEach(session => {
   *   console.log('Session:', session.id, session.device?.name, session.current);
   * });
   * ```
   */
  async listSessions(): Promise<PassflowUserSession[]> {
    try {
      return await this.userService.listSessions();
    } catch (error) {
      this.handleError(error, 'session.list', 'List sessions');
    }
  }

  /**
   * End one of the current user's sessions.
   *
   * Ending the session this instance is signed in with signs out like `logOut()`: storage is
   * deleted, one `SignOut` event follows and, when the sign-in was hosted, the browser goes to the
   * hosted end-session page. Code after `await revokeSession()` may then not run. A failed request
   * signs nothing out. In a cookie app the answer clears the cookies, so no logout request follows.
   *
   * @param sessionId - ID of the session to end, as returned by `listSessions()`
   * @returns Promise that resolves when the session is ended
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * await passflow.revokeSession('session-123');
   * console.log('Session ended');
   * ```
   */
  async revokeSession(sessionId: string): Promise<void> {
    const isCurrent = this.currentSessionId() === sessionId;
    try {
      await this.userService.revokeSession(sessionId);
    } catch (error) {
      this.handleError(error, 'session.revoke', 'Revoke session');
    }
    // The answer cleared a cookie app's cookies: a logout request would have no session to end.
    if (isCurrent) await this.endSession({}, this.getDeliveryMode() === TokenDeliveryMode.Cookie);
  }

  /**
   * End every session of the current user except the one this instance is signed in with.
   * Nothing changes locally.
   *
   * @returns Promise with the number of sessions ended
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const { revoked } = await passflow.signOutOtherSessions();
   * console.log('Sessions ended:', revoked);
   * ```
   */
  async signOutOtherSessions(): Promise<PassflowRevokeOtherSessionsResponse> {
    try {
      return await this.userService.signOutOtherSessions();
    } catch (error) {
      this.handleError(error, 'session.revoke-others', 'Sign out other sessions');
    }
  }

  /**
   * Send a code to the user's current verified email or phone. Its `challenge_id` and the code the
   * user received are the proof `updateProfile` carries to change the email or phone number.
   *
   * @param method - `'email_otp'` or `'sms_otp'`: which current address gets the code
   * @returns Promise with the `challenge_id` and the masked address the code went to
   * @throws {PassflowSendLimitError} If the app's send limit is spent (`retryAfter` in seconds)
   * @throws {PassflowSmsQuotaExceededError} If the user's monthly text quota is spent
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const { challenge_id, code_sent_to } = await passflow.requestAddressChangeProof('sms_otp');
   * ```
   */
  async requestAddressChangeProof(method: TwoFactorCodeMethod): Promise<AddressChangeProofResponse> {
    try {
      return await this.userService.requestAddressChangeProof(method);
    } catch (error) {
      this.handleError(error, 'profile.address-proof', 'Request address change proof');
    }
  }

  /**
   * Write the given fields of the current user's profile; fields left out stay as they are.
   * A change of `email` or `phone_number` needs `proof`, unless the session signed in or stepped up
   * with a second factor in the last 15 minutes, or the user has nothing to prove with.
   *
   * @param patch - The profile fields to write
   * @param proof - A code from `requestAddressChangeProof`, a TOTP code or a recovery code
   * @returns Promise with the saved user
   * @throws {PassflowAddressChangeProofRequiredError} If the change needs a proof the call did not carry
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const { challenge_id } = await passflow.requestAddressChangeProof('sms_otp');
   * await passflow.updateProfile(
   *   { phone_number: '+15550100' },
   *   { method: 'sms_otp', challenge_id, code: '123456' },
   * );
   * ```
   */
  async updateProfile(patch: PassflowProfileUpdate, proof?: AddressChangeProof): Promise<PassflowSessionUser> {
    try {
      return await this.userService.updateProfile(patch, proof);
    } catch (error) {
      this.handleError(error, 'profile.update', 'Update profile');
    }
  }

  /** The `sid` of the stored access token, else of the stored ID token; undefined when neither is readable. */
  private currentSessionId(): string | undefined {
    const tokens = [
      this.storageManager.getToken(TokenType.access_token),
      this.storageManager.getToken(TokenType.id_token) ?? this.storageManager.getIdToken(),
    ];
    for (const token of tokens) {
      if (!token) continue;
      try {
        const sid = parseToken(token).sid;
        if (sid) return sid;
      } catch (_error) {
        // An unreadable token says nothing about the session.
      }
    }
    return undefined;
  }

  // Tenant methods delegated to TenantService
  /**
   * Join a tenant invitation and go on with the same session: the join issues an access token (and
   * an ID token with `openid`); the stored refresh token and scopes are kept. `getMembership()`
   * shows the new tenant when the join's answer carries an ID token with `tenants`; after a
   * refresh, membership follows the sign-in's grant. A list without `openid` gets no ID token, so
   * the stored one (and its membership) stays until the next refresh.
   *
   * On a PKCE app it sends a code challenge and exchanges the code the join answers with. An
   * emailed-code answer (`isEmailVerificationStep`) is returned as it is and resolves before any
   * join: finish it with `verifyEmailCode`, which signs in, and the membership shows after that.
   * @param token The invitation token
   * @param scopes Optional scopes to request. Left out, the join asks for the session's own scopes
   *   (the list it signed in with), or the instance's scopes when none are stored.
   * @returns Promise with the tokens the join issued, or the email verification step
   */
  async joinInvitation(token: string, scopes?: string[]): Promise<PassflowAuthorizationResponse> {
    try {
      const sscopes =
        scopes ?? this.storageManager.getTokens()?.scopes ?? this.tokenCacheService.getTokens()?.scopes ?? this.scopes;
      return await this.authService.joinInvitation(
        (codeChallenge) => this.tenant.joinInvitation(token, sscopes, codeChallenge),
        sscopes,
      );
    } catch (error) {
      this.handleError(error, 'invitation.join', 'Join invitation');
    }
  }

  /**
   * Create a new tenant
   * @param name The name of the tenant
   * @param refreshToken Whether to refresh the token after creating the tenant
   * @returns Promise with tenant response
   */
  async createTenant(name: string, refreshToken?: boolean): Promise<PassflowTenantResponse> {
    // Before the request: the tenant would exist although the call failed.
    if (this.hosted && refreshToken) throw unsupported('createTenant with refreshToken');
    try {
      const response = await this.tenant.createTenant(name);
      if (refreshToken) {
        await this.refreshToken();
      }
      return response;
    } catch (error) {
      this.handleError(error, 'tenant.create', 'Create tenant');
    }
  }

  // Invitation methods delegated to InvitationService
  /**
   * Request an invitation link for a user to join a tenant.
   *
   * With `send_to_email` true, Passflow sends the email and the answer may hold only the invitation's id.
   * The link comes from `getInvitationLink(id)`, or from the answer when `send_to_email` is false.
   * On a tenant with a bank lock, check `isBankLockHeld(answer)` before reading the answer.
   *
   * @param payload - Invitation request configuration
   * @param payload.email - Email address of the one person who can join
   * @param payload.destination_email - Where to email an open invitation: anyone who has the link can join, once.
   *   Not with `email`. Needs Passflow server v0.215.0 or later
   * @param payload.tenant - Tenant ID for the invitation
   * @param payload.send_to_email - Whether to send the email (default: true with an `email` or a `destination_email`,
   *   false without)
   * @returns Promise with the invitation's id, if the server answers it, and its link and token when Passflow does not send the email
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * // Passflow sends the email. If the app needs the link, call getInvitationLink(id)
   * const { id } = await passflow.requestInviteLink({
   *   email: 'newuser@example.com',
   *   tenant: 'tenant-123',
   *   send_to_email: true
   * });
   *
   * // No email: the answer holds the link
   * const invitation = await passflow.requestInviteLink({
   *   tenant: 'tenant-123',
   *   send_to_email: false
   * });
   * console.log('Invitation link:', invitation.link);
   * ```
   */
  async requestInviteLink(payload: RequestInviteLinkPayload): Promise<BankLockHoldable<RequestInviteLinkResponse>> {
    try {
      return await this.invitationService.requestInviteLink({
        ...payload,
        send_to_email:
          payload.send_to_email === undefined ? !!(payload.email || payload.destination_email) : payload.send_to_email,
      });
    } catch (error) {
      this.handleError(error, 'invitation.request-link', 'Request invite link');
    }
  }

  /**
   * Gets a list of active invitations
   * @param options Optional parameters for filtering and pagination
   * @returns Promise with paginated list of invitations
   */
  async getInvitations(options: {
    tenantID: string;
    groupID?: string;
    skip?: number | string;
    limit?: number | string;
  }): Promise<InvitationsPaginatedList> {
    try {
      return await this.invitationService.getInvitations(options);
    } catch (error) {
      this.handleError(error, 'invitation.list', 'Get invitations');
    }
  }

  /**
   * Delete an invitation by its token.
   *
   * @param token - Invitation token to delete
   * @returns Promise with success response
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * await passflow.deleteInvitation('invitation-token-123');
   * console.log('Invitation deleted');
   * ```
   */
  async deleteInvitation(token: string): Promise<BankLockHoldable<InvitationDeleteResponse>> {
    try {
      return await this.invitationService.deleteInvitation(token);
    } catch (error) {
      this.handleError(error, 'invitation.delete', 'Delete invitation');
    }
  }

  /**
   * Resend an invitation email.
   *
   * @param token - Invitation token to resend
   * @returns Promise with success response
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * await passflow.resendInvitation('invitation-token-123');
   * console.log('Invitation email resent');
   * ```
   */
  async resendInvitation(token: string): Promise<PassflowSuccessResponse> {
    try {
      return await this.invitationService.resendInvitation(token);
    } catch (error) {
      this.handleError(error, 'invitation.resend', 'Resend invitation');
    }
  }

  /**
   * Get invitation details and link by invitation ID.
   *
   * @param invitationID - Invitation ID to retrieve
   * @returns Promise with invitation link response
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const invitation = await passflow.getInvitationLink('invitation-123');
   * console.log('Invitation link:', invitation.link);
   * ```
   */
  async getInvitationLink(invitationID: string): Promise<InviteLinkResponse> {
    try {
      return await this.invitationService.getInvitationLink(invitationID);
    } catch (error) {
      this.handleError(error, 'invitation.get-link', 'Get invitation link');
    }
  }

  // Auth redirect helpers
  /**
   * Redirect to Passflow hosted sign-in: `/oidc/authorize` with PKCE, whatever the app's
   * `pkce_enabled` says (that setting is about the app's own sign-in form). Hosted sign-in returns an
   * authorization code, which this SDK redeems on the landing page. The OAuth `state` is generated
   * here, and the default `redirectUrl` is this page's origin and pathname, so a deep link passes an
   * explicit, registered `redirectUrl`. The app must be a public client.
   *
   * An app that delivers its tokens in cookies (`token_delivery: "cookie"` in its settings) is refused
   * with `COOKIE_DELIVERY_NOT_SUPPORTED`, also with `acrValues` and `maxAge`: use the app's own
   * sign-in form, or deliver its tokens in JSON. To step up, use `passflow.upgrade`.
   *
   * Reads the app settings (one read per app id). Every failure emits one `Error` with operation
   * `auth-redirect` and rejects; nothing navigates then.
   *
   * @param options - Redirect configuration
   * @param options.url - Must equal the instance's `url` when given (`OVERRIDE_NOT_SUPPORTED` otherwise)
   * @param options.redirectUrl - URL to return to after authentication
   * @param options.scopes - Optional scopes to request; `openid` is always added
   * @param options.appId - Must equal the instance's `appId` when given (`OVERRIDE_NOT_SUPPORTED` otherwise)
   * @param options.state - Your own value, given back as `state` on the landing's `SignIn`; it is not sent
   * @param options.acrValues - Sent as `acr_values` (e.g. `'2'` from a step-up challenge)
   * @param options.maxAge - Sent as `max_age`, a non-negative integer of seconds
   * @param options.prompt - `'create'` opens the hosted login on its sign-up page
   * @param options.connection - Sent as `connection`, the id of the SSO connection to sign in through
   * @throws {PassflowOidcError} `OVERRIDE_NOT_SUPPORTED`, `APP_ID_MISSING`,
   * `CONFIDENTIAL_CLIENT`, `SECURE_CONTEXT_REQUIRED`, `STORAGE_UNAVAILABLE`, `INVALID_MAX_AGE`,
   * `COOKIE_DELIVERY_NOT_SUPPORTED`; or the error of a failed settings read
   *
   * @example
   * ```typescript
   * if (!passflow.isAuthenticated()) {
   *   await passflow.authRedirect({ redirectUrl: window.location.origin + '/auth/callback' });
   * }
   * ```
   */
  authRedirect(options: AuthRedirectOptions = {}): Promise<void> {
    if (this.hosted) return Promise.reject(unsupported('authRedirect'));
    return this.authService.authRedirect(options);
  }

  /**
   * Get the current token delivery mode.
   * Returns the mode determined by the server (json_body, cookie, or mobile).
   *
   * @returns The current token delivery mode
   *
   * @example
   * ```typescript
   * import { TokenDeliveryMode } from '@passflow/core';
   *
   * const mode = passflow.getDeliveryMode();
   * if (mode === TokenDeliveryMode.Cookie) {
   *   console.log('Using cookie-based authentication');
   * } else {
   *   console.log('Using JSON body authentication');
   * }
   * ```
   */
  getDeliveryMode(): import('./token/delivery-manager').TokenDeliveryMode {
    return this.authService['tokenDeliveryManager'].getMode();
  }

  /**
   * The id that identifies this browser or device to Passflow.
   * It is the same value the SDK sends with every request. It is read from storage;
   * on first use it is minted and stored, so later calls and page loads return the same id.
   *
   * @returns The device id
   *
   * @example
   * ```typescript
   * const deviceId = passflow.getDeviceId();
   * ```
   */
  getDeviceId(): string {
    return this.deviceService.getDeviceId();
  }

  /**
   * Restore and validate session for cookie mode on page load.
   * Only applicable when using cookie-based token delivery.
   * Validates that HttpOnly cookies are still valid with the server.
   *
   * This method is automatically called on SDK initialization for cookie mode,
   * but can be called manually to re-validate the session.
   *
   * @returns Promise resolving to true if the session is valid, false when it is not or the check
   * failed. Only `SessionExpired` says that the session ended.
   *
   * @example
   * ```typescript
   * // Check if session is valid (useful after page reload)
   * const isValid = await passflow.restoreSession();
   * if (isValid) {
   *   console.log('Session restored successfully');
   * }
   * ```
   */
  async restoreSession(): Promise<boolean> {
    return await this.authService.restoreSession();
  }

  // Two-Factor Authentication methods

  /**
   * Get the current 2FA enrollment status for the authenticated user.
   *
   * @returns Promise with 2FA status including enabled state and policy
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const status = await passflow.getTwoFactorStatus();
   * console.log('2FA enabled:', status.enabled);
   * console.log('Recovery codes remaining:', status.recovery_codes_remaining);
   * ```
   */
  async getTwoFactorStatus(): Promise<TwoFactorStatusResponse> {
    try {
      return await this.twoFactorService.getStatus();
    } catch (error) {
      this.handleError(error, '2fa.status', 'Get 2FA status');
    }
  }

  /**
   * Begin the 2FA setup process for the authenticated user.
   * Returns a secret and QR code to scan with an authenticator app.
   *
   * @returns Promise with setup response containing secret and QR code
   * @throws {PassflowError} If request fails
   *
   * @example
   * ```typescript
   * const setup = await passflow.beginTwoFactorSetup();
   * console.log('Scan this QR code:', setup.qr_code);
   * console.log('Or enter this secret:', setup.secret);
   * ```
   */
  async beginTwoFactorSetup(): Promise<TwoFactorSetupResponse> {
    try {
      return await this.twoFactorService.beginSetup();
    } catch (error) {
      this.handleError(error, '2fa.setup.begin', 'Begin 2FA setup');
    }
  }

  /**
   * Confirm 2FA setup by verifying a TOTP code from the authenticator app.
   * Returns recovery codes that MUST be saved by the user.
   *
   * @param code - 6-digit TOTP code from authenticator app
   * @returns Promise with confirmation response including recovery codes
   * @throws {PassflowError} If verification fails
   *
   * @example
   * ```typescript
   * const result = await passflow.confirmTwoFactorSetup('123456');
   * console.log('SAVE THESE RECOVERY CODES:', result.recovery_codes);
   * // Display recovery codes to user for safekeeping
   * ```
   */
  async confirmTwoFactorSetup(code: string): Promise<TwoFactorConfirmResponse> {
    try {
      return await this.twoFactorService.confirmSetup(code);
    } catch (error) {
      this.handleError(error, '2fa.setup.confirm', 'Confirm 2FA setup');
    }
  }

  /**
   * What the sign-in waiting on its second factor can do next. The server decides; read this
   * before asking for a code, and call `requestChallenge` only on `verify`.
   *
   * @returns The server's answer. Its `enrollment`: `verify`: ask for a code. `email_link`:
   * `sendTwoFactorSetupLink`, then the user signs in again after enrolling. `direct`:
   * `beginTwoFactorEnrollment`, then `confirmTwoFactorEnrollment` with `completeLogin`, and
   * `verifyTwoFactor` only when the answer has no `login_completed`.
   * `unavailable`: tell the user to contact the administrator. With a TOTP enrolment it also
   * carries `totp_digits` (6 or 8) and `totp_period`; `verifyTwoFactor` then expects that many digits.
   * @throws {PassflowError} A 401 means the sign-in is over: sign in again.
   */
  async getTwoFactorEnrollment(): Promise<TwoFactorEnrollmentResponse> {
    try {
      return await this.twoFactorService.getEnrollment();
    } catch (error) {
      this.handleError(error, '2fa.enrollment.read', 'Read 2FA enrollment');
    }
  }

  /**
   * Email the user a link to set up 2FA, on a sign-in whose enrollment is `email_link`.
   * The budget is 3 requests in 5 minutes, shared with `requestChallenge`, so limit resends.
   *
   * @throws {PassflowError} 503 `error.2fa.setup_link.send_failed` when the email could not be sent
   */
  async sendTwoFactorSetupLink(): Promise<TwoFactorSetupLinkResponse> {
    try {
      return await this.twoFactorService.sendSetupLink();
    } catch (error) {
      this.handleError(error, '2fa.enrollment.setup-link', 'Send 2FA setup link');
    }
  }

  /**
   * Begin 2FA setup on the pending sign-in, when its enrollment is `direct`.
   * Returns a secret and QR code to scan with an authenticator app.
   *
   * @throws {PassflowError} 403 `error.2fa.enrollment.not_allowed` in any other state
   */
  async beginTwoFactorEnrollment(): Promise<TwoFactorSetupResponse> {
    try {
      return await this.twoFactorService.beginEnrollment();
    } catch (error) {
      this.handleError(error, '2fa.setup.begin', 'Begin 2FA enrollment');
    }
  }

  /**
   * Confirm 2FA setup on the pending sign-in. The sign-in stays pending: show the recovery codes,
   * then `verifyTwoFactor` with the next authenticator code finishes it.
   *
   * With `completeLogin: true` the same code finishes the sign-in too. The answer then has
   * `login_completed: true` and what `verifyTwoFactor` answers. The SDK does not follow
   * `redirect_url` or `form_post`: do it once the user has saved the codes. Without
   * `login_completed` (an older server, for example) the sign-in is still pending.
   *
   * Show the codes in `beforeSignIn`: no `SignIn` is sent until it settles. Without it `SignIn` comes
   * before this promise resolves, and a page that leaves its sign-in screen on `SignIn` would lose
   * the codes.
   *
   * With cookie delivery the session is stored before `beforeSignIn`, because the cookies are set with
   * the answer: `isAuthenticated()` is true during it, and only `TwoFactorVerified` and `SignIn` wait.
   * In every other mode nothing is stored and `isAuthenticated()` stays false until it settles.
   *
   * @param code - TOTP code from the authenticator app
   * @param options - `completeLogin: true` asks the server to finish the sign-in with this code. Only
   *   together with it: `beforeSignIn`, awaited with the recovery codes before `SignIn` is sent,
   *   and `trustDevice: true`, which asks the server to trust this device
   * @returns Promise with the recovery codes the user must save. With `completeLogin` they are an
   *   empty array when the server sent none; `enabled` can then be `false`
   * @throws {PassflowError} 401 `error.api.request.2fa_code.invalid` on a wrong code. An error from
   *   `beforeSignIn` is thrown as it is. With cookie delivery the session then stays, and `logOut()` ends
   *   it. In every other mode nothing is stored, but the session on the server does not end
   *
   * @example
   * ```typescript
   * const confirmed = await passflow.confirmTwoFactorEnrollment(code, {
   *   completeLogin: true,
   *   beforeSignIn: async ({ recovery_codes }) => {
   *     await showRecoveryCodes(recovery_codes); // resolves when the user has saved them
   *   },
   * });
   * if (!confirmed.login_completed) {
   *   await showRecoveryCodes(confirmed.recovery_codes ?? []);
   *   await passflow.verifyTwoFactor(nextCode);
   * }
   * ```
   */
  async confirmTwoFactorEnrollment(
    code: string,
    options?: TwoFactorEnrollmentConfirmOptions,
  ): Promise<TwoFactorEnrollmentConfirmResponse> {
    try {
      return await this.twoFactorService.confirmEnrollment(code, options);
    } catch (error) {
      this.handleError(error, '2fa.setup.confirm', 'Confirm 2FA enrollment');
    }
  }

  /**
   * Verify a TOTP code during login when 2FA is required.
   * Completes the authentication process and saves tokens.
   *
   * @param code - 6-digit TOTP code from authenticator app
   * @param options - `trustDevice: true` asks the server to trust this device,
   *   so later sign-ins from it skip the second factor where the app allows it
   * @returns Promise with verification response containing tokens
   * @throws {PassflowError} If verification fails
   *
   * @example
   * ```typescript
   * // After signIn answers with a tfa_token
   * if (passflow.isTwoFactorVerificationRequired()) {
   *   const { enrollment, totp_digits = 6 } = await passflow.getTwoFactorEnrollment();
   *   if (enrollment === 'verify') {
   *     const code = await askForCode(totp_digits); // an input sized to the digit count
   *     const response = await passflow.verifyTwoFactor(code, { trustDevice: true });
   *     console.log('Authentication complete', response.access_token);
   *   }
   * }
   * ```
   */
  async verifyTwoFactor(code: string, options?: TwoFactorCompletionOptions): Promise<TwoFactorVerifyResponse> {
    try {
      // The service has applied the tokens in the app's delivery mode.
      const response = await this.twoFactorService.verify(code, options);
      if (this.hosted) {
        await this.authService.notifySignedIn(response);
        return response;
      }

      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens: response,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
      });
      await this.submitSessionCheck();
      return response;
    } catch (error) {
      this.handleError(error, '2fa.verify', 'Verify 2FA');
    }
  }

  /**
   * Use a recovery code for authentication when TOTP is unavailable.
   * Completes the authentication process and saves tokens.
   *
   * @param code - Recovery code from the list provided during setup
   * @param options - `trustDevice: true` asks the server to trust this device
   * @returns Promise with recovery response containing tokens and remaining codes count
   * @throws {PassflowError} If recovery code is invalid
   *
   * @example
   * ```typescript
   * // After signIn answers with a tfa_token
   * const result = await passflow.useTwoFactorRecoveryCode('ABCD-EFGH-JKMN');
   * console.log('Authenticated with recovery code');
   * if (result.remaining_recovery_codes !== undefined) {
   *   console.log(`${result.remaining_recovery_codes} recovery codes remaining`);
   * }
   * ```
   */
  async useTwoFactorRecoveryCode(code: string, options?: TwoFactorCompletionOptions): Promise<TwoFactorRecoveryResponse> {
    try {
      // The service has applied the tokens in the app's delivery mode.
      const response = await this.twoFactorService.useRecoveryCode(code, options);
      if (this.hosted) {
        await this.authService.notifySignedIn(response);
        return response;
      }

      this.subscribeStore.notify(PassflowEvent.SignIn, {
        tokens: response,
        parsedTokens: this.tokenCacheService.getParsedTokens(),
      });
      await this.submitSessionCheck();
      return response;
    } catch (error) {
      this.handleError(error, '2fa.recovery.use', 'Use 2FA recovery code');
    }
  }

  /**
   * Disable 2FA for the authenticated user.
   * Requires verification with a current TOTP code.
   *
   * @param code - Current 6-digit TOTP code for verification
   * @returns Promise with success response
   * @throws {PassflowError} If verification fails
   *
   * @example
   * ```typescript
   * await passflow.disableTwoFactor('123456');
   * console.log('2FA disabled successfully');
   * ```
   */
  async disableTwoFactor(code: string): Promise<TwoFactorDisableResponse> {
    try {
      return await this.twoFactorService.disable(code);
    } catch (error) {
      this.handleError(error, '2fa.disable', 'Disable 2FA');
    }
  }

  /**
   * Regenerate recovery codes for the authenticated user.
   * Old recovery codes will be invalidated. Requires verification with a current TOTP code.
   *
   * @param code - Current 6-digit TOTP code for verification
   * @returns Promise with response containing new recovery codes
   * @throws {PassflowError} If verification fails
   *
   * @example
   * ```typescript
   * const result = await passflow.regenerateTwoFactorRecoveryCodes('123456');
   * console.log('New recovery codes:', result.recovery_codes);
   * // Display new recovery codes to user for safekeeping
   * ```
   */
  async regenerateTwoFactorRecoveryCodes(code: string): Promise<TwoFactorRegenerateResponse> {
    try {
      return await this.twoFactorService.regenerateRecoveryCodes(code);
    } catch (error) {
      this.handleError(error, '2fa.recovery.regenerate', 'Regenerate 2FA recovery codes');
    }
  }

  /**
   * List the devices the signed-in user trusted to skip the second factor on
   * this app. The device making the request has `current: true`.
   *
   * @returns Promise with the trusted devices
   * @throws {PassflowError} If the request fails
   *
   * @example
   * ```typescript
   * const devices = await passflow.getTrustedDevices();
   * devices.forEach((d) => console.log(d.user_agent, d.current ? '(this device)' : ''));
   * ```
   */
  async getTrustedDevices(): Promise<TwoFactorTrustedDevice[]> {
    try {
      return await this.twoFactorService.getTrustedDevices();
    } catch (error) {
      this.handleError(error, '2fa.trusted-devices.list', 'Get trusted devices');
    }
  }

  /**
   * Revoke one of the signed-in user's trusted devices. Its next sign-in
   * asks for the second factor again.
   *
   * @param id - The trusted device's `id` from `getTrustedDevices()`
   * @throws {PassflowError} If the request fails, including a 404 for an unknown id
   *
   * @example
   * ```typescript
   * await passflow.revokeTrustedDevice(device.id);
   * ```
   */
  async revokeTrustedDevice(id: string): Promise<void> {
    try {
      await this.twoFactorService.revokeTrustedDevice(id);
    } catch (error) {
      this.handleError(error, '2fa.trusted-devices.revoke', 'Revoke trusted device');
    }
  }

  /**
   * Turn off sign-in approvals (push) on one of the signed-in user's trusted devices. The device
   * stays trusted and keeps its device key; it no longer gets approval requests.
   *
   * @param deviceId - The trusted device's `id` from `getTrustedDevices()`
   * @throws {PassflowError} If the request fails, including a 404 for an unknown id
   *
   * @example
   * ```typescript
   * await passflow.removeTrustedDevicePush(device.id);
   * ```
   */
  async removeTrustedDevicePush(deviceId: string): Promise<void> {
    try {
      await this.twoFactorService.removeTrustedDevicePush(deviceId);
    } catch (error) {
      this.handleError(error, '2fa.trusted-devices.push.remove', 'Remove trusted device push');
    }
  }

  /**
   * Read the second factor the signed-in user prefers on this app.
   *
   * @returns Promise with the method, or `null` when the user has no preference the app can use now
   * @throws {PassflowError} If the request fails
   *
   * @example
   * ```typescript
   * const preferred = await passflow.getPreferredTwoFactorMethod();
   * console.log(preferred ?? 'no preferred method');
   * ```
   */
  async getPreferredTwoFactorMethod(): Promise<TwoFactorMethod | null> {
    try {
      return await this.twoFactorService.getPreferredMethod();
    } catch (error) {
      this.handleError(error, '2fa.preferred-method.read', 'Get preferred 2FA method');
    }
  }

  /**
   * Store the second factor the signed-in user prefers on this app. Sign-in then offers it first.
   *
   * @param method - A method the user can present at this app; not `recovery_codes`
   * @returns Promise with the method the server stored
   * @throws {PassflowError} If the request fails, including a 400
   * `error.2fa.preferred_method.unavailable` for `recovery_codes`, an unknown method, or one the
   * user cannot present at this app
   *
   * @example
   * ```typescript
   * await passflow.setPreferredTwoFactorMethod('totp');
   * ```
   */
  async setPreferredTwoFactorMethod(method: TwoFactorMethod): Promise<TwoFactorMethod> {
    try {
      return await this.twoFactorService.setPreferredMethod(method);
    } catch (error) {
      this.handleError(error, '2fa.preferred-method.set', 'Set preferred 2FA method');
    }
  }

  /**
   * Remove the signed-in user's preferred second factor. Resolves also when none was stored.
   *
   * @throws {PassflowError} If the request fails
   *
   * @example
   * ```typescript
   * await passflow.clearPreferredTwoFactorMethod();
   * ```
   */
  async clearPreferredTwoFactorMethod(): Promise<void> {
    try {
      await this.twoFactorService.clearPreferredMethod();
    } catch (error) {
      this.handleError(error, '2fa.preferred-method.clear', 'Clear preferred 2FA method');
    }
  }

  /**
   * Check if 2FA verification is currently required (local state check).
   * Returns true if user has signed in but needs to complete 2FA verification.
   *
   * @returns True if 2FA verification is pending, false otherwise
   *
   * @example
   * ```typescript
   * if (passflow.isTwoFactorVerificationRequired()) {
   *   // Show 2FA code input UI
   *   console.log('Please enter your 2FA code');
   * }
   * ```
   */
  isTwoFactorVerificationRequired(): boolean {
    return this.twoFactorService.isVerificationRequired();
  }

  /**
   * Get configured TOTP digit count for the current app
   * @returns Number of digits (6 or 8) configured for TOTP codes
   *
   * @example
   * ```typescript
   * const digits = passflow.getTotpDigits();
   * console.log(`TOTP codes should be ${digits} digits`);
   * ```
   */
  getTotpDigits(): 6 | 8 {
    return this.twoFactorService.getTotpDigits();
  }

  // Magic Link 2FA Setup Methods

  /**
   * Validate a magic link token for 2FA setup.
   * Used when a user clicks on an admin-generated magic link to set up 2FA.
   *
   * The magic link creates a scoped session that can ONLY be used for 2FA setup,
   * not for regular authentication.
   *
   * @param token - Magic link token from URL parameter
   * @returns Promise with validation response containing scoped session or error
   *
   * @example
   * ```typescript
   * // On the magic link landing page (e.g., /2fa-setup/:token)
   * const urlToken = extractTokenFromUrl();
   * const result = await passflow.validateTwoFactorSetupMagicLink(urlToken);
   *
   * if (result.success) {
   *   console.log('Magic link validated');
   *   console.log('User ID:', result.userId);
   *   console.log('Session expires in:', result.expiresIn, 'seconds');
   *   console.log('Replaces an enrolled authenticator:', result.reset);
   *   // Show 2FA setup form
   * } else {
   *   console.error('Validation failed:', result.error?.message);
   *   // Show error UI
   * }
   * ```
   */
  async validateTwoFactorSetupMagicLink(
    token: string,
  ): Promise<import('./api/model').TwoFactorSetupMagicLinkValidationResponse> {
    return await this.twoFactorService.validateTwoFactorSetupMagicLink(token);
  }

  /**
   * Get the current magic link session (if any).
   * Used by React SDK components to access session data.
   *
   * @returns Active magic link session or null if none/expired
   *
   * @example
   * ```typescript
   * const session = passflow.getMagicLinkSession();
   * if (session) {
   *   console.log('Active session for user:', session.userId);
   *   console.log('Expires at:', new Date(session.expiresAt));
   * }
   * ```
   */
  getMagicLinkSession(): import('./api/model').TwoFactorSetupMagicLinkSession | null {
    return this.twoFactorService.getMagicLinkSession();
  }

  /**
   * Check if a magic link session is currently active.
   *
   * @returns True if magic link session is active and not expired
   *
   * @example
   * ```typescript
   * if (passflow.hasMagicLinkSession()) {
   *   // User can proceed with 2FA setup
   * } else {
   *   // Redirect to error page or request new link
   * }
   * ```
   */
  hasMagicLinkSession(): boolean {
    return this.twoFactorService.hasMagicLinkSession();
  }

  /**
   * Clear the magic link session.
   * Called after successful 2FA setup or on error.
   *
   * @example
   * ```typescript
   * // After 2FA setup is complete
   * passflow.clearMagicLinkSession();
   * // Redirect to sign-in
   * ```
   */
  clearMagicLinkSession(): void {
    this.twoFactorService.clearMagicLinkSession();
  }
}
