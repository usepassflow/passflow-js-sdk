import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { POPUP_HEIGHT, POPUP_POLL_INTERVAL_MS, POPUP_TIMEOUT_MS, POPUP_WIDTH } from '../constants';
import {
  type AuthCallbackResult,
  type CurrentUrlInfo,
  type IdentityCredentialRequest,
  type IdentityCredentialSupport,
  NativeSignInError,
  type OpenAuthUrlOptions,
  type PasskeySupport,
  type PlatformAdapter,
  type PlatformStorage,
  PopupClosedError,
} from './types';

// ----------------------------------------------------------------
// Native identity provider (FedCM)
// ----------------------------------------------------------------

/**
 * The parts of a FedCM request this SDK sends. lib.dom has no `mode` or `params`, so the call goes
 * through this structural type.
 */
type FedCMRequestOptions = {
  identity: {
    mode?: 'active' | 'passive';
    context?: 'signin';
    providers: Array<{
      configURL: string;
      clientId: string;
      fields?: string[];
      params?: Record<string, string>;
    }>;
  };
  mediation?: 'required';
  signal?: AbortSignal;
};

type FedCMCredentials = { get(options: FedCMRequestOptions): Promise<unknown> };

function fedcmCredentials(): FedCMCredentials {
  return navigator.credentials as unknown as FedCMCredentials;
}

/** Chrome 132 is the first release with FedCM `mode` (active and passive) and `params`. */
const MIN_CHROMIUM_FEDCM_VERSION = 132;

type BrandVersion = { brand?: unknown; version?: unknown };

/**
 * The Chromium major version from the client hints brands, else from the user agent string.
 * Every Chromium browser lists a `Chromium` brand next to its own and a GREASE entry. In the user
 * agent string, Edge, Opera and other Chromium browsers carry `Chrome/` with the Chromium major;
 * `CriOS/` (Chrome on iOS, WebKit) does not match.
 */
function chromiumMajorVersion(): number | undefined {
  const brands = (navigator as { userAgentData?: { brands?: unknown } }).userAgentData?.brands;
  if (Array.isArray(brands)) {
    const chromium = (brands as Array<BrandVersion | null | undefined>).find((entry) => entry?.brand === 'Chromium');
    const major = Number.parseInt(String(chromium?.version ?? ''), 10);
    if (Number.isInteger(major) && major > 0) return major;
  }
  const match = /\b(?:Chrome|Chromium)\/(\d+)/.exec(navigator.userAgent ?? '');
  return match?.[1] ? Number.parseInt(match[1], 10) : undefined;
}

/**
 * `true` in a Chromium browser with FedCM that is new enough for `mode` and `params`. Reads only
 * properties and never calls `navigator.credentials.get`: an extension may have replaced it. A
 * browser that passes but then refuses the request fails at sign-in with a `NativeSignInError`.
 */
function identityCredentialsSupported(): boolean {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') return false;
  if (!('IdentityCredential' in window)) return false;
  if (typeof navigator.credentials?.get !== 'function') return false;
  return (chromiumMajorVersion() ?? 0) >= MIN_CHROMIUM_FEDCM_VERSION;
}

/** Reads the ID token from a FedCM credential: a JSON string with `id_token`, or the token itself. */
function readIdToken(credential: unknown): string {
  const token = (credential as { token?: unknown } | null | undefined)?.token;
  let idToken: unknown = token;
  if (typeof token === 'string') {
    try {
      const parsed: unknown = JSON.parse(token);
      if (parsed && typeof parsed === 'object' && typeof (parsed as { id_token?: unknown }).id_token === 'string') {
        idToken = (parsed as { id_token: string }).id_token;
      }
    } catch {
      // not JSON: the string is the token
    }
  }
  if (typeof idToken !== 'string' || idToken === '') {
    throw new NativeSignInError('provider', 'The identity provider returned no ID token');
  }
  return idToken;
}

/** Maps a FedCM rejection to a `NativeSignInError` by the error's name. */
function mapIdentityError(error: unknown): NativeSignInError {
  if (error instanceof NativeSignInError) return error;
  const name = (error as { name?: unknown } | null | undefined)?.name;
  const message = error instanceof Error ? error.message : undefined;
  switch (name) {
    case 'IdentityCredentialError':
      return new NativeSignInError('provider', message);
    case 'NotAllowedError':
    case 'TypeError':
    case 'SecurityError':
      return new NativeSignInError('unsupported', message);
    default:
      return new NativeSignInError('dismissed', message);
  }
}

async function getIdentityToken(request: IdentityCredentialRequest): Promise<string> {
  const activation = (navigator as { userActivation?: { isActive?: boolean } }).userActivation;
  if (request.mode === 'active' && activation?.isActive === false) {
    throw new NativeSignInError('unsupported', 'The click that started the sign-in is no longer active');
  }

  let credential: unknown;
  try {
    credential = await fedcmCredentials().get({
      identity: {
        mode: request.mode,
        context: 'signin',
        providers: [
          {
            configURL: request.configURL,
            clientId: request.clientId,
            fields: ['name', 'email', 'picture'],
            params: {
              nonce: request.nonce,
              response_type: 'id_token',
              scope: 'email profile openid',
              ss_domain: window.location.origin,
            },
          },
        ],
      },
      mediation: 'required',
      ...(request.signal ? { signal: request.signal } : {}),
    });
  } catch (error) {
    throw mapIdentityError(error);
  }

  return readIdToken(credential);
}

const webIdentityCredentials: IdentityCredentialSupport = Object.freeze({ get: getIdentityToken });

export class WebAdapter implements PlatformAdapter {
  /** Whether this browser supports FedCM, set on the first read of `identityCredentials`. */
  private identitySupport?: boolean;

  // ----------------------------------------------------------------
  // Storage
  // Replaces: StorageManager constructor default `storage ?? localStorage`
  // File: lib/storage/index.ts line 41
  // ----------------------------------------------------------------
  get storage(): PlatformStorage {
    if (typeof localStorage === 'undefined') {
      // SSR/Node environment: return a no-op storage that never throws
      return {
        getItem: () => null,
        // biome-ignore lint/suspicious/noEmptyBlockStatements: intentional no-op for SSR
        setItem: () => {},
        // biome-ignore lint/suspicious/noEmptyBlockStatements: intentional no-op for SSR
        removeItem: () => {},
      };
    }
    return localStorage;
  }

  /**
   * `storage` is the browser's localStorage, which every tab of the origin shares. False in
   * SSR/Node (the no-op storage) and where reading localStorage throws (storage blocked).
   */
  get storageSharedAcrossTabs(): boolean {
    try {
      return typeof localStorage !== 'undefined' && localStorage !== null;
    } catch {
      return false;
    }
  }

  // ----------------------------------------------------------------
  // Navigation
  // ----------------------------------------------------------------

  /**
   * Replaces:
   *   window.location.origin  (passflow.ts:95, axios-client.ts:49)
   *   window.location.search  (passflow.ts:338,416, auth-service.ts:610,826)
   *   window.location.hash    (passflow.ts:342)
   *   window.location.href    (auth-service.ts:826)
   *   window.location.pathname (passflow.ts:429,441,443)
   *   window?.location?.hostname (user-service.ts:57)
   */
  getCurrentUrl(): CurrentUrlInfo | null {
    if (typeof window === 'undefined') return null;
    return {
      href: window.location.href,
      origin: window.location.origin,
      pathname: window.location.pathname,
      search: window.location.search,
      hash: window.location.hash,
      hostname: window.location.hostname,
    };
  }

  /**
   * Replaces:
   *   window.history.replaceState({}, document.title, ...)
   *   (passflow.ts:429, 441, 443)
   */
  replaceUrl(url: string): void {
    if (typeof window === 'undefined') return;
    window.history.replaceState({}, document.title, url);
  }

  /**
   * Replaces:
   *   window.location.href = url
   *   (auth-service.ts:795, 813, 845, passflow.ts indirectly)
   */
  navigateTo(url: string): void {
    if (typeof window === 'undefined') return;
    window.location.href = url;
  }

  // ----------------------------------------------------------------
  // Lifecycle
  // ----------------------------------------------------------------

  /**
   * Replaces:
   *   document.addEventListener('visibilitychange', handler) where !document.hidden
   *   (token-cache-service.ts:134-145)
   */
  onForeground(callback: () => void): () => void {
    if (typeof document === 'undefined')
      return () => {
        /* no-op in SSR */
      };
    const handler = () => {
      if (!document.hidden) callback();
    };
    document.addEventListener('visibilitychange', handler);
    return () => document.removeEventListener('visibilitychange', handler);
  }

  /**
   * Replaces:
   *   document.addEventListener('visibilitychange', handler) where document.hidden
   *   (token-cache-service.ts:134-145, complementary to onForeground)
   *
   * NOTE: The SDK does not call it. It is part of the `PlatformAdapter` interface
   * so an adapter for another platform, such as React Native, can offer it.
   */
  onBackground(callback: () => void): () => void {
    if (typeof document === 'undefined')
      return () => {
        /* no-op in SSR */
      };
    const handler = () => {
      if (document.hidden) callback();
    };
    document.addEventListener('visibilitychange', handler);
    return () => document.removeEventListener('visibilitychange', handler);
  }

  /**
   * Replaces:
   *   window.addEventListener('beforeunload', ...)
   *   (token-cache-service.ts:151)
   */
  onBeforeUnload(callback: () => void): () => void {
    if (typeof window === 'undefined')
      return () => {
        /* no-op in SSR */
      };
    window.addEventListener('beforeunload', callback);
    return () => window.removeEventListener('beforeunload', callback);
  }

  onPageHide(callback: () => void): () => void {
    if (typeof window === 'undefined')
      return () => {
        /* no-op in SSR */
      };
    window.addEventListener('pagehide', callback);
    return () => window.removeEventListener('pagehide', callback);
  }

  /**
   * Replaces:
   *   typeof document !== 'undefined' && document.hidden
   *   (token-cache-service.ts:112)
   */
  isInForeground(): boolean {
    if (typeof document === 'undefined') return true;
    return !document.hidden;
  }

  // ----------------------------------------------------------------
  // Auth UI
  // ----------------------------------------------------------------

  /**
   * Replaces:
   *   window.open(passflowURL, '_blank', `width=...,height=...`)
   *   + polling loop with popupWindow.location.href/search
   *   + window.location.href = origin (post-auth redirect)
   *   (auth-service.ts:741-805)
   *
   *   window.location.href = passflowURL (redirect mode)
   *   (auth-service.ts:813)
   */
  openAuthUrl(url: string, options: OpenAuthUrlOptions = {}): Promise<AuthCallbackResult> {
    const mode = options.mode ?? 'popup';

    if (mode === 'redirect') {
      // Full-page redirect — page will reload; promise never resolves
      window.location.href = url;
      return new Promise(() => {
        /* intentionally never resolves — page navigates away */
      });
    }

    if (mode === 'deeplink') {
      return Promise.reject(
        new Error(
          'openAuthUrl: "deeplink" mode is not supported on web. ' +
            'Use "popup" or "redirect" instead, or provide a native platform adapter.',
        ),
      );
    }

    // Popup mode (default)
    const width = options.width ?? POPUP_WIDTH;
    const height = options.height ?? POPUP_HEIGHT;
    const expectedReturnOrigin = options.expectedReturnOrigin ?? window.location.origin;

    const popupWindow = window.open(url, '_blank', `width=${width},height=${height}`);

    if (!popupWindow) {
      // Popup blocked — fall back to redirect
      window.location.href = url;
      return new Promise(() => {
        /* intentionally never resolves — falling back to redirect */
      });
    }

    return this.watchPopup(popupWindow, expectedReturnOrigin);
  }

  /**
   * Opens a blank popup at once, inside the user's click, and sends it to `url` once that
   * resolves. A blocked popup falls back to a full-page redirect to the URL; a rejected `url`
   * closes the popup and rejects with the same error. Other modes wait for the URL and behave as
   * `openAuthUrl`.
   */
  async openPendingAuthUrl(url: Promise<string>, options: OpenAuthUrlOptions = {}): Promise<AuthCallbackResult> {
    if ((options.mode ?? 'popup') !== 'popup') {
      return this.openAuthUrl(await url, options);
    }

    const width = options.width ?? POPUP_WIDTH;
    const height = options.height ?? POPUP_HEIGHT;
    const expectedReturnOrigin = options.expectedReturnOrigin ?? window.location.origin;

    // Before the first await, so it runs in the click's task.
    const popupWindow = window.open('about:blank', '_blank', `width=${width},height=${height}`);

    let authUrl: string;
    try {
      authUrl = await url;
    } catch (error) {
      popupWindow?.close();
      throw error;
    }

    if (!popupWindow) {
      // Popup blocked — fall back to redirect
      window.location.href = authUrl;
      return new Promise(() => {
        /* intentionally never resolves — falling back to redirect */
      });
    }

    popupWindow.location.href = authUrl;
    return this.watchPopup(popupWindow, expectedReturnOrigin);
  }

  /** Polls the popup until it returns to `expectedReturnOrigin`, closes, or times out. */
  private watchPopup(popupWindow: Window, expectedReturnOrigin: string): Promise<AuthCallbackResult> {
    return new Promise<AuthCallbackResult>((resolve, reject) => {
      const startTime = Date.now();

      const checkInterval = setInterval(() => {
        if (popupWindow.closed) {
          clearInterval(checkInterval);
          reject(new PopupClosedError());
          return;
        }

        if (Date.now() - startTime > POPUP_TIMEOUT_MS) {
          clearInterval(checkInterval);
          popupWindow.close();
          reject(new Error('Authentication popup timed out'));
          return;
        }

        try {
          if (popupWindow.location.href.startsWith(expectedReturnOrigin)) {
            const callbackSearch = popupWindow.location.search;
            const callbackHash = popupWindow.location.hash;
            clearInterval(checkInterval);
            popupWindow.close();
            resolve({ callbackSearch, callbackHash });
          }
        } catch {
          // Expected cross-origin error — continue polling
        }
      }, POPUP_POLL_INTERVAL_MS);
    });
  }

  // ----------------------------------------------------------------
  // Passkeys
  // ----------------------------------------------------------------

  /**
   * Replaces:
   *   startRegistration({ optionsJSON: publicKey }) from @simplewebauthn/browser
   *   (auth-service.ts:645-646, user-service.ts:65)
   *
   *   startAuthentication({ optionsJSON: publicKey }) from @simplewebauthn/browser
   *   (auth-service.ts:681)
   */
  readonly passkeys: PasskeySupport = {
    startRegistration: (options) => startRegistration({ optionsJSON: options }),
    startAuthentication: (options) => startAuthentication({ optionsJSON: options }),
  };

  // ----------------------------------------------------------------
  // Native identity provider
  // ----------------------------------------------------------------

  /**
   * FedCM, when this browser has it with `mode` and `params` (Chromium 132 or later); undefined
   * otherwise. The check runs once per instance, on the first read, never at import.
   */
  get identityCredentials(): IdentityCredentialSupport | undefined {
    if (this.identitySupport === undefined) this.identitySupport = identityCredentialsSupported();
    return this.identitySupport ? webIdentityCredentials : undefined;
  }

  // ----------------------------------------------------------------
  // Base64
  // ----------------------------------------------------------------

  /**
   * Standard base64 of a binary string, as the browser's `btoa`.
   */
  btoa(str: string): string {
    return btoa(str);
  }

  /**
   * Replaces:
   *   window.atob(base64) / Buffer.from(base64, 'base64').toString('utf-8')
   *   (token/service.ts:26-27)
   */
  atob(str: string): string {
    if (typeof window !== 'undefined' && typeof window.atob === 'function') {
      return window.atob(str);
    }
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(str, 'base64').toString('utf-8');
    }
    throw new Error('No Base64 decoding method available in this environment');
  }

  // ----------------------------------------------------------------
  // Cookies
  // ----------------------------------------------------------------

  /**
   * Replaces:
   *   document.cookie write/read test
   *   (axios-client.ts:221-223)
   */
  cookiesSupported(): boolean {
    if (typeof document === 'undefined') return false;
    try {
      document.cookie = 'passflow_test=1; SameSite=Lax';
      const enabled = document.cookie.indexOf('passflow_test=1') !== -1;
      document.cookie = 'passflow_test=; expires=Thu, 01 Jan 1970 00:00:00 UTC';
      return enabled;
    } catch {
      return false;
    }
  }

  // ----------------------------------------------------------------
  // Device
  // ----------------------------------------------------------------

  /**
   * Replaces:
   *   Hardcoded 'web' string in DEVICE_TYPE_HEADER_KEY header
   *   (axios-client.ts:91)
   *   OS.web enum value (auth-service.ts:244, 358, 637, 676, user-service.ts:55)
   */
  getDeviceType(): 'web' | 'ios' | 'android' {
    return 'web';
  }
}

/**
 * Singleton instance used as the default adapter.
 * Exported so consuming code can reference it without allocating a new instance.
 */
export const webAdapter = new WebAdapter();
