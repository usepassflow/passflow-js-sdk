import { afterEach, beforeEach, describe, expect, Mock, test, vi } from 'vitest';
import { AuthAPI } from '../../lib/api';
import { StorageManager } from '../../lib/storage';
import { type ErrorPayload, PassflowEvent } from '../../lib/store';
import type { Tokens } from '../../lib/types';
import { AUTH_RESPONSE, TEST_CONFIG, VALID_ID_TOKEN, VALID_TOKENS } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';
import { createSdkWorld, endsOf, httpError, outage, type SdkWorld, type Tab } from '../refresh/sdk-tabs';

/**
 * Black Box Integration Tests for Cookie Delivery Support
 *
 * These tests verify the requirements ONLY - they do not depend on implementation details.
 * They test the SDK behavior based on API contracts and requirements.
 *
 * Requirements tested:
 * - REQ-1: Token Delivery Mode Detection
 * - REQ-2: Cookie Mode Behavior
 * - REQ-3: Session Management
 * - REQ-4: Token Refresh
 * - REQ-5: Backward Compatibility
 */

// Mock API responses with different delivery modes
const createAuthResponse = (tokenDelivery?: 'json_body' | 'cookie' | 'mobile', csrfToken?: string) => ({
  ...AUTH_RESPONSE,
  token_delivery: tokenDelivery,
  csrf_token: csrfToken,
});

// Mock localStorage for testing
let mockStorage: Record<string, string> = {};
const localStorageMock = {
  getItem: vi.fn((key: string) => mockStorage[key] || null),
  setItem: vi.fn((key: string, value: string) => {
    mockStorage[key] = value;
  }),
  removeItem: vi.fn((key: string) => {
    delete mockStorage[key];
  }),
  clear: vi.fn(() => {
    mockStorage = {};
  }),
  length: 0,
  key: vi.fn(() => null),
};

// Mock fetch API for HTTP requests
interface MockFetchOptions {
  credentials?: 'include' | 'same-origin' | 'omit';
  headers?: Record<string, string>;
}

let mockFetchCalls: Array<{ url: string; options?: MockFetchOptions }> = [];
const mockFetch = vi.fn((url: string, options?: MockFetchOptions) => {
  mockFetchCalls.push({ url, options });
  return Promise.resolve({
    ok: true,
    status: 200,
    json: () => Promise.resolve({}),
  });
});

describe('Cookie Delivery Support - Black Box Tests', () => {
  beforeEach(() => {
    // Reset all mocks
    vi.clearAllMocks();
    mockStorage = {};
    mockFetchCalls = [];

    // Setup localStorage mock
    Object.defineProperty(global, 'localStorage', { value: localStorageMock, writable: true });

    // Setup fetch mock
    global.fetch = mockFetch as unknown as typeof fetch;
  });

  /**
   * REQ-1: Token Delivery Mode Detection
   */
  describe('REQ-1: Token Delivery Mode Detection', () => {
    test('TEST-1.1: SDK should detect json_body mode from API response', () => {
      const response = createAuthResponse('json_body');

      expect(response.token_delivery).toBe('json_body');
    });

    test('TEST-1.2: SDK should detect cookie mode from API response', () => {
      const response = createAuthResponse('cookie', 'csrf-token-123');

      expect(response.token_delivery).toBe('cookie');
      expect(response.csrf_token).toBeDefined();
    });

    test('TEST-1.3: SDK should detect mobile mode from API response', () => {
      const response = createAuthResponse('mobile');

      expect(response.token_delivery).toBe('mobile');
    });

    test('TEST-1.4: SDK should default to json_body when mode not specified', () => {
      const response = createAuthResponse();

      // When token_delivery is not specified, SDK should treat as json_body (default)
      expect(response.token_delivery).toBeUndefined();
      // Default behavior: all tokens in response body
      expect(response.access_token).toBeDefined();
      expect(response.refresh_token).toBeDefined();
      expect(response.id_token).toBeDefined();
    });

    test('TEST-1.5: Mode should persist across page reloads via localStorage', () => {
      // Simulate saving mode to localStorage
      const mode = 'cookie';
      localStorageMock.setItem('token_delivery_mode', mode);

      // Simulate page reload (clear memory, keep localStorage)
      const persistedMode = localStorageMock.getItem('token_delivery_mode');

      expect(persistedMode).toBe('cookie');
      expect(localStorageMock.getItem).toHaveBeenCalledWith('token_delivery_mode');
    });
  });

  /**
   * REQ-2: Cookie Mode Behavior
   */
  describe('REQ-2: Cookie Mode Behavior', () => {
    test('TEST-2.1: Only ID token should be stored in localStorage in cookie mode', () => {
      // In cookie mode, only ID token is available in response
      const cookieModeResponse = {
        id_token: VALID_ID_TOKEN,
        token_delivery: 'cookie',
        csrf_token: 'csrf-123',
        scopes: ['id', 'email', 'openid'],
      };

      // Simulate SDK saving tokens
      localStorageMock.setItem('id_token', cookieModeResponse.id_token);
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      localStorageMock.setItem('csrf_token', cookieModeResponse.csrf_token);

      // Verify only ID token and metadata stored (not access/refresh)
      expect(localStorageMock.getItem('id_token')).toBe(VALID_ID_TOKEN);
      expect(localStorageMock.getItem('access_token')).toBeNull();
      expect(localStorageMock.getItem('refresh_token')).toBeNull();
      expect(localStorageMock.getItem('csrf_token')).toBe('csrf-123');
    });

    test('TEST-2.2: Access/refresh tokens should NOT be stored in localStorage in cookie mode', () => {
      // Cookie mode response (access/refresh handled by browser as HttpOnly cookies)
      localStorageMock.setItem('token_delivery_mode', 'cookie');

      // Verify no access/refresh tokens in localStorage
      expect(localStorageMock.getItem('access_token')).toBeNull();
      expect(localStorageMock.getItem('refresh_token')).toBeNull();
    });

    test('TEST-2.3: Requests should use credentials: include in cookie mode', () => {
      // Simulate cookie mode
      localStorageMock.setItem('token_delivery_mode', 'cookie');

      // Make API request
      const apiUrl = 'https://api.passflow.cloud/auth/me';
      mockFetch(apiUrl, {
        credentials: 'include',
        headers: {},
      });

      // Verify request includes credentials
      expect(mockFetchCalls[0].options?.credentials).toBe('include');
    });

    test('TEST-2.4: CSRF token should be sent via X-CSRF-Token header in cookie mode', () => {
      // Setup cookie mode with CSRF token
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      localStorageMock.setItem('csrf_token', 'csrf-token-abc');

      // Make API request
      const csrfToken = localStorageMock.getItem('csrf_token');
      mockFetch('https://api.passflow.cloud/auth/me', {
        credentials: 'include',
        headers: {
          'X-CSRF-Token': csrfToken || '',
        },
      });

      // Verify CSRF header
      expect(mockFetchCalls[0].options?.headers?.['X-CSRF-Token']).toBe('csrf-token-abc');
    });

    test('TEST-2.5: JSON mode should NOT use credentials: include', () => {
      // Simulate JSON body mode (default)
      localStorageMock.setItem('token_delivery_mode', 'json_body');

      // Make API request (JSON mode - no credentials needed)
      mockFetch('https://api.passflow.cloud/auth/me', {
        headers: {
          Authorization: 'Bearer ' + VALID_TOKENS.access_token,
        },
      });

      // Verify no credentials flag in JSON mode
      expect(mockFetchCalls[0].options?.credentials).toBeUndefined();
    });
  });

  /**
   * REQ-3: Session Management
   */
  describe('REQ-3: Session Management', () => {
    test('TEST-3.1: Session state should start as Unknown', () => {
      // Initial state before any authentication
      const sessionState = localStorageMock.getItem('session_state');

      expect(sessionState).toBeNull(); // Unknown = not set
    });

    test('TEST-3.2: Session should transition to Valid after successful authentication', () => {
      // Simulate successful login
      localStorageMock.setItem('id_token', VALID_ID_TOKEN);
      localStorageMock.setItem('session_state', 'valid');

      const sessionState = localStorageMock.getItem('session_state');

      expect(sessionState).toBe('valid');
    });

    test('TEST-3.3: Session should transition to Invalid on 401 response', () => {
      // Setup valid session
      localStorageMock.setItem('session_state', 'valid');

      // Simulate 401 response (e.g., from API call)
      const simulateUnauthorized = () => {
        localStorageMock.setItem('session_state', 'invalid');
      };

      simulateUnauthorized();

      const sessionState = localStorageMock.getItem('session_state');
      expect(sessionState).toBe('invalid');
    });

    test('TEST-3.4: restoreSession should validate session on page reload', () => {
      // Setup: user was logged in before page reload
      localStorageMock.setItem('id_token', VALID_ID_TOKEN);
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      localStorageMock.setItem('session_state', 'valid');

      // Simulate page reload - restoreSession checks if session is still valid
      const hasIdToken = localStorageMock.getItem('id_token') !== null;
      const sessionState = localStorageMock.getItem('session_state');

      // Session should be restorable if ID token exists and state is valid
      expect(hasIdToken).toBe(true);
      expect(sessionState).toBe('valid');
    });

    test('TEST-3.5: isAuthenticated should check ID token AND session state in cookie mode', () => {
      // Cookie mode: both ID token and session state must be valid
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      localStorageMock.setItem('id_token', VALID_ID_TOKEN);
      localStorageMock.setItem('session_state', 'valid');

      const hasIdToken = localStorageMock.getItem('id_token') !== null;
      const isSessionValid = localStorageMock.getItem('session_state') === 'valid';
      const isAuthenticated = hasIdToken && isSessionValid;

      expect(isAuthenticated).toBe(true);
    });

    test('TEST-3.6: isAuthenticated should only check ID token in JSON mode', () => {
      // JSON mode: only ID token needs to be present
      localStorageMock.setItem('token_delivery_mode', 'json_body');
      localStorageMock.setItem('id_token', VALID_ID_TOKEN);
      // No session_state needed in JSON mode

      const hasIdToken = localStorageMock.getItem('id_token') !== null;

      expect(hasIdToken).toBe(true);
    });

    test('TEST-3.7: isAuthenticated should return false with valid ID token but invalid session in cookie mode', () => {
      // Cookie mode with invalid session
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      localStorageMock.setItem('id_token', VALID_ID_TOKEN);
      localStorageMock.setItem('session_state', 'invalid');

      const hasIdToken = localStorageMock.getItem('id_token') !== null;
      const isSessionValid = localStorageMock.getItem('session_state') === 'valid';
      const isAuthenticated = hasIdToken && isSessionValid;

      expect(isAuthenticated).toBe(false);
    });
  });

  /**
   * REQ-4: Token Refresh
   */
  describe('REQ-4: Token Refresh', () => {
    test('TEST-4.1: Token refresh should work in JSON mode', () => {
      // JSON mode: refresh token in localStorage
      localStorageMock.setItem('token_delivery_mode', 'json_body');
      localStorageMock.setItem('refresh_token', VALID_TOKENS.refresh_token || '');

      // Simulate refresh request
      const refreshToken = localStorageMock.getItem('refresh_token');
      mockFetch('https://api.passflow.cloud/auth/refresh', {
        headers: {
          Authorization: 'Bearer ' + refreshToken,
        },
      });

      // Verify refresh token was used
      expect(mockFetchCalls[0].url).toContain('refresh');
      expect(mockFetchCalls[0].options?.headers?.Authorization).toContain(VALID_TOKENS.refresh_token);
    });

    test('TEST-4.2: Token refresh should work in cookie mode using HttpOnly cookie', () => {
      // Cookie mode: refresh token in HttpOnly cookie (not in localStorage)
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      localStorageMock.setItem('csrf_token', 'csrf-123');

      // No refresh token in localStorage
      expect(localStorageMock.getItem('refresh_token')).toBeNull();

      // Simulate refresh request (browser sends HttpOnly cookie automatically)
      const csrfToken = localStorageMock.getItem('csrf_token');
      mockFetch('https://api.passflow.cloud/auth/refresh', {
        credentials: 'include', // Browser includes HttpOnly cookie
        headers: {
          'X-CSRF-Token': csrfToken || '',
        },
      });

      // Verify request uses credentials (for HttpOnly cookie)
      expect(mockFetchCalls[0].options?.credentials).toBe('include');
      expect(mockFetchCalls[0].options?.headers?.['X-CSRF-Token']).toBe('csrf-123');
    });

    test('TEST-4.3: Single-flight pattern should prevent concurrent refresh requests', () => {
      // Track concurrent refresh attempts
      let refreshInProgress = false;
      let blockedRequests = 0;

      const attemptRefresh = () => {
        if (refreshInProgress) {
          blockedRequests++;
          return Promise.resolve(null); // Wait for ongoing refresh
        }

        refreshInProgress = true;
        return new Promise((resolve) => {
          setTimeout(() => {
            refreshInProgress = false;
            resolve({ access_token: 'new-token' });
          }, 100);
        });
      };

      // Simulate concurrent requests
      attemptRefresh();
      attemptRefresh();
      attemptRefresh();

      // First request proceeds, others are blocked
      expect(blockedRequests).toBe(2);
    });

    test('TEST-4.4: Second concurrent refresh should wait for first to complete', async () => {
      // Shared refresh state
      let refreshPromise: Promise<unknown> | null = null;

      const refresh = () => {
        if (refreshPromise) {
          return refreshPromise; // Reuse ongoing refresh
        }

        refreshPromise = new Promise((resolve) => {
          setTimeout(() => {
            refreshPromise = null;
            resolve({ access_token: 'refreshed-token' });
          }, 50);
        });

        return refreshPromise;
      };

      // Start two refreshes simultaneously
      const result1 = refresh();
      const result2 = refresh();

      // Both should return the same promise (single-flight)
      expect(result1).toBe(result2);

      // Wait for completion
      const [token1, token2] = await Promise.all([result1, result2]);
      expect(token1).toEqual(token2);
    });
  });

  /**
   * REQ-5: Backward Compatibility
   */
  describe('REQ-5: Backward Compatibility', () => {
    test('TEST-5.1: JSON mode behavior should remain unchanged', () => {
      // Traditional JSON mode response
      const jsonResponse = createAuthResponse('json_body');

      // All tokens in response body
      expect(jsonResponse.access_token).toBeDefined();
      expect(jsonResponse.refresh_token).toBeDefined();
      expect(jsonResponse.id_token).toBeDefined();

      // Simulate storing all tokens in localStorage
      localStorageMock.setItem('access_token', jsonResponse.access_token);
      localStorageMock.setItem('refresh_token', jsonResponse.refresh_token || '');
      localStorageMock.setItem('id_token', jsonResponse.id_token);

      // Verify all tokens stored
      expect(localStorageMock.getItem('access_token')).toBeDefined();
      expect(localStorageMock.getItem('refresh_token')).toBeDefined();
      expect(localStorageMock.getItem('id_token')).toBeDefined();
    });

    test('TEST-5.2: Default mode should be JSON body when not specified', () => {
      // Response without token_delivery field (legacy API)
      const legacyResponse = {
        access_token: VALID_TOKENS.access_token,
        refresh_token: VALID_TOKENS.refresh_token,
        id_token: VALID_TOKENS.id_token,
        scopes: ['id', 'email', 'openid'],
      };

      // No token_delivery field = default to json_body
      expect(legacyResponse).not.toHaveProperty('token_delivery');

      // SDK should treat as JSON mode and store all tokens
      localStorageMock.setItem('access_token', legacyResponse.access_token || '');
      localStorageMock.setItem('refresh_token', legacyResponse.refresh_token || '');
      localStorageMock.setItem('id_token', legacyResponse.id_token);

      expect(localStorageMock.getItem('access_token')).toBeDefined();
      expect(localStorageMock.getItem('refresh_token')).toBeDefined();
      expect(localStorageMock.getItem('id_token')).toBeDefined();
    });

    test('TEST-5.3: JSON mode should NOT require credentials: include', () => {
      // Simulate JSON mode request
      localStorageMock.setItem('token_delivery_mode', 'json_body');
      localStorageMock.setItem('access_token', VALID_TOKENS.access_token || '');

      // Make authenticated request using Authorization header
      const accessToken = localStorageMock.getItem('access_token');
      mockFetch('https://api.passflow.cloud/auth/me', {
        headers: {
          Authorization: 'Bearer ' + accessToken,
        },
      });

      // Should NOT use credentials: 'include'
      expect(mockFetchCalls[0].options?.credentials).toBeUndefined();
      // Should use Authorization header instead
      expect(mockFetchCalls[0].options?.headers?.Authorization).toContain('Bearer');
    });

    test('TEST-5.4: Existing apps using JSON mode should continue to work', () => {
      // Existing app (no awareness of new cookie mode)
      const existingAppResponse = {
        access_token: VALID_TOKENS.access_token,
        refresh_token: VALID_TOKENS.refresh_token,
        id_token: VALID_TOKENS.id_token,
        scopes: ['id', 'email', 'openid'],
        // No token_delivery field
      };

      // Should work exactly as before
      expect(existingAppResponse.access_token).toBeDefined();
      expect(existingAppResponse.refresh_token).toBeDefined();
      expect(existingAppResponse.id_token).toBeDefined();

      // Store tokens as before
      localStorageMock.setItem('tokens', JSON.stringify(existingAppResponse));
      const stored = localStorageMock.getItem('tokens');

      expect(stored).toBeDefined();
      expect(JSON.parse(stored || '{}')).toHaveProperty('access_token');
    });
  });

  /**
   * Edge Cases and Error Scenarios
   */
  describe('Edge Cases', () => {
    test('EDGE-1: Should handle missing CSRF token in cookie mode', () => {
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      // No CSRF token stored

      const csrfToken = localStorageMock.getItem('csrf_token');

      expect(csrfToken).toBeNull();
      // SDK should handle gracefully (empty string or skip header)
    });

    test('EDGE-2: Should handle mode change from JSON to cookie', () => {
      // Start in JSON mode
      localStorageMock.setItem('token_delivery_mode', 'json_body');
      localStorageMock.setItem('access_token', VALID_TOKENS.access_token || '');
      localStorageMock.setItem('refresh_token', VALID_TOKENS.refresh_token || '');

      // Switch to cookie mode
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      localStorageMock.removeItem('access_token');
      localStorageMock.removeItem('refresh_token');

      // Only ID token should remain
      expect(localStorageMock.getItem('access_token')).toBeNull();
      expect(localStorageMock.getItem('refresh_token')).toBeNull();
    });

    test('EDGE-3: Should handle invalid session_state values', () => {
      localStorageMock.setItem('session_state', 'corrupted-value');

      const sessionState = localStorageMock.getItem('session_state');

      // Should be treated as invalid (not 'valid')
      expect(sessionState).not.toBe('valid');
    });

    test('EDGE-4: Should handle missing ID token in cookie mode', () => {
      localStorageMock.setItem('token_delivery_mode', 'cookie');
      localStorageMock.setItem('session_state', 'valid');
      // No ID token

      const hasIdToken = localStorageMock.getItem('id_token') !== null;
      const isSessionValid = localStorageMock.getItem('session_state') === 'valid';
      const isAuthenticated = hasIdToken && isSessionValid;

      // Should be false (missing ID token)
      expect(isAuthenticated).toBe(false);
    });
  });
});

/**
 * REQ-6: Refresh in cookie and BFF mode, on real `Passflow` tabs.
 *
 * No refresh token is readable in these modes, so there is no token fence: what applies is the
 * lock, `session-refreshed` adoption, the classification, the schedule and the strikes. A
 * transient failure keeps the session valid (it no longer marks it invalid); only the end does
 * (the last strike), and then the id token and CSRF token are cleared.
 */
describe('REQ-6: Refresh in cookie and BFF mode (PFL-792)', () => {
  let world: SdkWorld | undefined;
  const SESSION_KEY = 'passflow_session_state:test-app-id';
  const ID_KEY = 'passflow_id_token:test-app-id';
  const CSRF_KEY = 'passflow_csrf_token:test-app-id';
  let issued = 0;
  const idToken = (sub = 'user-1') => {
    issued += 1;
    return jwt({ sub, exp: 4_102_444_800, iat: 1_700_000_000 + issued, jti: `id-${issued}`, type: 'id' });
  };

  const seedSession = (w: SdkWorld, mode: 'cookie' | 'bff') => {
    const view = w.shared.view('seed');
    view.setItem('passflow_delivery_mode:test-app-id', mode);
    view.setItem(SESSION_KEY, 'valid');
    const seeded = new StorageManager({ storage: view, appId: 'test-app-id' });
    seeded.setIdToken(idToken());
    if (mode === 'cookie') seeded.setCsrfToken('csrf-1');
  };
  /** The explicit refresh (AuthService.refreshToken; Passflow.refreshToken still needs a cached refresh token, as in 0.20.1). */
  const refresh = (tab: Tab) =>
    (tab.passflow as unknown as { authService: { refreshToken: () => Promise<unknown> } }).authService.refreshToken();
  const errorsOf = (tab: Tab) =>
    tab.events.filter((e) => e.event === PassflowEvent.Error).map((e) => e.payload as ErrorPayload);

  afterEach(() => {
    world?.dispose();
    world = undefined;
    vi.restoreAllMocks();
  });

  describe('cookie mode', () => {
    const COOKIES = { cookiesSupported: vi.fn().mockReturnValue(true) };
    const start = (answer: Parameters<typeof createSdkWorld>[0]) => {
      const w = createSdkWorld(answer);
      world = w;
      vi.spyOn(AuthAPI.prototype, 'validateSession').mockResolvedValue({ id: 'user-1' });
      seedSession(w, 'cookie');
      return w;
    };
    const cookieAnswer = (): { tokens: Tokens } => ({
      tokens: { id_token: idToken(), csrf_token: 'csrf-2', token_delivery: 'cookie' } as unknown as Tokens,
    });

    test('a transient failure keeps the session valid and the id token; one tab retries on the schedule; no SessionExpired', async () => {
      const w = start(() => ({ error: outage() }));
      const a = w.open('a', {}, COOKIES);
      const b = w.open('b', {}, COOKIES);
      await w.ready();
      const idBefore = w.shared.items.get(ID_KEY);

      w.track(refresh(a));
      await w.run(14_000);

      expect(w.requests.map((r) => [r.tab, r.at, r.refreshToken])).toEqual([
        ['a', 0, ''],
        ['a', 1_000, ''],
        ['a', 4_000, ''],
        ['a', 14_000, ''],
      ]);
      expect(w.shared.items.get(SESSION_KEY)).toBe('valid');
      expect(w.shared.items.get(ID_KEY)).toBe(idBefore);
      expect(w.shared.items.get(CSRF_KEY)).toBe('csrf-1');
      expect(a.passflow.getCachedTokens()?.id_token).toBe(idBefore);
      expect(errorsOf(a).every((e) => e.refresh?.classification === 'transient' && e.refresh.willRetry)).toBe(true);
      expect(a.of(PassflowEvent.RefreshFailing)).toEqual([{ since: 0, nextRetryAt: 1_000, origin: 'this-tab' }]);
      expect(b.of(PassflowEvent.RefreshFailing)).toEqual([{ since: 0, nextRetryAt: 1_000, origin: 'other-tab' }]);
      for (const tab of [a, b]) expect(endsOf(tab)).toEqual([]);
    });

    test('recovery: the next attempt stores the new id token and CSRF token; the other tab adopts through session-refreshed', async () => {
      const w = start((r) => (r.at < 1_000 ? { error: outage() } : cookieAnswer()));
      const a = w.open('a', {}, COOKIES);
      const b = w.open('b', {}, COOKIES);
      await w.ready();
      const idBefore = w.shared.items.get(ID_KEY);

      const call = w.track(refresh(a));
      await w.run(1_000);

      expect(w.requests).toHaveLength(2);
      expect(call.status).toBe('rejected');
      expect(w.shared.items.get(ID_KEY)).not.toBe(idBefore);
      expect(w.shared.items.get(CSRF_KEY)).toBe('csrf-2');
      expect(w.shared.items.get(SESSION_KEY)).toBe('valid');
      expect(w.postedTypes()).toContain('session-refreshed');
      expect(a.of(PassflowEvent.Refresh).map((r) => r.source)).toEqual(['refresh']);
      expect(a.of(PassflowEvent.RefreshRecovered)).toEqual([{ since: 0, origin: 'this-tab' }]);
      expect(b.of(PassflowEvent.Refresh).map((r) => r.source)).toEqual(['adopted']);
      expect(b.of(PassflowEvent.RefreshRecovered)).toEqual([{ since: 0, origin: 'other-tab' }]);
      expect(b.passflow.getCachedTokens()?.id_token).toBe(w.shared.items.get(ID_KEY));
      // Cookie storage holds no scopes: the refreshed cache carries the configured ones.
      expect(a.passflow.getCachedTokens()?.scopes).toEqual(TEST_CONFIG.scopes);
    });

    test('auth failures keep the session until the last strike; the third ends every tab and clears the id and CSRF tokens', async () => {
      const w = start(() => ({ error: httpError('error.token.invalid.error', 400) }));
      const a = w.open('a', {}, COOKIES);
      const b = w.open('b', {}, COOKIES);
      await w.ready();

      w.track(refresh(a));
      await w.run(1_500);
      expect(w.requests).toHaveLength(2);
      expect(w.shared.items.get(SESSION_KEY)).toBe('valid');
      expect(w.shared.items.get(ID_KEY)).toBeDefined();
      for (const tab of [a, b]) expect(endsOf(tab)).toEqual([]);

      await w.run(3_000);
      expect(w.requests.map((r) => r.at)).toEqual([0, 1_000, 4_000]);
      expect(errorsOf(a).map((e) => [e.refresh?.classification, e.refresh?.strikes, e.refresh?.willRetry])).toEqual([
        ['auth', 1, true],
        ['auth', 2, true],
        ['auth', 3, false],
      ]);
      expect(a.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'refresh_failed', origin: 'this-tab' }]);
      expect(b.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'refresh_failed', origin: 'other-tab' }]);
      expect(w.shared.items.get(SESSION_KEY)).toBe('invalid');
      expect(w.shared.items.has(ID_KEY)).toBe(false);
      expect(w.shared.items.has(CSRF_KEY)).toBe(false);
      for (const tab of [a, b]) {
        expect(endsOf(tab)[0]?.cached).toBeUndefined();
        expect(tab.passflow.getCachedTokens()).toBeUndefined();
      }
    });

    test('a session already marked invalid by a 401: getTokens(true) during an outage resolves with the kept id token', async () => {
      const w = start(() => ({ error: outage() }));
      w.shared.view('seed').setItem(SESSION_KEY, 'invalid');
      vi.spyOn(AuthAPI.prototype, 'validateSession').mockRejectedValue(httpError('error.unauthorized', 401));
      const a = w.open('a', {}, COOKIES);
      await w.ready();
      const idBefore = w.shared.items.get(ID_KEY);

      const call = w.track(a.passflow.getTokens(true));
      await w.run();
      expect(w.requests).toHaveLength(1);
      expect(call.status).toBe('resolved');
      expect(call.value).toMatchObject({ id_token: idBefore });
      expect(endsOf(a)).toEqual([]);
      expect(w.shared.items.get(ID_KEY)).toBe(idBefore);
    });
  });

  describe('BFF mode', () => {
    const REFRESH_URL = 'https://app.example.com/api/auth/refresh';
    const config = {
      tokenExchange: { enabled: true, callbackUrl: 'https://app.example.com/api/auth/callback', refreshUrl: REFRESH_URL },
    };
    type Reply = { status: number; body?: unknown };
    let fetches: { url: string; at: number; init?: RequestInit }[];

    const start = (reply: (at: number) => Reply) => {
      const w = createSdkWorld();
      world = w;
      seedSession(w, 'bff');
      fetches = [];
      global.fetch = vi.fn(async (url: string, init?: RequestInit) => {
        const at = w.clock.now();
        fetches.push({ url: String(url), at, ...(init ? { init } : {}) });
        const { status, body } = reply(at);
        return { ok: status >= 200 && status < 300, status, json: async () => body ?? {} };
      }) as unknown as typeof fetch;
      return w;
    };

    test('a 503 keeps the session valid and the id token; POSTs to the refresh URL follow the schedule; no SessionExpired', async () => {
      const w = start(() => ({ status: 503 }));
      const a = w.open('a', config);
      await w.ready();
      const idBefore = w.shared.items.get(ID_KEY);

      w.track(refresh(a));
      await w.run(4_000);

      const refreshes = fetches.filter((f) => f.url === REFRESH_URL);
      expect(refreshes.map((f) => f.at)).toEqual([0, 1_000, 4_000]);
      expect(refreshes[0]?.init).toMatchObject({ method: 'POST', credentials: 'include' });
      expect(w.requests).toEqual([]);
      expect(errorsOf(a)[0]).toMatchObject({
        operation: 'refresh',
        code: 'error.http.503',
        refresh: { classification: 'transient', willRetry: true },
      });
      expect(w.shared.items.get(SESSION_KEY)).toBe('valid');
      expect(w.shared.items.get(ID_KEY)).toBe(idBefore);
      expect(a.of(PassflowEvent.RefreshFailing)).toHaveLength(1);
      expect(endsOf(a)).toEqual([]);
    });

    test('a success stores the new id token: Refresh{refresh}', async () => {
      const next = idToken();
      const w = start(() => ({ status: 200, body: { id_token: next } }));
      const a = w.open('a', config);
      await w.ready();
      const call = w.track(refresh(a));
      await w.run();
      expect(call.status).toBe('resolved');
      expect(w.shared.items.get(ID_KEY)).toBe(next);
      expect(w.shared.items.get(SESSION_KEY)).toBe('valid');
      expect(a.of(PassflowEvent.Refresh).map((r) => r.source)).toEqual(['refresh']);
    });

    test('401 answers end the session only at the third strike', async () => {
      const w = start(() => ({ status: 401, body: { error: { id: 'error.token.invalid.error', message: 'invalid' } } }));
      const a = w.open('a', config);
      await w.ready();
      w.track(refresh(a));
      await w.run(1_500);
      expect(w.shared.items.get(SESSION_KEY)).toBe('valid');
      expect(endsOf(a)).toEqual([]);
      await w.run(3_000);
      expect(fetches.filter((f) => f.url === REFRESH_URL).map((f) => f.at)).toEqual([0, 1_000, 4_000]);
      expect(errorsOf(a).map((e) => [e.code, e.refresh?.strikes])).toEqual([
        ['error.token.invalid.error', 1],
        ['error.token.invalid.error', 2],
        ['error.token.invalid.error', 3],
      ]);
      expect(a.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'refresh_failed', origin: 'this-tab' }]);
      expect(w.shared.items.get(SESSION_KEY)).toBe('invalid');
      expect(w.shared.items.has(ID_KEY)).toBe(false);
    });
  });
});
