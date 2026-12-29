/**
 * `authRedirect()` goes to `/oidc/authorize` with PKCE (S256) in both app modes, whatever
 * `pkce_enabled` says: a generated `state`, a `nonce`, `openid` always asked,
 * `redirect_uri` defaulting to origin + pathname, and one proof key record per tab in sessionStorage
 * (`passflow_oidc_pkce`), kept 10 minutes.
 *
 * Every failure emits one `Error` with operation `auth-redirect`, rejects, and does not navigate.
 */
import { describe, expect, test, vi } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import { TEST_CONFIG } from '../helpers/fixtures';
import {
  AUTHORIZE_URL,
  drive,
  landingUrl,
  type ModeClient,
  type ModeHarness,
  modeHarness,
  OIDC_CODE,
  OIDC_SLOT,
  PAGE,
  paramsOf,
  SDK_APP,
  SIMPLE_APP,
  settle,
  startSdkSignIn,
  stubTokenEndpoint,
} from '../helpers/oidc-harness';
import { body, fault, fedPayload, PATH, s256, startPayload, until } from '../helpers/pkce-harness';

/** The call rejected, emitted exactly one `auth-redirect` Error, and did not navigate. */
async function expectRefused(h: ModeHarness, c: ModeClient, call: Promise<void>, code?: string) {
  const before = h.navigations.length;
  const result = await drive(call);
  expect(result.ok, 'authRedirect must reject').toBe(false);
  const errors = c.of(PassflowEvent.Error);
  expect(errors).toHaveLength(1);
  expect(errors[0]).toMatchObject({ operation: 'auth-redirect' });
  if (code) {
    expect((result as { error: unknown }).error).toMatchObject({ code });
    expect(errors[0]).toMatchObject({ code });
  }
  await settle();
  expect(h.navigations).toHaveLength(before);
  return {
    error: (result as { error: unknown }).error as Error & { code?: string },
    payload: errors[0] as { message: string },
  };
}

const scopeSet = (url: URL) => (url.searchParams.get('scope') ?? '').split(' ').filter(Boolean);

describe('Simple mode starts at /oidc/authorize too', () => {
  test.each([
    ['pkce_enabled false', SIMPLE_APP],
    ['pkce_enabled false, public client', { ...SIMPLE_APP, public_client: true }],
    ['pkce_enabled absent', { type: 'web' }],
  ])('%s: the same request as in SDK mode', async (_name, settings) => {
    const simple = modeHarness(settings, { url: `${PAGE}?deep=1#section` });
    const c = simple.client();
    const { url, slot } = await startSdkSignIn(simple, c);
    expect(url.origin + url.pathname).toBe(AUTHORIZE_URL);
    expect(url.searchParams.get('client_id')).toBe(TEST_CONFIG.appId);
    expect(url.searchParams.get('redirect_uri')).toBe(PAGE);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toBe(s256(slot.verifier));
    expect(url.searchParams.get('state')).toBe(slot.state);
    expect(url.searchParams.get('nonce')).toBe(slot.nonce);
    expect(c.of(PassflowEvent.Error)).toEqual([]);
  });

  test('acrValues and maxAge are sent', async () => {
    const h = modeHarness(SIMPLE_APP);
    const { url } = await startSdkSignIn(h, h.client(), { acrValues: '2', maxAge: 0 });
    expect(url.searchParams.get('acr_values')).toBe('2');
    expect(url.searchParams.get('max_age')).toBe('0');
  });

  test('a confidential app: CONFIDENTIAL_CLIENT, no navigation', async () => {
    const h = modeHarness({ ...SIMPLE_APP, public_client: false });
    const c = h.client();
    await expectRefused(h, c, c.sdk.authRedirect(), 'CONFIDENTIAL_CLIENT');
    expect(sessionStorage.getItem(OIDC_SLOT)).toBeNull();
  });
});

test('no public function builds the old /web address', () => {
  const sdk = modeHarness(SIMPLE_APP).client().sdk;
  expect('authRedirectUrl' in sdk).toBe(false);
});

describe('SDK mode: authorize URL and proof key record', () => {
  test('navigates to /oidc/authorize with S256 PKCE and stores the record with its clientId', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const before = Date.now();
    const { url, slot } = await startSdkSignIn(h, c);

    expect(url.origin + url.pathname).toBe(AUTHORIZE_URL);
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('client_id')).toBe(TEST_CONFIG.appId);
    expect(url.searchParams.get('redirect_uri')).toBe(PAGE);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toBe(s256(slot.verifier));
    expect(url.searchParams.get('state')).toBe(slot.state);
    expect(url.searchParams.get('nonce')).toBe(slot.nonce);
    const scopes = scopeSet(url);
    expect(new Set(scopes)).toEqual(new Set(TEST_CONFIG.scopes));
    expect(scopes).toHaveLength(new Set(scopes).size);

    expect(slot).toMatchObject({
      verifier: expect.any(String),
      state: expect.any(String),
      nonce: expect.any(String),
      clientId: TEST_CONFIG.appId,
      redirectUri: PAGE,
      expiresAt: before + 600_000,
    });
    expect(slot.verifier.length).toBeGreaterThanOrEqual(43);
    expect(slot.state.length).toBeGreaterThan(0);
    expect(new Set(slot.scopes)).toEqual(new Set(scopes));
    // The verifier never leaves the tab.
    expect(url.href).not.toContain(slot.verifier);
    expect(h.writes.some((w) => w.value.includes(slot.verifier))).toBe(false);
    expect(c.of(PassflowEvent.Error)).toEqual([]);
  });

  test('a newer start in the same tab replaces the record', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const first = await startSdkSignIn(h, c);
    const second = await startSdkSignIn(h, c);
    expect(second.slot.state).not.toBe(first.slot.state);
    expect(second.slot.verifier).not.toBe(first.slot.verifier);
    expect(second.url.searchParams.get('code_challenge')).toBe(s256(second.slot.verifier));
  });

  test('options.state is kept in the record and not sent', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c, { state: 'caller-state' });
    expect(url.searchParams.get('state')).not.toBe('caller-state');
    expect(url.href).not.toContain('caller-state');
    expect(url.searchParams.get('state')).toBe(slot.state);
    expect(slot.appState).toBe('caller-state');
  });

  test('a list without openid gets it, with a nonce; nothing else is added', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c, { scopes: ['email', 'offline'] });
    expect(scopeSet(url)).toEqual(['openid', 'email', 'offline']);
    expect(slot.scopes).toEqual(['openid', 'email', 'offline']);
    expect(slot.nonce).toEqual(expect.any(String));
    expect(url.searchParams.get('nonce')).toBe(slot.nonce);
  });

  test('a list with openid is sent as given, with a nonce in the URL and the record', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c, { scopes: ['openid', 'email'] });
    expect(scopeSet(url)).toEqual(['openid', 'email']);
    expect(slot.scopes).toEqual(['openid', 'email']);
    expect(slot.nonce).toEqual(expect.any(String));
    expect(url.searchParams.get('nonce')).toBe(slot.nonce);
  });

  test('scopes that already contain openid send a nonce', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c, { scopes: ['openid'] });
    expect(scopeSet(url)).toEqual(['openid']);
    expect(url.searchParams.get('nonce')).toBe(slot.nonce);
    expect(slot.nonce).toEqual(expect.any(String));
  });

  test('default redirect_uri is the page origin and pathname, without query or fragment', async () => {
    const h = modeHarness(SDK_APP, { url: `${PAGE}?deep=1&tab=2#section` });
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c);
    expect(url.searchParams.get('redirect_uri')).toBe(PAGE);
    expect(slot.redirectUri).toBe(PAGE);
  });

  test("prompt 'create' is sent as is, and without it no prompt is sent", async () => {
    const h = modeHarness(SIMPLE_APP);
    const c = h.client();
    const signUp = await startSdkSignIn(h, c, { prompt: 'create' });
    expect(signUp.url.searchParams.get('prompt')).toBe('create');
    const signIn = await startSdkSignIn(h, c);
    expect(signIn.url.searchParams.has('prompt')).toBe(false);
  });

  test('an explicit redirectUrl is sent and recorded as given', async () => {
    const h = modeHarness(SDK_APP, { url: `${PAGE}?deep=1` });
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c, { redirectUrl: 'https://app.example/auth/return' });
    expect(url.searchParams.get('redirect_uri')).toBe('https://app.example/auth/return');
    expect(slot.redirectUri).toBe('https://app.example/auth/return');
  });
});

describe('SDK mode: step-up parameters', () => {
  test('acrValues and maxAge are sent as acr_values and max_age; the rest and the record stay as without them', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c, { acrValues: '2', maxAge: 600 });
    expect(url.origin + url.pathname).toBe(AUTHORIZE_URL);
    expect(url.searchParams.get('acr_values')).toBe('2');
    expect(url.searchParams.get('max_age')).toBe('600');
    expect(url.searchParams.get('state')).toBe(slot.state);
    expect(url.searchParams.get('code_challenge')).toBe(s256(slot.verifier));
    expect(Object.keys(slot).sort()).toEqual(['clientId', 'expiresAt', 'nonce', 'redirectUri', 'scopes', 'state', 'verifier']);

    const plain = await startSdkSignIn(h, c);
    const names = (u: URL) => [...u.searchParams.keys()].sort();
    expect(names(url).filter((n) => n !== 'acr_values' && n !== 'max_age')).toEqual(names(plain.url));
    expect(c.of(PassflowEvent.Error)).toEqual([]);
  });

  test('a space-separated acrValues list is sent as given; maxAge 0 is sent', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const { url } = await startSdkSignIn(h, c, { acrValues: '2 3', maxAge: 0 });
    expect(url.searchParams.get('acr_values')).toBe('2 3');
    expect(url.search).toContain('acr_values=2+3');
    expect(url.searchParams.get('max_age')).toBe('0');
  });

  test('only one of them is sent when only one is given', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const acrOnly = await startSdkSignIn(h, c, { acrValues: '2' });
    expect(acrOnly.url.searchParams.get('acr_values')).toBe('2');
    expect(acrOnly.url.searchParams.has('max_age')).toBe(false);
    const maxAgeOnly = await startSdkSignIn(h, c, { maxAge: 300 });
    expect(maxAgeOnly.url.searchParams.has('acr_values')).toBe(false);
    expect(maxAgeOnly.url.searchParams.get('max_age')).toBe('300');
  });

  test.each([
    ['neither given', {}],
    ['an empty acrValues', { acrValues: '' }],
  ])('%s: no acr_values or max_age', async (_name, options) => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const { url } = await startSdkSignIn(h, c, options);
    expect(url.searchParams.has('acr_values')).toBe(false);
    expect(url.searchParams.has('max_age')).toBe(false);
  });

  test('an explicit redirectUrl goes with the step-up unchanged', async () => {
    const h = modeHarness(SDK_APP, { url: 'https://app.example/settings/team' });
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c, { acrValues: '2', redirectUrl: PAGE });
    expect(url.searchParams.get('redirect_uri')).toBe(PAGE);
    expect(slot.redirectUri).toBe(PAGE);
  });

  test.each([
    ['-1', -1],
    ['1.5', 1.5],
    ['NaN', Number.NaN],
    ['Infinity', Number.POSITIVE_INFINITY],
  ])('maxAge %s: INVALID_MAX_AGE before any settings read, one Error, no navigation', async (_name, maxAge) => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    await expectRefused(h, c, c.sdk.authRedirect({ acrValues: '2', maxAge }), 'INVALID_MAX_AGE');
    expect(h.settingsReads()).toBe(0);
    expect(sessionStorage.getItem(OIDC_SLOT)).toBeNull();
  });
});

describe('SDK mode: connection', () => {
  const names = (u: URL) => [...u.searchParams.keys()];
  const PLAIN = [
    'response_type',
    'client_id',
    'redirect_uri',
    'scope',
    'state',
    'code_challenge',
    'code_challenge_method',
    'nonce',
  ];

  test('it is sent as connection, encoded, after the parameters of a request without it', async () => {
    const h = modeHarness(SDK_APP);
    const { url, slot } = await startSdkSignIn(h, h.client(), { connection: 'acme/eu 1&x=y' });
    expect(names(url)).toEqual([...PLAIN, 'connection']);
    expect(url.search.endsWith('&connection=acme%2Feu+1%26x%3Dy')).toBe(true);
    expect(url.searchParams.get('state')).toBe(slot.state);
    expect(Object.keys(slot).sort()).toEqual(['clientId', 'expiresAt', 'nonce', 'redirectUri', 'scopes', 'state', 'verifier']);
  });

  test.each([
    ['no options', undefined],
    ['connection undefined', { connection: undefined }],
    ['an empty connection', { connection: '' }],
  ])('%s: the request has exactly the parameters it had, in the same order', async (_name, options) => {
    const h = modeHarness(SDK_APP);
    const { url, slot } = await startSdkSignIn(h, h.client(), options);
    expect(url.search.slice(1)).toBe(
      new URLSearchParams({
        response_type: 'code',
        client_id: slot.clientId,
        redirect_uri: slot.redirectUri,
        scope: slot.scopes.join(' '),
        state: slot.state,
        code_challenge: s256(slot.verifier),
        code_challenge_method: 'S256',
        nonce: slot.nonce ?? '',
      }).toString(),
    );
  });
});

describe('SDK mode: public client check', () => {
  test.each([
    ['true', { ...SDK_APP, public_client: true }],
    ['absent (older server)', { pkce_enabled: true, type: 'spa' }],
  ])('public_client %s: redirects', async (_name, settings) => {
    const h = modeHarness(settings);
    const c = h.client();
    const { url } = await startSdkSignIn(h, c);
    expect(url.origin + url.pathname).toBe(AUTHORIZE_URL);
  });

  test('public_client false: refused before redirecting, with a message naming the app type and the fix', async () => {
    const h = modeHarness({ pkce_enabled: true, public_client: false, type: 'web' });
    const c = h.client();
    const { error, payload } = await expectRefused(h, c, c.sdk.authRedirect(), 'CONFIDENTIAL_CLIENT');
    for (const message of [error.message, payload.message]) {
      expect(message).toContain('confidential client');
      expect(message).toContain('web');
      expect(message).toContain('SPA');
      expect(message).toContain('token_endpoint_auth_method to none');
    }
    expect(sessionStorage.getItem(OIDC_SLOT)).toBeNull();
  });

  test('settings read fails: rejects, one Error, no redirect; the next call reads again', async () => {
    const h = modeHarness(fault('http', 503));
    const c = h.client();
    await expectRefused(h, c, c.sdk.authRedirect());
    expect(sessionStorage.getItem(OIDC_SLOT)).toBeNull();
    expect(h.settingsReads()).toBe(1);

    h.serveSettings(SDK_APP);
    c.clearEvents();
    const { url } = await startSdkSignIn(h, c);
    expect(url.origin + url.pathname).toBe(AUTHORIZE_URL);
    expect(h.settingsReads()).toBe(2);
  });

  test('settings unreachable: rejects with one Error and no redirect', async () => {
    const h = modeHarness(fault('network'));
    const c = h.client();
    await expectRefused(h, c, c.sdk.authRedirect());
  });
});

describe('SDK mode: start-time checks', () => {
  test('no Web Crypto (not a secure context): SECURE_CONTEXT_REQUIRED, no navigation', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    vi.stubGlobal('isSecureContext', false);
    // An insecure context keeps getRandomValues but has no subtle or randomUUID.
    const { getRandomValues } = globalThis.crypto;
    vi.stubGlobal('crypto', { getRandomValues: getRandomValues.bind(globalThis.crypto) });
    await expectRefused(h, c, c.sdk.authRedirect(), 'SECURE_CONTEXT_REQUIRED');
    expect(sessionStorage.getItem(OIDC_SLOT)).toBeNull();
  });

  test('sessionStorage not writable: STORAGE_UNAVAILABLE, no navigation', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('Storage unavailable');
    });
    await expectRefused(h, c, c.sdk.authRedirect(), 'STORAGE_UNAVAILABLE');
  });
});

describe('url and appId overrides must repeat the instance values', () => {
  test.each([
    ['absent', {}],
    ['equal url and appId', { url: TEST_CONFIG.url, appId: TEST_CONFIG.appId }],
    ['url with a trailing slash', { url: `${TEST_CONFIG.url}/` }],
    ['url with upper-case scheme and host and the default port', { url: 'HTTPS://API.PASSFLOW.CLOUD:443' }],
  ])('SDK mode, %s: accepted', async (_name, options) => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    const { url, slot } = await startSdkSignIn(h, c, options);
    expect(url.origin + url.pathname).toBe(AUTHORIZE_URL);
    expect(slot.clientId).toBe(TEST_CONFIG.appId);
  });

  test.each([
    ['equal url and appId', { url: TEST_CONFIG.url, appId: TEST_CONFIG.appId }],
    ['url with a trailing slash', { url: `${TEST_CONFIG.url}/` }],
  ])('Simple mode, %s: accepted', async (_name, options) => {
    const h = modeHarness(SIMPLE_APP);
    const c = h.client();
    const { url } = await startSdkSignIn(h, c, options);
    expect(url.origin + url.pathname).toBe(AUTHORIZE_URL);
  });

  test.each([
    ['SDK', SDK_APP, { url: 'https://other.passflow.example' }],
    ['SDK', SDK_APP, { appId: 'another-app-id' }],
    ['SDK', SDK_APP, { url: `${TEST_CONFIG.url}/tenant-path` }],
    ['Simple', SIMPLE_APP, { url: 'https://other.passflow.example' }],
    ['Simple', SIMPLE_APP, { appId: 'another-app-id' }],
  ])('%s mode, a differing %o: OVERRIDE_NOT_SUPPORTED before any settings read', async (_mode, settings, options) => {
    const h = modeHarness(settings);
    const c = h.client();
    await expectRefused(h, c, c.sdk.authRedirect(options), 'OVERRIDE_NOT_SUPPORTED');
    expect(h.settingsReads()).toBe(0);
    expect(sessionStorage.getItem(OIDC_SLOT)).toBeNull();
  });
});

describe('one cached app settings read', () => {
  test('authRedirect, getAppSettings and a sign-in share one /app/settings request', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    await startSdkSignIn(h, c);
    const settings = await c.sdk.getAppSettings();
    expect(settings).toMatchObject({ pkce_enabled: true, public_client: true });
    await c.sdk.passwordlessSignIn(startPayload());
    expect(h.settingsReads()).toBe(1);
    // The sign-in saw the same SDK-mode settings: it sent a PKCE challenge.
    expect(body(h.wire(PATH.start)[0]).code_challenge).toEqual(expect.any(String));
  });

  test('setAppId starts a new read for the new app', async () => {
    const h = modeHarness(SIMPLE_APP);
    const c = h.client();
    await c.sdk.getAppSettings();
    await c.sdk.getAppSettings();
    expect(h.settingsReads()).toBe(1);
    c.sdk.setAppId('second-app-id');
    await c.sdk.getAppSettings();
    expect(h.settingsReads()).toBe(2);
  });
});

describe('setAppId reaches the sign-in flows', () => {
  test('an instance built without an app id uses the one set later as client_id', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client({ appId: undefined });
    c.sdk.setAppId(TEST_CONFIG.appId);
    const { url, slot } = await startSdkSignIn(h, c);
    expect(url.searchParams.get('client_id')).toBe(TEST_CONFIG.appId);
    expect(slot.clientId).toBe(TEST_CONFIG.appId);
  });

  test('a federated redirect works after setAppId on an instance built without an app id', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client({ appId: undefined });
    expect(() => c.sdk.federatedAuthWithRedirect(fedPayload())).toThrow();
    c.sdk.setAppId(TEST_CONFIG.appId);
    expect(() => c.sdk.federatedAuthWithRedirect(fedPayload())).not.toThrow();
    await until(() => h.navigations.length === 1);
    expect(new URL(h.navigations[0]).pathname).toBe('/auth/federated/start/google');
  });

  test('a landing is taken once the app id is set', async () => {
    const h = modeHarness(SDK_APP);
    const starter = h.client();
    const { slot } = await startSdkSignIn(h, starter);
    stubTokenEndpoint({ status: 400, body: { error: 'invalid_grant' } });
    h.land(landingUrl({ code: OIDC_CODE, state: slot.state }));
    const lander = h.client({ appId: undefined, deferFederatedLanding: true });
    const before = h.url().href;
    expect(lander.sdk.completeFederatedLanding()).toBe(false);
    expect(h.url().href).toBe(before);
    expect(sessionStorage.getItem(OIDC_SLOT)).not.toBeNull();
    lander.sdk.setAppId(TEST_CONFIG.appId);
    expect(lander.sdk.completeFederatedLanding()).toBe(true);
    expect(h.url().searchParams.has('code')).toBe(false);
  });
});

describe('order of the refusals', () => {
  test('a differing url comes before a bad maxAge, and a bad maxAge before a missing app id', async () => {
    const h = modeHarness(SDK_APP);
    const none = () => h.client({ appId: undefined });
    const a = none();
    await expectRefused(
      h,
      a,
      a.sdk.authRedirect({ url: 'https://other.passflow.example', maxAge: -1 }),
      'OVERRIDE_NOT_SUPPORTED',
    );
    const b = none();
    await expectRefused(h, b, b.sdk.authRedirect({ maxAge: -1 }), 'INVALID_MAX_AGE');
  });
});

describe('without an app id', () => {
  test('authRedirect: APP_ID_MISSING, no navigation', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client({ appId: undefined });
    const read = vi.spyOn(c.sdk as unknown as { readAppSettings: () => unknown }, 'readAppSettings');
    await expectRefused(h, c, c.sdk.authRedirect(), 'APP_ID_MISSING');
    expect(read).not.toHaveBeenCalled();
    expect(h.settingsReads()).toBe(0);
    expect(sessionStorage.getItem(OIDC_SLOT)).toBeNull();
  });

  test('a sign-in treats the app as not using PKCE', async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client({ appId: undefined });
    h.reply(PATH.start, { challenge_id: 'challenge-a', expires_at: new Date(Date.now() + 60_000).toISOString() });
    await c.sdk.passwordlessSignIn(startPayload());
    expect(body(h.wire(PATH.start)[0])).not.toHaveProperty('code_challenge');
  });

  test('getAppSettings still reports a failed read through an Error with operation settings.app', async () => {
    const h = modeHarness(fault('http', 400, { error: { id: 'error.app.not_found', message: 'no app' } }));
    const c = h.client({ appId: undefined });
    const result = await drive(c.sdk.getAppSettings());
    expect(result.ok).toBe(false);
    expect(c.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation: 'settings.app' })]);
  });

  // The URL-token gate's no-app-id refusal is in url-token-mode-gate.test.ts.
});
