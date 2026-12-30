/**
 * Single sign-on: the login page of one connection, the redirect start, the settings block and the
 * public names (their types: sso-types.test.ts). A real Passflow over the stubbed transport, so only
 * the wire, the events and the navigations are read.
 */
import axios, { type AxiosAdapter, AxiosError } from 'axios';
import { describe, expect, onTestFinished, test, vi } from 'vitest';
import * as publicApi from '../../lib/index';
import {
  Passflow,
  type PassflowAuthOptions,
  type PassflowConfig,
  PassflowEndpointPaths,
  PassflowError,
  PassflowEvent,
  type PassflowSsoAuthPayload,
  SSO_CONNECTION_REQUIRED_ERROR_ID,
  SSO_CONNECTION_UNAVAILABLE_ERROR_ID,
  SSO_EMAIL_TAKEN_ERROR_ID,
  SSO_LOGIN_PAGE_NOT_FOUND_ERROR_ID,
} from '../../lib/index';
import {
  AGENT_TOOL,
  ANTI_BOT,
  apiError,
  BOT_FRIENDLY,
  fault,
  type Harness,
  HUMAN_BUILTIN,
  HUMAN_BYO,
  harness,
  header,
  NO_BOT_MODE,
  outcome,
  until,
  VECTOR_A_HEADER,
} from '../anti-bot/harness';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';

const LOGIN_PAGE = '/auth/sso/login-page';
const START = '/auth/sso/start';
const EXCHANGE = '/auth/pkce_exchange';
const FED_SLOT = 'passflow_federated_pkce';
const APP_ID = 'X-Passflow-ClientID';
const CALLBACK = 'https://app.example/callback?a=1&b=2';
const AUTH_URL = 'https://auth.example/auth/sso/continue/acme?appId=x&continue=a%2Fb%3D';
const PKCE_APP = { ...BOT_FRIENDLY, pkce_enabled: true };
const CONNECTION = { id: 'acme', name: 'Acme Okta', provider: 'okta' };

const device = expect.stringMatching(/\S/);
const minimal = { connection_id: 'acme', redirect_url: CALLBACK } as PassflowSsoAuthPayload;
const full = {
  connection_id: 'acme-42',
  login_hint: 'jane+sso@acme.example',
  redirect_url: CALLBACK,
  scopes: ['openid', 'qa:read'],
  create_tenant: true,
  invite_token: 'invite+A/B',
  parent_challenge_id: 'parent-7',
  state: 'state & value',
};

/** Lets work that must not happen show up before its absence is asserted. */
const settle = () => new Promise((done) => setTimeout(done, 25));

async function redirect(h: Harness, payload: PassflowSsoAuthPayload = minimal, options?: PassflowAuthOptions) {
  expect(h.sdk.ssoWithRedirect(payload, options)).toBeUndefined();
  await until(() => h.navigations.length > 0);
  await settle();
}

function ssoHarness(settings: object, auth_url: unknown = AUTH_URL) {
  const h = harness(settings);
  h.reply(START, { auth_url });
  return h;
}

/** The page the browser comes back to: a new SDK instance on the same storage. */
function land(h: Harness, search = '?code=authz-code&user_state=returned') {
  const current = new URL(`https://app.example/callback${search}`);
  h.sdk.dispose();
  h.platform.getCurrentUrl.mockReturnValue({
    href: current.href,
    origin: current.origin,
    pathname: current.pathname,
    search: current.search,
    hash: current.hash,
    hostname: current.hostname,
  });
  const sdk = new Passflow({
    ...TEST_CONFIG,
    parseQueryParams: true,
    refreshCoordination: 'none',
    platform: h.platform,
  } as PassflowConfig);
  onTestFinished(() => sdk.dispose());
  const events: Array<{ event: PassflowEvent; payload: unknown }> = [];
  sdk.subscribe({ onAuthChange: (event, payload) => events.push({ event, payload }) });
  return { sdk, of: (event: PassflowEvent) => events.filter((e) => e.event === event).map((e) => e.payload) };
}

async function s256(verifier: string) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return Buffer.from(digest).toString('base64url');
}

describe('ssoLoginPage', () => {
  test('TEST-1 REQ-3 sends GET with the encoded connection id as the only query parameter', async () => {
    // The shared recorder keeps the path only, so this client sits on a transport that keeps the address.
    const h = harness(BOT_FRIENDLY);
    h.reply(LOGIN_PAGE, { connection: CONNECTION });
    const inner = axios.defaults.adapter as AxiosAdapter;
    const addresses: string[] = [];
    axios.defaults.adapter = (request) => {
      addresses.push(axios.getUri(request));
      return inner(request);
    };
    const sdk = new Passflow({
      ...TEST_CONFIG,
      parseQueryParams: false,
      refreshCoordination: 'none',
      platform: h.platform,
    } as PassflowConfig);
    onTestFinished(() => sdk.dispose());

    const id = 'acme/eu 1+2&appId=other?#%é';
    await sdk.ssoLoginPage(id);

    const sent = addresses.map((address) => new URL(address)).filter((url) => url.pathname === LOGIN_PAGE);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.origin).toBe(TEST_CONFIG.url);
    expect(sent[0]?.hash).toBe('');
    expect([...(sent[0]?.searchParams ?? [])]).toEqual([['connection_id', id]]);
    expect(h.wire(LOGIN_PAGE)).toHaveLength(1);
    expect(h.wire(LOGIN_PAGE)[0]?.method).toBe('GET');
  });

  test('TEST-2 REQ-3 has the app id header and no anti-bot header on a human_only app', async () => {
    const h = harness(HUMAN_BUILTIN);
    h.reply(LOGIN_PAGE, { connection: CONNECTION });
    await h.sdk.ssoLoginPage('acme');
    const [request] = h.wire(LOGIN_PAGE);
    expect(header(request, APP_ID)).toBe(TEST_CONFIG.appId);
    expect(header(request, ANTI_BOT)).toBeUndefined();
    expect(h.challenges()).toEqual([]);
  });

  test.each([
    ['with a company', { company: 'Acme Corp', connection: CONNECTION }],
    ['without a company', { connection: CONNECTION }],
  ])('TEST-3 REQ-3 returns the answer %s unchanged', async (_name, answer) => {
    const h = harness(BOT_FRIENDLY);
    h.reply(LOGIN_PAGE, answer);
    const page = await h.sdk.ssoLoginPage('acme');
    expect(page).toEqual(answer);
    expect('company' in page).toBe('company' in answer);
    expect(h.of(PassflowEvent.Error)).toEqual([]);
    expect(h.navigations).toEqual([]);
  });

  test('TEST-4 REQ-3 rejects a 404 with its id and emits one Error', async () => {
    const h = harness(BOT_FRIENDLY);
    h.reply(LOGIN_PAGE, apiError('error.sso.login_page.not_found', 404));
    const error = await outcome(h.sdk.ssoLoginPage('gone'));
    expect(error).toBeInstanceOf(PassflowError);
    expect(error).toMatchObject({ id: 'error.sso.login_page.not_found', status: 404 });
    await settle();
    expect(h.of(PassflowEvent.Error)).toEqual([
      expect.objectContaining({ operation: 'sso.login-page', code: 'error.sso.login_page.not_found' }),
    ]);
  });
});

describe('ssoWithRedirect: the request', () => {
  test('TEST-5 REQ-4 a minimal payload sends exactly the defaults', async () => {
    const h = ssoHarness(BOT_FRIENDLY);
    await redirect(h, { connection_id: 'acme' } as PassflowSsoAuthPayload);
    expect(h.wire(START)).toHaveLength(1);
    const [request] = h.wire(START);
    expect(request?.data).toEqual({
      connection_id: 'acme',
      redirect_url: 'https://test-hostname.com',
      scopes: TEST_CONFIG.scopes,
      device,
    });
    expect(request).toMatchObject({ method: 'POST', withCredentials: true });
    expect(header(request, APP_ID)).toBe(TEST_CONFIG.appId);
  });

  test('TEST-6 REQ-4 a full payload sends exactly its fields when the app does not use PKCE', async () => {
    const h = ssoHarness(BOT_FRIENDLY);
    await redirect(h, full);
    expect(h.wire(START).map((r) => r.data)).toEqual([{ ...full, device }]);
  });

  test('TEST-7 REQ-4 a full payload also sends the created S256 challenge when the app uses PKCE', async () => {
    const h = ssoHarness(PKCE_APP);
    await redirect(h, full);
    expect(h.wire(START).map((r) => r.data)).toEqual([
      { ...full, device, code_challenge: expect.stringMatching(/^[\w-]{43}$/), code_challenge_method: 'S256' },
    ]);
  });

  test('TEST-8 REQ-4 announces the sign-in once, before the request', async () => {
    const h = ssoHarness(BOT_FRIENDLY);
    await redirect(h);
    expect(h.of(PassflowEvent.SignInStart)).toEqual([{ provider: 'sso' }]);
    const announced = h.timeline.indexOf(`event:${PassflowEvent.SignInStart}`);
    expect(announced).toBeGreaterThanOrEqual(0);
    expect(announced).toBeLessThan(h.timeline.indexOf(`request:${START}`));
    expect(h.of(PassflowEvent.Error)).toEqual([]);
  });

  test('TEST-9 REQ-4 carries the solved anti-bot proof on a human_only app', async () => {
    const h = ssoHarness(HUMAN_BUILTIN);
    await redirect(h);
    expect(header(h.wire(START)[0], ANTI_BOT)).toBe(VECTOR_A_HEADER);
    expect(h.challenges()).toHaveLength(1);
  });

  test('TEST-10 REQ-4 asks a token provider for operation sso.start without an identifier', async () => {
    const h = ssoHarness(HUMAN_BYO);
    const contexts: unknown[] = [];
    h.sdk.setAntiBotTokenProvider(async (context) => {
      contexts.push(context);
      return 'provider-proof';
    });
    await redirect(h, full);
    expect(contexts).toEqual([{ action: 'passflow_auth', operation: 'sso.start', provider: 'turnstile', siteKey: 'k' }]);
    expect(header(h.wire(START)[0], ANTI_BOT)).toBe('provider-proof');
  });

  test('TEST-11 REQ-4 sends no anti-bot header on a bot-friendly app', async () => {
    const h = ssoHarness(BOT_FRIENDLY);
    await redirect(h);
    expect(header(h.wire(START)[0], ANTI_BOT)).toBeUndefined();
    expect(h.challenges()).toEqual([]);
  });

  test.each([
    [{ agentTool: true }, '1'],
    [undefined, undefined],
  ] as const)('TEST-12 REQ-4 options %j give the agent-tool header %s', async (options, expected) => {
    const h = ssoHarness(BOT_FRIENDLY);
    await redirect(h, minimal, options);
    expect(header(h.wire(START)[0], AGENT_TOOL)).toBe(expected);
  });
});

describe('ssoWithRedirect: the navigation', () => {
  test.each([
    AUTH_URL,
    // Parsing and printing either of these addresses would change it.
    'https://AUTH.example?continue=a%2fb%3d',
    'http://auth.example:80/auth/sso/continue/acme?x=1',
  ])('TEST-13 REQ-4 goes once to exactly the answered address, which it never requests: %s', async (address) => {
    const fetchSpy = vi.fn(async () => new Response('{}'));
    vi.stubGlobal('fetch', fetchSpy);
    expect(new URL(address).host).not.toBe(new URL(TEST_CONFIG.url).host);
    const h = ssoHarness(PKCE_APP, address);
    await redirect(h);
    expect(h.navigations).toEqual([address]);
    expect(h.opened).toEqual([]);
    expect(h.requests.filter((r) => r.path === new URL(address).pathname)).toEqual([]);
    expect(h.wire(START)).toHaveLength(1);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  test.each([
    ['no bot mode', NO_BOT_MODE],
    ['no bot mode, PKCE', { ...NO_BOT_MODE, pkce_enabled: true }],
    ['bot_friendly', BOT_FRIENDLY],
    ['bot_friendly, PKCE', PKCE_APP],
    ['human_only', HUMAN_BUILTIN],
    ['human_only, PKCE', { ...HUMAN_BUILTIN, pkce_enabled: true }],
  ])('TEST-14 REQ-4 starts with one POST and never a GET: %s', async (_name, settings) => {
    const h = ssoHarness(settings);
    await redirect(h);
    expect(h.wire(START).map((r) => r.method)).toEqual(['POST']);
    expect(h.navigations).toEqual([AUTH_URL]);
  });
});

describe('ssoWithRedirect: PKCE and the landing', () => {
  test('TEST-15 REQ-4 the landing proves the challenge of the start and signs in with provider sso', async () => {
    const h = ssoHarness(PKCE_APP);
    const scopes = ['openid', 'qa:read'];
    await redirect(h, { ...minimal, scopes });
    const sent = h.wire(START)[0]?.data as { code_challenge: string };
    // The landing handles the session with the scopes that were asked for, not the SDK's.
    expect(JSON.parse(sessionStorage.getItem(FED_SLOT) ?? '{}')).toMatchObject({ scopes, provider: 'sso' });
    expect(h.wire(EXCHANGE)).toEqual([]);

    const returned = land(h);
    await until(() => returned.of(PassflowEvent.SignIn).length > 0);
    await settle();
    expect(h.wire(EXCHANGE)).toHaveLength(1);
    const exchange = h.wire(EXCHANGE)[0]?.data as { authz_code: string; verifier: string };
    expect(exchange.authz_code).toBe('authz-code');
    expect(await s256(exchange.verifier)).toBe(sent.code_challenge);
    expect(returned.of(PassflowEvent.SignIn)).toEqual([
      expect.objectContaining({ source: 'federated-landing', provider: 'sso' }),
    ]);
    expect(returned.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
    expect(sessionStorage.getItem(FED_SLOT)).toBeNull();
  });

  test('TEST-16 REQ-4 a failed exchange at the landing is reported as federated.redirect', async () => {
    const h = ssoHarness(PKCE_APP);
    await redirect(h);
    h.reply(EXCHANGE, apiError('error.pkce.invalid', 400));
    const returned = land(h);
    await until(() => returned.of(PassflowEvent.Error).length > 0);
    await settle();
    expect(returned.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation: 'federated.redirect' })]);
    expect(returned.of(PassflowEvent.SignIn)).toEqual([]);
  });

  test.each([
    ['PKCE', PKCE_APP],
    ['no PKCE', BOT_FRIENDLY],
  ])('a landing with an error sets passflow.error and leaves the earlier session as it was: %s', async (_name, settings) => {
    const h = ssoHarness(settings);
    h.sdk.setTokens({ ...VALID_TOKENS });
    await redirect(h);
    const earlier = h.sdk.getCachedTokens();
    expect(earlier).toMatchObject({ access_token: VALID_TOKENS.access_token, refresh_token: VALID_TOKENS.refresh_token });
    const sent = h.requests.length;

    const returned = land(h, `?error=${SSO_EMAIL_TAKEN_ERROR_ID}&message=Taken&connection_id=acme`);
    await settle();

    expect(returned.sdk.error?.message).toBe(SSO_EMAIL_TAKEN_ERROR_ID);
    expect(returned.of(PassflowEvent.Error)).toEqual([]);
    expect(returned.of(PassflowEvent.SignIn)).toEqual([]);
    expect(h.requests.slice(sent)).toEqual([]);
    // The new instance read them from the storage.
    expect(returned.sdk.getCachedTokens()).toEqual(earlier);
    // The page reads the message and the connection from the address itself.
    expect(h.platform.replaceUrl).not.toHaveBeenCalled();
  });

  test('TEST-17 REQ-4 without PKCE nothing is kept and an older verifier is dropped', async () => {
    const h = ssoHarness(BOT_FRIENDLY);
    const older = { verifier: 'v'.repeat(43), scopes: ['id'], expiresAt: Date.now() + 600_000 };
    sessionStorage.setItem(FED_SLOT, JSON.stringify(older));
    await redirect(h);
    expect(sessionStorage.getItem(FED_SLOT)).toBeNull();
  });
});

describe('ssoWithRedirect: failures', () => {
  type Reported = { operation?: string; code?: string; message?: string; originalError?: unknown };

  /** Runs a start that must fail: one Error event, no navigation, no kept verifier. */
  async function refused(answer: unknown): Promise<{ h: Harness; error: Reported }> {
    const h = harness(PKCE_APP);
    h.reply(START, answer);
    expect(h.sdk.ssoWithRedirect(minimal)).toBeUndefined();
    await until(() => h.of(PassflowEvent.Error).length > 0);
    await settle();
    const errors = h.of(PassflowEvent.Error) as Reported[];
    expect(errors).toHaveLength(1);
    expect(errors[0]?.operation).toBe('sso.redirect');
    expect(errors[0]?.message).toEqual(expect.stringMatching(/\S/));
    // The start had a verifier to keep, and was sent once.
    expect(h.wire(START).map((r) => r.data)).toEqual([expect.objectContaining({ code_challenge: expect.any(String) })]);
    expect(h.navigations).toEqual([]);
    expect(h.opened).toEqual([]);
    expect(sessionStorage.getItem(FED_SLOT)).toBeNull();
    return { h, error: errors[0] as Reported };
  }

  test.each([
    ['error.sso.unavailable', 400],
    ['error.auth.flow.connection.required', 403],
  ])('TEST-18 REQ-4 reports %s (%i) with the message of the server', async (id, status) => {
    const message = 'This sign-in is not available. Ask your administrator.';
    const body = { error: { id, message, status, location: '/auth', time: '2026-11-21T00:00:00Z' } };
    const { error } = await refused(fault(status, body));
    expect(error).toMatchObject({ code: id, message });
    expect(error.originalError).toBeInstanceOf(PassflowError);
    expect(error.originalError).toMatchObject({ id, status });
  });

  test('TEST-19 REQ-4 reports a 429 as the raw axios error, without a retry', async () => {
    const data = { error: { id: 'error.api.rate_limited', status: 429, message: 'slow down' } };
    const { h, error } = await refused(fault(429, data, { 'retry-after': '17' }));
    expect(h.wire(START)).toHaveLength(1);
    expect(error.code).toBeUndefined();
    expect(axios.isAxiosError(error.originalError)).toBe(true);
    expect(error.originalError).toMatchObject({ response: { status: 429, data, headers: { 'retry-after': '17' } } });
  });

  test('TEST-20 REQ-4 reports a network failure as error.service.unavailable', async () => {
    const { error } = await refused(() => {
      throw new AxiosError('Network Error', AxiosError.ERR_NETWORK);
    });
    expect(error.code).toBe('error.service.unavailable');
    expect(error.originalError).toBeInstanceOf(PassflowError);
  });

  test.each([
    ['javascript:alert(1)'],
    ['data:text/html,x'],
    ['ftp://auth.example/continue'],
    ['not an address'],
    [''],
    [undefined],
  ])('TEST-21 REQ-4 refuses an auth_url that is not http or https: %j', async (auth_url) => {
    const { error } = await refused({ auth_url });
    expect(error.code).toBeUndefined();
    expect(error.originalError).toBeInstanceOf(Error);
    expect(error.message).toBe('The SSO start returned an address that is not http or https');
  });

  test('TEST-22 REQ-4 reports a failure to create the PKCE pair, without a request', async () => {
    const h = ssoHarness(PKCE_APP);
    vi.spyOn(crypto.subtle, 'digest').mockRejectedValueOnce(new Error('S256 unavailable'));
    expect(h.sdk.ssoWithRedirect(minimal)).toBeUndefined();
    await until(() => h.of(PassflowEvent.Error).length > 0);
    await settle();
    expect(h.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation: 'sso.redirect' })]);
    expect(h.wire(START)).toEqual([]);
    expect(h.navigations).toEqual([]);
    expect(sessionStorage.getItem(FED_SLOT)).toBeNull();
  });

  test('TEST-30 REQ-4 a refused start leaves the verifier of an older sign-in as it was', async () => {
    const h = harness(PKCE_APP);
    h.reply(START, apiError('error.sso.unavailable', 400));
    const older = JSON.stringify({ verifier: 'v'.repeat(43), scopes: ['id'], expiresAt: Date.now() + 600_000 });
    sessionStorage.setItem(FED_SLOT, older);
    h.sdk.ssoWithRedirect(minimal);
    await until(() => h.of(PassflowEvent.Error).length > 0);
    await settle();
    expect(sessionStorage.getItem(FED_SLOT)).toBe(older);
  });

  test('TEST-23 REQ-4 throws without an app id, after SignInStart: no request, no navigation, no kept verifier', async () => {
    const h = harness(PKCE_APP, { config: { appId: undefined } });
    h.reply(START, { auth_url: AUTH_URL });
    h.clear();
    expect(() => h.sdk.ssoWithRedirect(minimal)).toThrow('AppId is required for SSO');
    expect(h.of(PassflowEvent.SignInStart)).toEqual([{ provider: 'sso' }]);
    await settle();
    expect(h.requests).toEqual([]);
    expect(h.navigations).toEqual([]);
    expect(sessionStorage.getItem(FED_SLOT)).toBeNull();
  });
});

test.each([
  ['SSO', 'SSO sign-in failed', (h: Harness) => h.sdk.ssoWithRedirect(minimal)],
  [
    'social',
    'Federated sign-in failed',
    (h: Harness) => h.sdk.federatedAuthWithRedirect({ provider: 'google', redirect_url: CALLBACK }),
  ],
])('a %s landing whose answer set no cookies says "%s"', async (_name, message, start) => {
  const h = ssoHarness(PKCE_APP);
  h.reply(EXCHANGE, { token_delivery: 'cookie', cookies: [] });
  start(h);
  await until(() => h.navigations.length > 0);
  const returned = land(h);
  await until(() => returned.of(PassflowEvent.Error).length > 0);
  expect(returned.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ message })]);
});

test.each([
  ['SSO', 'SSO sign-in failed', (h: Harness) => h.sdk.ssoWithRedirect(minimal)],
  [
    'social',
    'Federated sign-in failed',
    (h: Harness) => h.sdk.federatedAuthWithRedirect({ provider: 'google', redirect_url: CALLBACK }),
  ],
])('a %s start that fails with something other than an Error says "%s"', async (_name, message, start) => {
  const h = harness(PKCE_APP, {
    platform: {
      navigateTo: vi.fn(() => {
        throw 'no Error';
      }),
    },
  });
  h.reply(START, { auth_url: AUTH_URL });
  start(h);
  await until(() => h.of(PassflowEvent.Error).length > 0);
  expect(h.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ message, originalError: 'no Error' })]);
});

test('a social start without an app id keeps its text', () => {
  const h = harness(PKCE_APP, { config: { appId: undefined } });
  expect(() => h.sdk.federatedAuthWithRedirect({ provider: 'google', redirect_url: CALLBACK })).toThrow(
    'AppId is required for federated auth',
  );
});

describe('AppSettings.sso', () => {
  test.each([
    ['optional SSO', { enabled: true, only: false, connections: [CONNECTION] }],
    ['only SSO', { enabled: true, only: true, connections: [CONNECTION] }],
    ['SSO off', { enabled: false, only: false, connections: [] }],
  ])('TEST-24 REQ-2 returns the block unchanged: %s', async (_name, sso) => {
    const settings = await harness({ ...NO_BOT_MODE, sso }).sdk.getAppSettings();
    expect(settings.sso).toEqual(sso);
  });

  test('TEST-25 REQ-2 has no block when the server sends none', async () => {
    const settings = await harness(NO_BOT_MODE).sdk.getAppSettings();
    expect('sso' in settings).toBe(false);
  });
});

describe('public names', () => {
  test('TEST-26 REQ-3 REQ-4 the error ids have the values the server sends', () => {
    expect(SSO_LOGIN_PAGE_NOT_FOUND_ERROR_ID).toBe('error.sso.login_page.not_found');
    expect(SSO_CONNECTION_UNAVAILABLE_ERROR_ID).toBe('error.sso.unavailable');
    expect(SSO_CONNECTION_REQUIRED_ERROR_ID).toBe('error.auth.flow.connection.required');
    expect(SSO_EMAIL_TAKEN_ERROR_ID).toBe('error.sso.email.taken');
  });

  test('TEST-27 REQ-1 the enterprise methods, constants and paths are gone', () => {
    const h = harness(NO_BOT_MODE);
    for (const name of ['enterpriseResolve', 'enterpriseStart', 'createEnterpriseAuthUrl']) {
      expect(name in Passflow.prototype, name).toBe(false);
      expect(name in h.sdk, name).toBe(false);
    }
    expect(Object.keys(publicApi).filter((name) => /enterprise/i.test(name))).toEqual([]);
    expect(Object.values(PassflowEndpointPaths).filter((path) => String(path).includes('/enterprise/'))).toEqual([]);
  });
});
