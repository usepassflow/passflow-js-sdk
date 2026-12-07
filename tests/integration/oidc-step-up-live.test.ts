/**
 * A step-up redirect against a running Passflow server: `authRedirect({ acrValues: '2', maxAge: 600 })`
 * on a PKCE app reaches the server's step-up at the hosted login.
 *
 * Opt-in: set INTEGRATION_TEST_PASSFLOW_URL to the server's URL (its `general.host`, where the hosted
 * login is served), and INTEGRATION_TEST_MANAGEMENT_KEY when it differs from `test-management-key`.
 *
 * The test plays the hosted login page itself: it follows `/oidc/authorize` to the login URL, then
 * sends the password sign-in and the session exchange the page would send, with the hosted login's
 * Origin and the hosted session cookie carried by hand.
 *
 * - With `acr_values=2`, a password sign-in (level 1) does not complete the request: the server starts
 *   the hosted session and asks again, and the session exchange answers 403 `upgrade_required` with
 *   `acr_values: "2"`, the step-up the hosted login then runs.
 * - Without it (control), the same sign-in answers the app's redirect URL with `code` and `state`.
 */
import { describe, expect, test } from 'vitest';
import { Passflow } from '../../lib/passflow';
import { createMockPlatform } from '../helpers/mock-platform';

const url = process.env.INTEGRATION_TEST_PASSFLOW_URL?.replace(/\/+$/, '');
const managementKey = process.env.INTEGRATION_TEST_MANAGEMENT_KEY ?? 'test-management-key';
const REDIRECT = 'https://app.example.test/auth/landing';
const SCOPES = ['id', 'offline', 'email', 'openid'];

async function management(path: string, body: unknown): Promise<any> {
  const response = await fetch(`${url}/management${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Passflow-Key': managementKey },
    body: JSON.stringify(body),
  });
  expect(response.status, `management ${path}`).toBe(200);
  return response.json();
}

/** A password sign-in SPA (public client, PKCE on, which the server requires of an SPA). */
async function createApp(name: string): Promise<string> {
  // XHR sends the jsdom document's origin; tests/setup.ts mocks window.location to another one.
  const origins = [...new Set([window.location.origin, new URL(document.URL).origin, new URL(url as string).origin])];
  const app = await management('/apps/', {
    name: `${name}-${Date.now()}`,
    type: 'spa',
    active: true,
    offline: true,
    registration_allowed: true,
    pkce_enabled: true,
    redirect_urls: [REDIRECT, window.location.origin],
    origins,
    auth_strategies: [{ type: 'internal', strategy: { identity: 'email', challenge: 'password', transport: 'none' } }],
  });
  return app.id;
}

/** A user with a password, signed up through its own app. */
async function passwordUser(): Promise<{ email: string; password: string }> {
  const appId = await createApp('sdk-step-up-signup');
  const email = `step-up-${Date.now()}@example.com`;
  const password = `Aa1!${crypto.randomUUID()}`;
  const passflow = new Passflow({
    url,
    appId,
    keyStoragePrefix: `step-up-signup-${Date.now()}`,
    parseQueryParams: false,
    refreshCoordination: 'none',
    scopes: SCOPES,
  });
  await passflow.signUp({ user: { email, password } });
  passflow.dispose();
  return { email, password };
}

/** Runs `authRedirect(options)` on the PKCE app and returns the URL it navigated to. */
async function redirectUrl(appId: string, options: Parameters<Passflow['authRedirect']>[0]): Promise<URL> {
  const platform = createMockPlatform({ storage: window.localStorage });
  const passflow = new Passflow({
    url,
    appId,
    keyStoragePrefix: `step-up-${Date.now()}`,
    parseQueryParams: false,
    refreshCoordination: 'none',
    scopes: SCOPES,
    platform,
  });
  try {
    await passflow.authRedirect(options);
    expect(platform.navigateTo).toHaveBeenCalledTimes(1);
    return new URL(String(platform.navigateTo.mock.calls[0]?.[0]));
  } finally {
    passflow.dispose();
  }
}

/** Follows the authorize URL one hop: the server hands the request to the hosted login. */
async function parentOf(authorize: URL, appId: string): Promise<string> {
  const response = await fetch(authorize.href, { redirect: 'manual' });
  expect([302, 303]).toContain(response.status);
  const location = new URL(response.headers.get('location') ?? '', url);
  expect(location.origin).toBe(new URL(url as string).origin);
  expect(location.pathname.replace(/\/+$/, '')).toBe('/web');
  expect(location.searchParams.get('appid')).toBe(appId);
  const parent = location.searchParams.get('parent_challenge_id');
  expect(parent).toBeTruthy();
  return parent as string;
}

/** A request as the hosted login page sends it: its Origin, the app id, and the cookies it holds. */
function hosted(appId: string, cookies: string[] = []): Record<string, string> {
  return {
    'Content-Type': 'application/json',
    Origin: new URL(url as string).origin,
    'X-Passflow-Clientid': appId,
    ...(cookies.length > 0 ? { Cookie: cookies.join('; ') } : {}),
  };
}

/** The name=value pairs of a response's Set-Cookie headers. */
const cookiesOf = (response: Response): string[] =>
  response.headers
    .getSetCookie()
    .map((line) => (line.split(';')[0] ?? '').trim())
    .filter((pair) => !pair.endsWith('='));

async function signIn(appId: string, user: { email: string; password: string }, parent: string) {
  const response = await fetch(`${url}/auth/login`, {
    method: 'POST',
    headers: hosted(appId),
    body: JSON.stringify({ email: user.email, password: user.password, scopes: SCOPES, parent_challenge_id: parent }),
  });
  const body = await response.json();
  return { response, body };
}

describe.skipIf(!url)('step-up redirect against a live server', () => {
  test('acr_values=2 reaches the server step-up: the sign-in is asked again, the exchange answers upgrade_required', async () => {
    const user = await passwordUser();
    const appId = await createApp('sdk-step-up-pkce');

    const authorize = await redirectUrl(appId, { acrValues: '2', maxAge: 600, redirectUrl: REDIRECT });
    expect(authorize.href.startsWith(`${url}/oidc/authorize?`)).toBe(true);
    expect(authorize.searchParams.get('acr_values')).toBe('2');
    expect(authorize.searchParams.get('max_age')).toBe('600');
    expect(authorize.searchParams.get('client_id')).toBe(appId);
    expect(authorize.searchParams.get('redirect_uri')).toBe(REDIRECT);
    expect(authorize.searchParams.get('code_challenge_method')).toBe('S256');

    const parent = await parentOf(authorize, appId);

    // A level-1 password sign-in falls short of acr 2: no code; the hosted session starts and the
    // login is asked again.
    const login = await signIn(appId, user, parent);
    expect(login.response.status, JSON.stringify(login.body)).toBe(200);
    expect(typeof login.body.redirect_url).toBe('string');
    const again = new URL(login.body.redirect_url, url);
    expect(again.searchParams.has('code')).toBe(false);
    expect(again.searchParams.get('parent_challenge_id')).toBe(parent);
    const cookies = cookiesOf(login.response);
    expect(cookies.length, 'the hosted session cookie').toBeGreaterThan(0);

    // The hosted login's exchange with that session: the server's step-up.
    const exchange = await fetch(`${url}/auth/session/exchange`, {
      method: 'POST',
      headers: hosted(appId, cookies),
      body: JSON.stringify({ parent_challenge_id: parent }),
    });
    const refused = await exchange.json();
    expect(exchange.status, JSON.stringify(refused)).toBe(403);
    expect(refused).toMatchObject({ error: 'upgrade_required', acr_values: '2' });
    expect(Array.isArray(refused.available_factors)).toBe(true);
    expect(exchange.headers.get('www-authenticate') ?? '').toContain('acr_values="2"');
  }, 60_000);

  test('control: without acrValues the same sign-in answers the redirect URL with code and state', async () => {
    const user = await passwordUser();
    const appId = await createApp('sdk-step-up-control');

    const authorize = await redirectUrl(appId, { redirectUrl: REDIRECT });
    expect(authorize.searchParams.has('acr_values')).toBe(false);
    expect(authorize.searchParams.has('max_age')).toBe(false);
    const state = authorize.searchParams.get('state');

    const parent = await parentOf(authorize, appId);
    const login = await signIn(appId, user, parent);
    expect(login.response.status, JSON.stringify(login.body)).toBe(200);
    const landing = new URL(login.body.redirect_url);
    expect(landing.origin + landing.pathname).toBe(REDIRECT);
    expect(landing.searchParams.get('code')).toBeTruthy();
    expect(landing.searchParams.get('state')).toBe(state);
  }, 60_000);
});
