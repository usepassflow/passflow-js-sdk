// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { type Passflow, PassflowEvent, passkeyFactor, TokenDeliveryMode, TokenType } from '../../lib';
import {
  APP,
  cookie,
  empty,
  expectCookie,
  HOST,
  JOIN,
  jwt,
  LOGOUT,
  ME,
  ok,
  PASSWORD,
  pair,
  REFRESH,
  STATUS,
  USER,
  world,
} from './wire';

test.each([
  { layout: 'single_host', page: HOST + '/account', host: HOST },
  { layout: 'sub_zone', page: 'https://app.zone.example.test/account', host: 'https://auth.zone.example.test' },
  { layout: 'parent_domain', page: 'https://app.example.test/account', host: HOST },
])('REQ-1 $layout uses the same session request policy', async ({ page, host }) => {
  const h = world({ page, host });
  const t = h.open();
  await h.signIn(t);

  await expect(t.sdk.restoreSession()).resolves.toBe(true);

  const [request] = h.wire(ME);
  expect(request?.url.origin).toBe(host);
  expectCookie(request);
  expect(t.sdk.isAuthenticated()).toBe(true);
});

test('REQ-1 cookie mode does not leak to a second app on the same origin', async () => {
  const h = world();
  const a = h.open();
  await h.signIn(a);
  const b = h.open({ appId: 'json-app' });
  const tokens = pair('json-app');
  h.reply('/auth/login', ok({ ...tokens, token_delivery: 'json_body' }));
  await b.sdk.signIn(PASSWORD);

  await b.sdk.getTwoFactorStatus();

  const request = h.wire(STATUS).at(-1);
  expect(request?.headers.get('Authorization')).toBe(`Bearer ${tokens.access_token}`);
  expect(request?.headers.has('X-Passflow-CSRF')).toBe(false);
  h.reply(LOGOUT, empty());
  await a.sdk.logOut();
  expect(a.sdk.isAuthenticated()).toBe(false);
  expect(a.sdk.getDeliveryMode()).not.toBe(TokenDeliveryMode.Cookie);
  expect(b.sdk.getToken(TokenType.access_token)).toBe(tokens.access_token);
});

test('REQ-1 app settings alone do not install cookie transport for a JSON sign-in answer', async () => {
  const h = world({ settings: ok({ id: APP, pkce_enabled: false, token_delivery: 'cookie' }) });
  const t = h.open();
  const tokens = pair();
  h.reply('/auth/login', ok({ ...tokens, token_delivery: 'json_body' }));

  await expect(t.sdk.getAppSettings()).resolves.toMatchObject({ token_delivery: 'cookie' });
  await t.sdk.signIn(PASSWORD);
  await t.sdk.getTwoFactorStatus();

  const [sent] = h.wire(STATUS);
  expect(sent?.headers.get('Authorization')).toBe(`Bearer ${tokens.access_token}`);
  expect(sent?.headers.has('X-Passflow-CSRF')).toBe(false);
  expect(sent?.credentials).not.toBe('include');
});

const reads: Array<{ name: string; path: string; data: unknown; run(sdk: Passflow): Promise<unknown> }> = [
  { name: 'user check', path: ME, data: USER, run: (sdk) => sdk.restoreSession() },
  { name: 'sessions', path: '/user/sessions', data: { sessions: [] }, run: (sdk) => sdk.listSessions() },
  {
    name: 'tenant read',
    path: '/user/tenant/qa-tenant',
    data: { id: 'qa-tenant', name: 'QA tenant' },
    run: (sdk) => sdk.tenant.getTenantDetails('qa-tenant'),
  },
  {
    name: 'tenant invitations',
    path: '/user/tenant/qa-tenant/invitations',
    data: { invitations: [], total: 0 },
    run: (sdk) => sdk.getInvitations({ tenantID: 'qa-tenant' }),
  },
  {
    name: 'bank lock',
    path: '/user/bank-lock/tenants/qa-tenant/requests',
    data: { requests: [], total: 0 },
    run: (sdk) => sdk.bankLock.listRequests('qa-tenant'),
  },
  {
    name: 'device list',
    path: '/v2/user/2fa/trusted-devices',
    data: { devices: [] },
    run: (sdk) => sdk.getTrustedDevices(),
  },
];

test.each(reads)('REQ-2 $name sends credentials and CSRF, not a Bearer token', async ({ path, data, run }) => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.reply(path, ok(data));

  await run(t.sdk);

  expect(h.wire(path).at(-1)?.method).toBe('GET');
  expectCookie(h.wire(path).at(-1));
});

test('REQ-2 refresh and sign-out use cookie authentication on the auth host', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.reply(REFRESH, ok(cookie()));
  h.reply(LOGOUT, empty());

  await t.sdk.refreshToken();
  await t.sdk.logOut();

  for (const path of [REFRESH, LOGOUT]) {
    expect(h.wire(path)).toHaveLength(1);
    const [sent] = h.wire(path);
    expect(sent).toMatchObject({ method: 'POST' });
    expect(sent?.url.origin).toBe(HOST);
    expectCookie(sent);
  }
});

test('REQ-2 step-up start is a cookie-authenticated API call', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  const path = '/auth/upgrade/start';
  h.reply(
    path,
    ok({
      challenge_id: 'step-up',
      method: 'passkey',
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      webauthn: { challenge: 'fixture' },
    }),
  );
  const disable = t.sdk.upgrade.enable({
    factors: [passkeyFactor],
    prompt: async (request) => {
      request.onFactorSelected('passkey');
      return { type: 'submit', factor: 'passkey' };
    },
  });
  h.reply(REFRESH, ok(cookie(jwt({ acr: '2' }))));
  try {
    await expect(t.sdk.upgrade({ acrValues: '2' })).resolves.toMatchObject({ status: 'elevated' });
    expect(h.wire(path)).toHaveLength(1);
    expectCookie(h.wire(path)[0]);
  } finally {
    disable();
  }
});

test('REQ-11 joining an invitation keeps the cookie session', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.reply(JOIN, () => {
    h.jar.delete('access');
    return ok(cookie(undefined, { cookies: ['access'], tenant_id: 'qa-tenant' }));
  });
  t.events.length = 0;

  await t.sdk.joinInvitation('qa-invitation');

  expectCookie(h.wire(JOIN)[0]);
  expect(t.sdk.isAuthenticated()).toBe(true);
  expect(t.of(PassflowEvent.SignOut)).toEqual([]);
  expect(await t.sdk.restoreSession()).toBe(true);
});
