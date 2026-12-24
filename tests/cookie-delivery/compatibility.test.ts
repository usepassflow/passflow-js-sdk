// @vitest-environment jsdom
import { expect, expectTypeOf, test } from 'vitest';
import {
  type AppSettings,
  type OidcErrorCode,
  type PassflowAuthorizationResponse,
  PassflowEvent,
  type RefreshErrorInfo,
  TokenType,
} from '../../lib';
import { APP, CSRF, DENIED, fault, HOST, jwt, LOGIN, LOGOUT, ok, PASSWORD, pair, REFRESH, STATUS, USER, world } from './wire';

test.each([
  { mode: 'json_body', device: 'web' },
  { mode: 'mobile', device: 'ios' },
] as const)('REQ-13 $mode keeps its session and refresh Bearers', async ({ mode, device }) => {
  const h = world();
  const t = h.open({}, device);
  const initial = pair();
  h.reply(LOGIN, ok({ ...initial, token_delivery: mode }));
  await t.sdk.signIn(PASSWORD);
  h.reply(REFRESH, ok({ ...initial, id_token: jwt({ jti: 'compatibility-refresh' }), token_delivery: mode }));

  await t.sdk.getTwoFactorStatus();
  await t.sdk.refreshToken();

  for (const [path, token] of [
    [STATUS, initial.access_token],
    [REFRESH, initial.refresh_token],
  ] as const) {
    const [sent] = h.wire(path);
    expect(sent?.headers.get('Authorization')).toBe(`Bearer ${token}`);
    expect(sent?.headers.has(CSRF)).toBe(false);
    expect(sent?.credentials).not.toBe('include');
  }
});

test('REQ-13 JSON reset completion sends credentials and keeps its own Bearer', async () => {
  const h = world();
  const t = h.open();
  const reset = '/auth/password/change';
  const tokens = pair();
  h.reply(reset, ok({ ...tokens, token_delivery: 'json_body' }));

  await t.sdk.resetPassword('new-password', undefined, 'reset-credential');

  const [sent] = h.wire(reset);
  expect(sent?.credentials).toBe('include');
  expect(sent?.headers.get('Authorization')).toBe('Bearer reset-credential');
  expect(t.sdk.getToken(TokenType.access_token)).toBe(tokens.access_token);
});

test('REQ-13 JSON relative withAuth uses base href and honors the allowlist', async () => {
  const h = world();
  const t = h.open();
  t.sdk.setTokens(pair());
  h.base.href = 'https://other.example.test/api/';
  const target = h.base.href + 'orders';
  h.reply(target, ok({ orders: [] }));

  await t.sdk.withAuth(h.fetch)('orders');

  expect(h.wire(target)).toHaveLength(1);
  expect(h.wire(target)[0]?.headers.has('Authorization')).toBe(false);
});

const BFF = {
  enabled: true,
  callbackUrl: '/bff/callback',
  statusUrl: '/bff/status',
  refreshUrl: '/bff/refresh',
  logoutUrl: '/bff/logout',
};

test('REQ-1 REQ-13 tokenExchange still forwards, refreshes, and logs out on the BFF only', async () => {
  const h = world();
  h.reply(LOGIN, ok(pair()));
  h.reply(BFF.statusUrl, ok({ authenticated: true, sub: USER.id }));
  h.reply(BFF.callbackUrl, ok({ status: 'ok' }));
  const next = jwt({ jti: 'bff-refreshed' });
  h.reply(BFF.refreshUrl, ok({ token_delivery: 'cookie', id_token: next, csrf_token: 'bff-csrf' }));
  h.reply(BFF.logoutUrl, ok({ status: 'ok' }));
  const t = h.open({ tokenExchange: BFF });
  await t.sdk.signIn(PASSWORD);

  await t.sdk.refreshToken();
  expect(t.sdk.getCachedTokens()).toMatchObject({ id_token: next });
  await t.sdk.logOut();

  for (const path of [BFF.callbackUrl, BFF.refreshUrl, BFF.logoutUrl]) {
    expect(h.wire(path)).toHaveLength(1);
    expect(h.wire(path)[0]).toMatchObject({ method: 'POST', credentials: 'include' });
  }
  expect(h.wire(BFF.callbackUrl)[0]?.body).toMatchObject({
    access_token: expect.any(String),
    refresh_token: expect.any(String),
  });
  expect(h.wire(REFRESH)).toEqual([]);
  expect(h.wire(LOGOUT)).toEqual([]);
});

test.each(['json', 'bff'])('REQ-5 REQ-13 origin refusals still count as strikes in %s mode', async (mode) => {
  const h = world();
  h.reply(LOGIN, ok(pair()));
  h.reply(BFF.callbackUrl, ok({}));
  h.reply(BFF.statusUrl, ok({ authenticated: true, sub: USER.id }));
  const t = h.open({ refreshStrikes: 1, ...(mode === 'bff' ? { tokenExchange: BFF } : {}) });
  await t.sdk.signIn(PASSWORD);
  const path = mode === 'bff' ? BFF.refreshUrl : REFRESH;
  h.reply(path, fault(403, DENIED));

  await expect(t.sdk.refreshToken()).rejects.toBeDefined();

  expect(h.wire(path)).toHaveLength(1);
  expect(t.of(PassflowEvent.SessionExpired)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(false);
});

test('REQ-1 REQ-13 hostedSession still establishes and reads the hosted session without app tokens', async () => {
  const h = world({ page: HOST + '/web' });
  const t = h.open({ hostedSession: true });
  h.reply(LOGIN, ok({ hosted_session: true }));
  const info = '/auth/session/info';
  h.reply(
    info,
    ok({
      sub: USER.id,
      app_id: APP,
      acr: '1',
      amr: ['pwd'],
      methods: ['totp'],
      auth_time: Math.floor(Date.now() / 1000),
      expires_at: Math.floor(Date.now() / 1000) + 900,
    }),
  );

  await t.sdk.signIn(PASSWORD);
  await t.sdk.getTwoFactorStatus();

  expect(h.wire(info)).toHaveLength(1);
  expect(h.wire(info)[0]).toMatchObject({ method: 'POST', credentials: 'include' });
  expect(h.wire(STATUS)[0]?.headers.get(CSRF)).toBe('1');
  expect(t.of(PassflowEvent.SignIn)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(true);
  expect(await t.sdk.getTokens()).toBeUndefined();
  expect(h.wire(REFRESH)).toEqual([]);
});

test('REQ-12 public declarations accept cookie settings, expiry, hosted refusal, and setup classification', () => {
  expectTypeOf<AppSettings['token_delivery']>().toEqualTypeOf<'cookie' | 'json_body' | undefined>();
  expectTypeOf<PassflowAuthorizationResponse['expires_in']>().toEqualTypeOf<number | undefined>();
  expectTypeOf<Extract<OidcErrorCode, 'COOKIE_DELIVERY_NOT_SUPPORTED'>>().toEqualTypeOf<'COOKIE_DELIVERY_NOT_SUPPORTED'>();
  expectTypeOf<Extract<RefreshErrorInfo['classification'], 'setup'>>().toEqualTypeOf<'setup'>();
});
