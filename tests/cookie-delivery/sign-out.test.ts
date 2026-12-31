// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowEvent, TokenDeliveryMode, TokenType } from '../../lib';
import { StorageManager } from '../../lib/storage';
import {
  DISCOVERY_PATH,
  discoveryBody,
  generateSigningKey,
  issuedTokens,
  JWKS_PATH,
  jwksBody,
  tokenParams,
} from '../helpers/signed-tokens';
import {
  APP,
  cookie,
  DENIED,
  deferred,
  empty,
  expectCookie,
  fault,
  HOST,
  INVALID,
  jwt,
  LOGOUT,
  network,
  observe,
  ok,
  PAGE,
  REFRESH,
  SESSION,
  STATUS,
  USER,
  until,
  world,
} from './wire';

const RETURN = 'https://app.example.test/bye';
const SAML = 'https://identity.example.test/saml/logout?SAMLRequest=fixture';

test('REQ-8 empty 204 clears the local session and returns {} without navigation', async () => {
  const h = world();
  const t = h.open();
  const id = await h.signIn(t);
  h.reply(LOGOUT, empty());

  await expect(t.sdk.logOut({ postLogoutRedirectUri: RETURN })).resolves.toEqual({});

  expect(h.wire(LOGOUT)).toHaveLength(1);
  expect(h.wire(LOGOUT)[0]).toMatchObject({ method: 'POST', body: { post_logout_redirect_uri: RETURN } });
  expect(h.wire(LOGOUT)[0]?.url.origin).toBe(HOST);
  expectCookie(h.wire(LOGOUT)[0]);
  expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(false);
  expect(await t.sdk.getTokens()).toBeUndefined();
  expect([...h.storage.items.values()].join(' ')).not.toContain(id);
  expect(h.jar.size).toBe(0);
  expect(t.navigations).toEqual([]);
});

test.each([undefined, false, true])('REQ-8 SAML navigation requires explicit true (%s)', async (followSamlLogout) => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.reply(LOGOUT, ok({ saml_logout_url: SAML }));

  await expect(t.sdk.logOut({ followSamlLogout })).resolves.toEqual({ samlLogoutUrl: SAML });

  expect(t.navigations).toEqual(followSamlLogout ? [SAML] : []);
  expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(false);
  expect(h.jar.size).toBe(0);
});

test.each([
  { name: '500', answer: fault(500) },
  { name: 'network', answer: network },
  { name: 'origin 403', answer: fault(403, DENIED), id: DENIED },
])('REQ-8 $name rejects and retains state; a repeat contacts the server', async ({ answer, id }) => {
  const h = world();
  const t = h.open();
  const initial = await h.signIn(t);
  h.reply(LOGOUT, answer);
  const first = t.sdk.logOut();

  if (id) await expect(first).rejects.toMatchObject({ id, status: 403 });
  else await expect(first).rejects.toBeDefined();

  expect(t.of(PassflowEvent.Error)).toHaveLength(1);
  expect(t.of(PassflowEvent.SignOut)).toEqual([]);
  expect(t.sdk.isAuthenticated()).toBe(true);
  expect(await t.sdk.getTokens()).toMatchObject({ id_token: initial });
  expect([...h.storage.items.values()].join(' ')).toContain(initial);
  expect(h.jar.has('access')).toBe(true);

  if (id) {
    await expect(t.sdk.logOut()).rejects.toMatchObject({ id, status: 403 });
    expect(t.of(PassflowEvent.Error)).toHaveLength(2);
    expect(t.of(PassflowEvent.SignOut)).toEqual([]);
  } else {
    h.reply(LOGOUT, empty());
    await expect(t.sdk.logOut()).resolves.toEqual({});
    expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  }
  // A request that got no answer is also sent once more by itself, in a way that outlives the page.
  expect(h.wire(LOGOUT).filter((request) => !request.keepalive)).toHaveLength(2);
  expect(h.wire(LOGOUT).filter((request) => request.keepalive)).toHaveLength(answer === network ? 1 : 0);
});

test('REQ-8 a failed sign-out still cancels refresh waiters; the next call refreshes again', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  const old = deferred<ReturnType<typeof ok>>();
  h.queue(REFRESH, () => old.promise);
  h.reply(REFRESH, ok(cookie(jwt({ jti: 'fresh-after-logout-failure' }))));
  h.queue(STATUS, fault(401, INVALID));
  h.reply(LOGOUT, fault(500));

  const pending = observe(t.sdk.getTwoFactorStatus());
  await until(() => h.wire(REFRESH).length === 1, 'an API call waits on the old refresh');
  const logout = observe(t.sdk.logOut());
  await h.advance(5_000);
  await until(() => logout.state !== 'pending', 'logout finishes after waiting for the held refresh');
  expect(logout.state).toBe('rejected');
  expect(logout.error).toMatchObject({ status: 500 });
  await until(() => pending.state === 'rejected', 'logout cancels the waiter even though its request failed');

  old.resolve(ok(cookie(jwt({ jti: 'old-in-flight' }))));
  await h.advance();
  expect(h.wire(STATUS)).toHaveLength(1);
  expect(t.of(PassflowEvent.SignOut)).toEqual([]);
  h.queue(STATUS, fault(401, INVALID), ok({ enabled: true }));
  await expect(t.sdk.getTwoFactorStatus()).resolves.toMatchObject({ enabled: true });
  expect(h.wire(REFRESH)).toHaveLength(2);
});

test('REQ-8 revoking the current session clears locally without a second request', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  const endpoint = '/user/sessions/' + SESSION;
  h.reply(endpoint, empty());
  h.requests.length = 0;

  await t.sdk.revokeSession(SESSION);

  expect(h.requests.map((r) => [r.method, r.url.pathname])).toEqual([['DELETE', endpoint]]);
  expectCookie(h.wire(endpoint)[0]);
  expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(false);
  expect(await t.sdk.getTokens()).toBeUndefined();
  expect(h.jar.size).toBe(0);
});

test('REQ-8 reset leaves cookies which a later logOut does not clear', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.reply(LOGOUT, empty());
  h.reply('/user/logout', empty());
  h.requests.length = 0;

  t.sdk.reset();

  expect(h.requests).toEqual([]);
  expect(await t.sdk.getTokens()).toBeUndefined();
  expect(t.sdk.isAuthenticated()).toBe(false);
  await t.sdk.logOut();
  expect(h.wire(LOGOUT)).toEqual([]);
  expect(h.jar.has('access')).toBe(true);
  expect(h.jar.has('refresh')).toBe(true);
});

test.each([false, true])('REQ-3 REQ-8 hosted issuer path is used unless replaced (%s)', async (replace) => {
  const issuer = 'https://issuer.example.test/legacy';
  const key = await generateSigningKey();
  const h = world();
  h.reply(DISCOVERY_PATH, ok(discoveryBody(issuer)));
  h.reply(JWKS_PATH, ok(jwksBody(key)));
  h.reply(issuer + JWKS_PATH, ok(jwksBody(key)));
  h.reply('/user/logout', ok({ status: 'ok' }));
  h.reply(LOGOUT, empty());
  let t = h.open();
  const tokens = await issuedTokens(key, { aud: [APP], iss: issuer, sub: USER.id, sid: SESSION });
  t.land(PAGE + '#' + tokenParams(tokens));
  t.sdk.handleTokensRedirect();
  await until(() => t.of(PassflowEvent.SignIn).length === 1, 'the verified hosted landing completes');
  if (replace) {
    await h.signIn(t, jwt({ jti: 'replacement-cookie' }));
  } else {
    // A legacy hosted record survives beside the cookie session on reload.
    t.close();
    const storage = new StorageManager({ storage: h.storage.view('legacy'), appId: APP });
    for (const type of [TokenType.access_token, TokenType.refresh_token, TokenType.id_token]) storage.deleteToken(type);
    storage.setDeliveryMode(TokenDeliveryMode.Cookie);
    storage.setIdToken(tokens.id_token);
    h.jar.add('access').add('refresh');
    t = h.open();
    await h.advance(500);
    expect(t.sdk.getDeliveryMode()).toBe(TokenDeliveryMode.Cookie);
  }

  await t.sdk.logOut();

  expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  expect(h.wire(LOGOUT)).toHaveLength(1);
  if (replace) {
    expect(t.navigations).toEqual([]);
  } else {
    expect(t.navigations).toHaveLength(1);
    const destination = new URL(t.navigations[0]!);
    expect(destination.origin + destination.pathname).toBe(issuer + '/oidc/end_session');
    expect(destination.searchParams.get('id_token_hint')).toBe(tokens.id_token);
  }
});

test('REQ-8 JSON hosted logout without an ID token still navigates to the configured host', async () => {
  const key = await generateSigningKey();
  const h = world({
    settings: ok({ id: APP, pkce_enabled: true, public_client: true, type: 'spa' }),
  });
  h.reply(DISCOVERY_PATH, ok(discoveryBody()));
  h.reply(JWKS_PATH, ok(jwksBody(key)));
  h.reply('/user/logout', ok({ status: 'ok' }));
  const { access_token, refresh_token } = await issuedTokens(key, { aud: [APP] });
  h.reply('/oidc/token', ok({ access_token, refresh_token, token_type: 'Bearer', scope: 'email offline' }));
  const t = h.open({ scopes: ['email', 'offline'] });

  await t.sdk.authRedirect({ redirectUrl: PAGE, scopes: ['email', 'offline'] });
  expect(t.navigations).toHaveLength(1);
  const start = new URL(t.navigations[0]!);
  const state = start.searchParams.get('state');
  expect(state).toBeTruthy();
  // A record that asked for no openid, as an older SDK version wrote it.
  const { nonce: _nonce, ...record } = JSON.parse(sessionStorage.getItem('passflow_oidc_pkce')!);
  sessionStorage.setItem('passflow_oidc_pkce', JSON.stringify({ ...record, scopes: ['email', 'offline'] }));
  t.land(PAGE + '?' + new URLSearchParams({ code: 'legacy-hosted-code', state: state! }));
  expect(t.sdk.completeFederatedLanding()).toBe(true);
  await until(() => t.of(PassflowEvent.SignIn).length === 1, 'the legacy hosted code signs in without an ID token');
  expect(t.sdk.getToken(TokenType.id_token)).toBeUndefined();
  t.navigations.length = 0;

  await t.sdk.logOut();

  expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(false);
  expect(t.navigations).toHaveLength(1);
  const destination = new URL(t.navigations[0]!);
  expect(destination.origin + destination.pathname).toBe(HOST + '/oidc/end_session');
  expect(destination.searchParams.has('id_token_hint')).toBe(false);
});
