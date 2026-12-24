// @vitest-environment jsdom
import { createHash } from 'node:crypto';
import { expect, test } from 'vitest';
import { PassflowEvent, Providers } from '../../lib';
import { tokenParams } from '../helpers/signed-tokens';
import { APP, cookie, EXCHANGE, HOST, jwt, ok, PAGE, pair, SCOPES, USER, until, world } from './wire';

const CODE = 'qa-code';
const payload = { provider: Providers.google, redirect_url: PAGE };

test.each([
  { surface: 'popup', complete: true },
  { surface: 'redirect', complete: true },
  { surface: 'popup', complete: false },
  { surface: 'redirect', complete: false },
])('REQ-3 REQ-9 $surface PKCE exchanges on the auth host (complete: $complete)', async ({ surface, complete }) => {
  const h = world({ pkce: true });
  const t = h.open();
  const id = jwt();
  h.reply(EXCHANGE, ok(cookie(id, complete ? {} : { cookies: [] })));

  if (surface === 'popup') {
    t.popup({ callbackSearch: '?code=' + CODE + '&user_state=provider-state', callbackHash: '' });
    t.sdk.federatedAuthWithPopup(payload);
    await until(() => t.popups.length === 1, 'the popup opens');
  } else {
    t.sdk.federatedAuthWithRedirect(payload);
    await until(() => t.navigations.length === 1, 'the page leaves for the provider');
    t.land(PAGE + '?code=' + CODE + '&user_state=provider-state&appid=' + APP);
    expect(t.sdk.completeFederatedLanding()).toBe(true);
  }
  const event = complete ? PassflowEvent.SignIn : PassflowEvent.Error;
  await until(() => t.of(event).length === 1, 'the exchange reports its outcome');
  await h.advance();

  const start = new URL((surface === 'popup' ? t.popups : t.navigations)[0]!);
  expect(start.origin).toBe(HOST);
  expect(start.pathname).toBe('/auth/federated/start/google');
  expect(start.searchParams.get('code_challenge_method')).toBe('S256');
  expect(h.wire(EXCHANGE)).toHaveLength(1);
  const [exchange] = h.wire(EXCHANGE);
  expect(exchange?.url.origin).toBe(HOST);
  expect(exchange?.credentials).toBe('include');
  expect(exchange?.headers.has('Authorization')).toBe(false);
  expect(exchange?.body).toMatchObject({ authz_code: CODE, verifier: expect.any(String) });
  const { verifier } = exchange!.body as { verifier: string };
  expect(start.searchParams.get('code_challenge')).toBe(createHash('sha256').update(verifier).digest('base64url'));
  expect(t.of(event)).toHaveLength(1);
  expect(t.of(PassflowEvent.SignIn)).toHaveLength(complete ? 1 : 0);
  expect(t.sdk.isAuthenticated()).toBe(complete);
  if (complete) expect(await t.sdk.getTokens()).toMatchObject({ id_token: id });
  else expect(await t.sdk.getTokens()).toBeUndefined();
});

test('REQ-3 an approved emailed link does not sign in on an empty cookie exchange', async () => {
  const h = world({ pkce: true });
  const t = h.open();
  h.reply(
    '/auth/passwordless/start',
    ok({
      challenge_id: 'email-link',
      match_code: '7291',
      expires_at: new Date(Date.now() + 60_000).toISOString(),
    }),
  );
  h.reply('/auth/passwordless/status', ok({ status: 'approved', code: CODE }));
  h.reply(EXCHANGE, ok(cookie(jwt(), { cookies: [] })));
  const step = await t.sdk.passwordlessSignIn({
    email: USER.email,
    challenge_type: 'magic_link',
    redirect_url: PAGE,
    scopes: SCOPES,
  });

  await expect(t.sdk.waitForPasswordlessSignIn(step.challenge_id)).rejects.toBeDefined();

  expect(h.wire(EXCHANGE)).toHaveLength(1);
  expect(t.of(PassflowEvent.SignIn)).toEqual([]);
  expect(t.sdk.isAuthenticated()).toBe(false);
});

test('REQ-9 a cookie app refuses URL tokens even when PKCE is disabled', async () => {
  const h = world({ settings: ok({ id: APP, pkce_enabled: false, token_delivery: 'cookie' }) });
  const t = h.open();
  const tokens = pair();
  t.land(PAGE + '#' + tokenParams(tokens));

  t.sdk.handleTokensRedirect();
  await until(() => t.of(PassflowEvent.Error).length > 0, 'URL token refusal is reported');

  expect(t.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ code: 'TOKENS_IN_URL_NOT_ALLOWED' })]);
  expect(t.of(PassflowEvent.SignIn)).toEqual([]);
  expect(t.sdk.isAuthenticated()).toBe(false);
  expect([...h.storage.items.values()].join(' ')).not.toContain(tokens.access_token);
});

test('REQ-9 enterprise start and its address builder still address the named connection', async () => {
  const settings = ok({ id: APP, pkce_enabled: true, token_delivery: 'cookie', bot_mode: 'bot_friendly' });
  const h = world({ settings });
  const t = h.open();
  const connection = { connection_id: 'company-saml', redirect_url: PAGE, scopes: SCOPES };
  const endpoint = '/auth/enterprise/start';
  const authUrl = 'https://identity.example.test/saml/authorize';
  h.reply(endpoint, ok({ auth_url: authUrl }));

  const built = new URL(t.sdk.createEnterpriseAuthUrl(connection));
  await expect(t.sdk.enterpriseStart(connection)).resolves.toMatchObject({ auth_url: authUrl });

  expect(built.origin).toBe(HOST);
  expect(built.pathname).toBe(endpoint);
  expect(built.searchParams.get('connection_id')).toBe(connection.connection_id);
  expect(h.wire(endpoint)).toHaveLength(1);
  expect(h.wire(endpoint)[0]).toMatchObject({
    method: 'POST',
    body: { connection_id: 'company-saml', redirect_url: PAGE },
  });
});
