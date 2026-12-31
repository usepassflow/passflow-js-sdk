// @vitest-environment jsdom
/** The stored scopes belong to the stored tokens: a sign-in that brings no access token leaves them alone. */
import { expect, test } from 'vitest';
import { APP, LOGIN, ok, PASSWORD, pair, world } from '../cookie-delivery/wire';

const FIRST = ['id', 'offline', 'openid'];
const SECOND = ['openid', 'email'];
const JOIN = '/user/tenant/join';

async function start() {
  const h = world();
  const t = h.open({ scopes: FIRST });
  h.reply(LOGIN, ok(pair()));
  await t.sdk.signIn({ ...PASSWORD, scopes: FIRST });
  expect(t.sdk.isAuthenticated()).toBe(true);
  return { h, t };
}

test('a sign-in answered with only a redirect keeps the scopes of the session that is stored', async () => {
  const { h, t } = await start();
  h.reply(LOGIN, ok({ redirect_url: 'https://relying-party.example.test/callback?code=1' }));
  await t.sdk.signIn({ ...PASSWORD, scopes: SECOND });

  expect(h.storage.items.get('tokens_scopes')).toBe(FIRST.join(','));
  h.reply(JOIN, ok({ access_token: pair(APP).access_token }));
  await t.sdk.joinInvitation('invitation');
  expect(h.wire(JOIN)[0]?.body).toMatchObject({ scopes: FIRST });
});

test('a sign-in with an access token stores its own scopes', async () => {
  const { h, t } = await start();
  h.reply(LOGIN, ok({ ...pair(), scopes: undefined }));
  await t.sdk.signIn({ ...PASSWORD, scopes: SECOND });
  expect(h.storage.items.get('tokens_scopes')).toBe(SECOND.join(','));
});
