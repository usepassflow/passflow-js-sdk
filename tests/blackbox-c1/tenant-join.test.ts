import { expect, test } from 'vitest';
import { drive } from '../helpers/oidc-harness';
import { body, harness, PATH } from '../helpers/pkce-harness';
import { accessJwt, sessionJwt } from './claims-fixture';

const invite = 'invite-c1';
const joinPath = '/user/tenant/join';
const originalTenant = { id: 'original', name: 'Original', roles: ['owner'], groups: [] };
const joinedTenant = { id: 'joined', name: 'Joined', roles: ['member'], groups: [] };
const signInScopes = ['openid', 'offline', 'tenant:all', 'profile'];
const beforeJoin = {
  access_token: accessJwt({ scope: signInScopes.join(' ') }),
  id_token: sessionJwt({ tenants: [originalTenant] }),
  refresh_token: sessionJwt({ jti: 'existing-refresh-c1', type: 'refresh' }),
  scopes: signInScopes,
};
const joinedAccess = accessJwt({ jti: 'joined-access-c1', scope: 'tenant:joined' });
const joinedId = sessionJwt({ tenants: [joinedTenant] });

async function readPersisted(h: ReturnType<typeof harness>) {
  // A second instance uses the same backing storage but has a separate in-memory cache.
  const result = await drive(h.client().sdk.getTokens());
  if (!result.ok) throw result.error;
  return result.value;
}

test.each([
  { name: 'without PKCE', pkce: false },
  { name: 'with PKCE', pkce: true },
])('REQ-8 (R8): join $name keeps the stored session and returns no refresh token', async ({ pkce }) => {
  const h = harness({ pkce });
  h.sdk.setTokens({ ...beforeJoin, scopes: [...signInScopes] });
  const answer = { access_token: joinedAccess, id_token: joinedId };
  if (pkce) {
    h.reply(joinPath, { code: 'join-code-c1' });
    h.reply(PATH.exchange, answer);
  } else {
    h.reply(joinPath, answer);
  }
  const joinScopes = ['openid', 'tenant:joined'];

  const result = await drive(h.sdk.joinInvitation(invite, joinScopes));

  if (!result.ok) throw result.error;
  expect(result.value).toMatchObject(answer);
  expect(result.value).not.toHaveProperty('refresh_token');
  expect(h.wire(joinPath).map((request) => body(request).scopes)).toEqual([joinScopes]);
  const expectedSession = { ...beforeJoin, ...answer };
  expect(h.sdk.getCachedTokens()).toMatchObject(expectedSession);
  expect(await readPersisted(h)).toMatchObject(expectedSession);
  expect(h.sdk.getMembership()?.raw).toEqual([joinedTenant]);
});

test('REQ-8 (R8): omitting join scopes sends the stored grant, not the instance defaults', async () => {
  const h = harness({ pkce: false, config: { scopes: ['openid', 'email'] } });
  const grant = ['offline', 'tenant:original'];
  h.sdk.setTokens({
    access_token: accessJwt({ scope: grant.join(' ') }),
    refresh_token: beforeJoin.refresh_token,
    scopes: grant,
  });
  h.reply(joinPath, { access_token: joinedAccess });

  const result = await drive(h.sdk.joinInvitation(invite));

  if (!result.ok) throw result.error;
  expect(result.value.access_token).toBe(joinedAccess);
  expect(result.value).not.toHaveProperty('refresh_token');
  expect(h.wire(joinPath).map((request) => body(request).scopes)).toEqual([grant]);
  expect(await readPersisted(h)).toMatchObject({
    access_token: joinedAccess,
    refresh_token: beforeJoin.refresh_token,
    scopes: grant,
  });
});

test('REQ-8 (R8): a join without openid keeps the earlier ID token and membership', async () => {
  const h = harness({ pkce: false });
  h.sdk.setTokens({ ...beforeJoin, scopes: [...signInScopes] });
  h.reply(joinPath, { access_token: joinedAccess });

  const result = await drive(h.sdk.joinInvitation(invite, ['tenant:joined']));

  if (!result.ok) throw result.error;
  expect(result.value.access_token).toBe(joinedAccess);
  expect(result.value).not.toHaveProperty('id_token');
  expect(result.value).not.toHaveProperty('refresh_token');
  const expectedSession = { ...beforeJoin, access_token: joinedAccess };
  expect(h.sdk.getCachedTokens()).toMatchObject(expectedSession);
  expect(await readPersisted(h)).toMatchObject(expectedSession);
  expect(h.sdk.getMembership()?.raw).toEqual([originalTenant]);
});
