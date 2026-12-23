import { expect, test, vi } from 'vitest';
import { PassflowError, PassflowEvent } from '../../lib';
import { VALID_TOKENS } from '../helpers/fixtures';
import { OIDC_CODE, OIDC_SLOT, type OidcSlot, stubTokenEndpoint } from '../helpers/oidc-harness';
import { fedPayload } from '../helpers/pkce-harness';
import { ACCOUNT, APP, CREDENTIALS, expectHeaders, HOSTED, hosted, INFO, LOGIN, UNSUPPORTED } from './harness';
import { LANDING, PAGE, prepareLanding } from './sign-in-paths';

test('REQ-3 ignores preexisting app tokens on reads and requests', async () => {
  const h = hosted();
  const { sdk: ordinary } = h.client({ hostedSession: false });
  ordinary.setTokens({ ...VALID_TOKENS });
  expect(await ordinary.getTokens()).toMatchObject({ access_token: VALID_TOKENS.access_token });
  const storageReads: string[] = [];
  const getItem = h.platform.storage.getItem;
  vi.spyOn(h.platform.storage, 'getItem').mockImplementation((key) => {
    storageReads.push(key);
    return getItem.call(h.platform.storage, key);
  });
  const { sdk } = h.client();
  h.reply(ACCOUNT, { enabled: false });
  await sdk.hostedSession!.refresh();
  await sdk.getTwoFactorStatus();
  expect(sdk.getCachedTokens()).toBeUndefined();
  expect(sdk.getParsedTokens()).toBeUndefined();
  await expect(sdk.getTokens()).resolves.toBeUndefined();
  await expect(sdk.getTokens(true)).resolves.toBeUndefined();
  await expect(sdk.getTokensWithRefresh()).resolves.toBeUndefined();
  expect(h.paths()).toEqual([INFO, ACCOUNT]);
  expectHeaders(h.wire(ACCOUNT)[0]!.headers);
  expect(storageReads.filter((key) => /^(access|refresh|id_token|tokens_scopes)(:|$)|^passflow_id_token/.test(key))).toEqual(
    [],
  );
});

test.each(['?', '#'])('REQ-3 ignores app tokens in the URL after %s', async (delimiter) => {
  const h = hosted();
  h.land(
    PAGE +
      delimiter +
      new URLSearchParams({
        access_token: VALID_TOKENS.access_token!,
        refresh_token: VALID_TOKENS.refresh_token!,
        id_token: VALID_TOKENS.id_token!,
      }).toString(),
  );
  const { sdk, events } = h.client({ parseQueryParams: true });
  expect(sdk.handleTokensRedirect()).toBeUndefined();
  await vi.advanceTimersByTimeAsync(0);
  expect(await sdk.getTokens()).toBeUndefined();
  expect(sdk.isAuthenticated()).toBe(false);
  expect(events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
  expect(h.requests).toEqual([]);
});

test.each([
  ['setTokens', (h: ReturnType<typeof hosted>) => h.sdk.setTokens(VALID_TOKENS)],
  ['reset', (h: ReturnType<typeof hosted>) => h.sdk.reset()],
  ['federatedAuthWithPopup', (h: ReturnType<typeof hosted>) => h.sdk.federatedAuthWithPopup(fedPayload())],
] as const)('REQ-3 %s throws locally', (_name, call) => {
  const h = hosted();
  expect(() => call(h)).toThrow(PassflowError);
  expect(() => call(h)).toThrow(expect.objectContaining({ id: UNSUPPORTED }));
  expect(h.requests).toEqual([]);
  expect(h.opened).toEqual([]);
  expect(h.navigations).toEqual([]);
});

test.each([
  ['refreshToken', (h: ReturnType<typeof hosted>) => h.sdk.refreshToken()],
  ['authRedirect', (h: ReturnType<typeof hosted>) => h.sdk.authRedirect()],
  ['createTenant with tokens', (h: ReturnType<typeof hosted>) => h.sdk.createTenant('fixture', true)],
] as const)('REQ-3 %s rejects locally', async (_name, call) => {
  const h = hosted();
  const result = call(h);
  await expect(result).rejects.toBeInstanceOf(PassflowError);
  await expect(result).rejects.toMatchObject({ id: UNSUPPORTED });
  expect(h.requests).toEqual([]);
  expect(h.navigations).toEqual([]);
});

test('REQ-3 sign-in does not call the application session callbacks', async () => {
  const h = hosted();
  const calls: string[] = [];
  await h.sdk.session({
    createSession: async () => {
      calls.push('create');
    },
    expiredSession: async () => {
      calls.push('expire');
    },
  });
  calls.length = 0;
  h.requests.length = 0;
  h.reply(LOGIN, HOSTED);
  await h.sdk.signIn(CREDENTIALS);
  expect(calls).toEqual([]);
  expect(h.paths()).toEqual([LOGIN, INFO]);
});

test('REQ-3 an old OIDC verifier cannot redeem a landing for app tokens', async () => {
  const h = hosted();
  const slot: OidcSlot = {
    verifier: 'qa'.repeat(24),
    state: 'old-state',
    clientId: APP,
    redirectUri: PAGE,
    expiresAt: Date.now() + 60_000,
    scopes: ['openid'],
  };
  sessionStorage.setItem(OIDC_SLOT, JSON.stringify(slot));
  const wire = stubTokenEndpoint(() => {
    throw new Error('Unexpected token endpoint request');
  });
  h.land(PAGE + '?code=' + OIDC_CODE + '&state=' + slot.state);
  const { sdk } = h.client({ parseQueryParams: true });
  sdk.completeFederatedLanding();
  await vi.advanceTimersByTimeAsync(0);
  expect(wire.calls).toHaveLength(0);
  expect(h.requests).toEqual([]);
  expect(await sdk.getTokens()).toBeUndefined();
});

test('REQ-17 logOut rejects without sending a request or changing a signed-in state', async () => {
  const h = hosted();
  const before = await h.session.refresh();
  const events = h.events.slice();
  await expect(h.sdk.logOut()).rejects.toMatchObject({ id: UNSUPPORTED });
  expect(h.paths()).toEqual([INFO]);
  expect(h.session.state).toEqual(before);
  expect(h.events).toEqual(events);
});

test('REQ-3 a landing never reads an access token from the URL', async () => {
  const h = hosted({ pkce: true });
  await prepareLanding(h);
  h.land(LANDING + '&access_token=query-token#access_token=fragment-token');
  const get = vi.spyOn(URLSearchParams.prototype, 'get');
  expect(h.sdk.completeFederatedLanding()).toBe(true);
  expect(get.mock.calls.map(([name]) => name)).not.toContain('access_token');
});
