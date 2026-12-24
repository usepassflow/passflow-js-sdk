// @vitest-environment jsdom
import axios from 'axios';
import { expect, test } from 'vitest';
import { PassflowError } from '../../lib';
import { fault, INVALID, jwt, LOGIN, LOGOUT, ok, REFRESH, STATUS, world } from './wire';

const BACKEND = 'https://backend.example.test';
const ORDERS = BACKEND + '/orders';
const surfaces = ['withAuth', 'attachAuth', 'createClient'] as const;
type World = ReturnType<typeof world>;
type Tab = ReturnType<World['open']>;

function backendCall(h: World, tab: Tab, surface: (typeof surfaces)[number], url = ORDERS, headers?: Record<string, string>) {
  const options = { origins: [BACKEND] };
  if (surface === 'withAuth') return tab.sdk.withAuth(h.fetch, options)(url, { headers });
  if (surface === 'createClient') return tab.sdk.createClient({}, options).get(url, { headers });
  const client = axios.create();
  tab.sdk.attachAuth(client, options);
  return client.get(url, { headers });
}

const signInOther = (h: World, tab: Tab) => h.signIn(tab, jwt({ sub: 'other-user', sid: 'other-session' }));

test('a tab that ended because another user signed in sends no signed-in call until it signs in again', async () => {
  const h = world({ coordinated: true });
  const a = h.open();
  await h.signIn(a);
  const b = h.open();
  await h.advance(500);
  await h.signIn(b, jwt({ sub: 'other-user', sid: 'other-session' }));
  await h.advance();
  const sent = h.requests.length;

  const refusal = a.sdk.getTwoFactorStatus();

  await expect(refusal).rejects.toBeInstanceOf(PassflowError);
  await expect(refusal).rejects.toMatchObject({ id: INVALID, status: 401 });
  expect(h.requests).toHaveLength(sent);
  await expect(b.sdk.getTwoFactorStatus()).resolves.toMatchObject({ enabled: false });

  await h.signIn(a);
  await expect(a.sdk.getTwoFactorStatus()).resolves.toMatchObject({ enabled: false });
  expect(h.wire(LOGIN)).toHaveLength(3);
});

test('a tab whose own session ended sends no signed-in call, and its logOut() still reaches the server', async () => {
  const h = world();
  const a = h.open();
  await h.signIn(a);
  h.reply(REFRESH, fault(401, INVALID));
  await expect(a.sdk.refreshToken()).rejects.toBeDefined();
  expect(a.sdk.isAuthenticated()).toBe(false);

  await expect(a.sdk.getTwoFactorStatus()).rejects.toMatchObject({ id: INVALID, status: 401 });
  expect(h.wire(STATUS)).toEqual([]);

  h.reply(LOGOUT, ok({}));
  await a.sdk.logOut();
  expect(h.wire(LOGOUT)).toHaveLength(1);
});

test.each(surfaces)(
  '%s refuses in a tab that ended because another user signed in, until a new sign-in there',
  async (surface) => {
    const h = world({ coordinated: true });
    h.reply('/orders', ok({ orders: [] }));
    const a = h.open();
    await h.signIn(a);
    const b = h.open();
    await h.advance(500);
    await signInOther(h, b);
    await h.advance();
    const sent = h.requests.length;

    const refusal = backendCall(h, a, surface);

    await expect(refusal).rejects.toBeInstanceOf(PassflowError);
    await expect(refusal).rejects.toMatchObject({ id: INVALID, status: 401 });
    await expect(backendCall(h, a, surface, '/orders')).rejects.toMatchObject({ id: INVALID });
    expect(h.requests).toHaveLength(sent);

    await backendCall(h, a, surface, ORDERS, { Authorization: 'Bearer caller-owned' });
    await backendCall(h, a, surface, 'https://unlisted.example.test/orders');
    expect(h.requests).toHaveLength(sent + 2);
    await backendCall(h, b, surface);
    await h.signIn(a);
    await backendCall(h, a, surface);
    expect(h.wire(ORDERS)).toHaveLength(3);
  },
);

test.each(surfaces)('%s refuses after the session ended on a refresh', async (surface) => {
  const h = world();
  const a = h.open();
  await h.signIn(a);
  h.reply(REFRESH, fault(401, INVALID));
  await expect(a.sdk.refreshToken()).rejects.toBeDefined();

  await expect(backendCall(h, a, surface)).rejects.toMatchObject({ id: INVALID, status: 401 });
  expect(h.wire(ORDERS)).toEqual([]);
});

test.each(surfaces)('%s still sends public calls after logOut(), but not once another user signed in', async (surface) => {
  const h = world({ coordinated: true });
  h.reply(LOGOUT, ok({}));
  h.reply('/orders', ok({ orders: [] }));
  const a = h.open();
  await h.signIn(a);
  const signedOut = a.sdk.logOut();
  await h.advance();
  await signedOut;

  await backendCall(h, a, surface);
  expect(h.wire(ORDERS)).toHaveLength(1);
  expect(h.wire(ORDERS)[0]?.headers.has('X-Passflow-CSRF')).toBe(false);

  await signInOther(h, h.open());
  await h.advance();
  await expect(backendCall(h, a, surface)).rejects.toMatchObject({ id: INVALID, status: 401 });
  expect(h.wire(ORDERS)).toHaveLength(1);
});
