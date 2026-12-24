// @vitest-environment jsdom
import axios from 'axios';
import { expect, test } from 'vitest';
import { totpFactor } from '../../lib';
import {
  BLOCKED,
  CSRF,
  cookie,
  expectCookie,
  fault,
  INVALID,
  jwt,
  ME,
  network,
  observe,
  ok,
  PAGE,
  REFRESH,
  until,
  world,
} from './wire';

const PAGE_ORIGIN = new URL(PAGE).origin;
const BACKEND = 'https://backend.example.test';
const URL_FOR_ORDER = BACKEND + '/orders';
const surfaces = ['withAuth', 'attachAuth', 'createClient'] as const;

test.each(surfaces)('REQ-2 REQ-7 %s matches exact origins and preserves overrides', async (surface) => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  const origins = [BACKEND];
  const request = async (url: string, headers?: Record<string, string>) => {
    if (surface === 'withAuth') return t.sdk.withAuth(h.fetch, { origins })(url, { headers });
    if (surface === 'createClient') return t.sdk.createClient({}, { origins }).get(url, { headers });
    const client = axios.create();
    const detach = t.sdk.attachAuth(client, { origins });
    try {
      return await client.get(url, { headers });
    } finally {
      detach();
    }
  };
  h.reply('/orders', ok({ orders: [] }));

  await request(PAGE_ORIGIN + '/orders');
  await request(URL_FOR_ORDER, { [CSRF]: 'caller-consent' });
  await request(BACKEND + ':8443/orders', { 'X-Caller': 'keep-me' });
  await request('https://backend.example.test.other.test/orders');
  await request(URL_FOR_ORDER, { Authorization: 'Bearer caller-owned' });

  const [same, listed, differentPort, differentHost, own] = h.wire('/orders');
  expect(h.wire('/orders')).toHaveLength(5);
  expectCookie(same);
  expectCookie(listed, 'caller-consent');
  for (const entry of [differentPort, differentHost, own]) {
    expect(entry?.credentials).toBe(surface === 'withAuth' ? 'same-origin' : undefined);
    expect(entry?.headers.has(CSRF)).toBe(false);
  }
  expect(differentPort?.headers.get('X-Caller')).toBe('keep-me');
  expect(own?.headers.get('Authorization')).toBe('Bearer caller-owned');
});

test('REQ-7 resolves a relative fetch against base href and preserves explicit credentials', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.base.href = BACKEND + '/api/v2/';
  const target = BACKEND + '/api/v2/orders';
  h.reply(target, ok({ orders: [] }));
  const send = t.sdk.withAuth(h.fetch, { origins: [BACKEND] });

  await send('orders');
  await send('orders', { credentials: 'omit' });
  await send('orders', { credentials: 'same-origin' });
  await send(new Request(target, { credentials: 'omit' }));
  await t.sdk.withAuth(h.fetch)('orders');

  const [defaulted, omitted, same, request, unlisted] = h.wire(target);
  expect(h.wire(target)).toHaveLength(5);
  expectCookie(defaulted);
  expect([omitted?.credentials, same?.credentials, request?.credentials]).toEqual(['omit', 'same-origin', 'omit']);
  expect(unlisted?.headers.has(CSRF)).toBe(false);
  expect(unlisted?.credentials).toBe('same-origin');
});

test('REQ-7 refresh precedes the backend call when less than 30 seconds remain', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.reply(REFRESH, ok(cookie(jwt({ jti: 'early-refresh' }))));
  h.reply(URL_FOR_ORDER, ok({ orders: [] }));
  const send = t.sdk.withAuth(h.fetch, { origins: [BACKEND] });

  await h.advance(870_000);
  await send(URL_FOR_ORDER);
  expect(h.wire(REFRESH)).toEqual([]);
  await h.advance(1_000);
  h.requests.length = 0;

  await send(URL_FOR_ORDER);

  expect(h.requests.map((request) => request.url.pathname)).toEqual([REFRESH, '/orders']);
  expectCookie(h.wire(URL_FOR_ORDER).at(-1));
});

test.each([network, fault(503), fault(403, 'error.api.origin.not.allowed')])(
  'REQ-7 a $status refresh failure sends a cookie request without waiting for retry',
  async (answer) => {
    const h = world();
    const t = h.open();
    await h.signIn(t);
    await h.advance(871_000);
    h.reply(REFRESH, answer);
    h.reply(URL_FOR_ORDER, ok({ orders: [] }));

    const result = observe(t.sdk.withAuth(h.fetch, { origins: [BACKEND] })(URL_FOR_ORDER));
    await until(() => result.state !== 'pending', 'backend request settles without advancing the retry clock');

    expect(result.value?.status).toBe(200);
    expect(h.wire(REFRESH)).toHaveLength(1);
    expectCookie(h.wire(URL_FOR_ORDER)[0]);
    expect(t.sdk.isAuthenticated()).toBe(true);
  },
);

test('REQ-7 a refresh that ends the session refuses the backend request', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  await h.advance(871_000);
  h.reply(REFRESH, fault(401, INVALID));
  h.requests.length = 0;

  await expect(t.sdk.withAuth(h.fetch, { origins: [BACKEND] })(URL_FOR_ORDER)).rejects.toMatchObject({
    id: INVALID,
    status: 401,
  });

  expect(t.sdk.isAuthenticated()).toBe(false);
  expect(h.requests.map((request) => request.url.pathname)).toEqual([REFRESH]);
});

test('REQ-7 a failed page check sends the caller request unchanged', async () => {
  const h = world();
  const first = h.open();
  await h.signIn(first);
  first.close();
  h.reply(ME, network);
  const t = h.open();
  await h.advance(500);
  expect(t.sdk.isAuthenticated()).toBe(false);
  h.reply(REFRESH, network);
  h.reply(URL_FOR_ORDER, ok({ orders: [] }));
  h.requests.length = 0;

  await t.sdk.withAuth(h.fetch, { origins: [BACKEND] })(URL_FOR_ORDER, { headers: { 'X-Caller': 'unchanged' } });

  expect(t.sdk.isAuthenticated()).toBe(false);
  expect(h.requests.map((request) => request.url.pathname)).toEqual([REFRESH, '/orders']);
  const [request] = h.wire(URL_FOR_ORDER);
  expect(request?.credentials).toBe('same-origin');
  expect(request?.headers.get('X-Caller')).toBe('unchanged');
  expect(request?.headers.has(CSRF)).toBe(false);
  expect(request?.headers.has('Authorization')).toBe(false);
});

test('REQ-7 a blocked refresh can delay a backend request only until successor timeout', async () => {
  const h = world({ coordinated: true });
  const t = h.open();
  await h.signIn(t);
  await h.advance(871_000);
  h.reply(REFRESH, fault(400, BLOCKED));
  h.reply(URL_FOR_ORDER, ok({ orders: [] }));

  const result = observe(t.sdk.withAuth(h.fetch, { origins: [BACKEND] })(URL_FOR_ORDER));
  await h.advance();
  await until(() => h.wire(REFRESH).length === 1, 'blocked refresh reached HTTP');
  await h.advance(19_999);
  expect(result.state).toBe('pending');
  expect(h.wire(URL_FOR_ORDER)).toEqual([]);
  await h.advance(1);

  await until(() => result.state !== 'pending', 'backend call exits the successor wait');
  expect(result.error).toMatchObject({ id: INVALID, status: 401 });
  expect(t.sdk.isAuthenticated()).toBe(false);
  expect(h.wire(URL_FOR_ORDER)).toEqual([]);
});

test.each(surfaces)('REQ-7 %s replays a step-up with the original cookie headers', async (surface) => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.queue(URL_FOR_ORDER, {
    status: 401,
    data: { error: 'upgrade_required', acr_values: '2' },
    headers: { 'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="2"' },
  });
  h.reply(URL_FOR_ORDER, ok({ orders: [] }));
  h.reply(REFRESH, ok(cookie(jwt({ jti: 'after-backend-step-up', acr: '2' }))));
  const disable = t.sdk.upgrade.enable({
    backend: BACKEND,
    factors: [totpFactor],
    prompt: async (request) => {
      request.onFactorSelected('totp');
      return { type: 'submit', factor: 'totp', code: '123456' };
    },
  });
  const client = surface === 'createClient' ? t.sdk.createClient({}, { origins: [BACKEND] }) : axios.create();
  const detach = surface === 'attachAuth' ? t.sdk.attachAuth(client, { origins: [BACKEND] }) : undefined;
  try {
    const headers = { [CSRF]: 'caller-proof', 'X-Caller': 'keep-me' };
    const res =
      surface === 'withAuth'
        ? await t.sdk.withAuth(h.fetch, { origins: [BACKEND] })(URL_FOR_ORDER, { headers })
        : await client.get(URL_FOR_ORDER, { headers });

    expect(res.status).toBe(200);
    expect(h.wire(REFRESH)[0]?.body).toMatchObject({ upgrade: { type: 'totp', assertion: { code: '123456' } } });
    expect(h.wire(URL_FOR_ORDER)).toHaveLength(2);
    for (const entry of h.wire(URL_FOR_ORDER)) {
      expectCookie(entry, 'caller-proof');
      expect(entry.headers.get('X-Caller')).toBe('keep-me');
    }
  } finally {
    detach?.();
    disable();
  }
});
