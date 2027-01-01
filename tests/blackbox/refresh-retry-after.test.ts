import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { afterEach, expect, test, vi } from 'vitest';
import { AuthAPI, PassflowError, PassflowEvent } from '../../lib/index';
import { BASE, expectNoEnd, observe, type PublicTab, pair, type World, world } from './public-fixture';

const JSON_REFRESH = '/auth/refresh';
const BFF_REFRESH = '/bff/refresh';
const BFF_STATUS = '/bff/status';
const UNAVAILABLE = 'error.api.hook.unavailable';
const REFUSED = 'error.api.login_gate.refused';

let server: Server | undefined;

afterEach(async () => {
  const active = server;
  server = undefined;
  if (!active) return;
  await new Promise<void>((resolve, reject) => {
    active.close((error) => (error ? reject(error) : resolve()));
    active.closeAllConnections();
  });
});

async function until(w: World, predicate: () => boolean, description: string) {
  for (let i = 0; i < 200 && !predicate(); i++) {
    await w.run();
    await vi.advanceTimersByTimeAsync(0);
    await delay(5);
  }
  expect(predicate(), description).toBe(true);
}

async function setup(mode: 'json' | 'bff', { status = 503, plainText = false } = {}) {
  const path = mode === 'bff' ? BFF_REFRESH : JSON_REFRESH;
  const id = status === 403 ? REFUSED : UNAVAILABLE;
  const message = status === 403 ? 'This session no longer meets the login rules.' : 'Service unavailable';
  const body = plainText
    ? message
    : JSON.stringify({ error: { id, message, status, location: JSON_REFRESH, time: new Date(BASE).toISOString() } });
  const posts: number[] = [];
  let sendFirst: (() => void) | undefined;

  const listener = createServer((request, response) => {
    const { origin, 'access-control-request-headers': requestedHeaders } = request.headers;
    if (origin) response.setHeader('Access-Control-Allow-Origin', origin);
    if (requestedHeaders) response.setHeader('Access-Control-Allow-Headers', requestedHeaders);
    response.setHeader('Access-Control-Allow-Credentials', 'true');
    response.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    response.setHeader('Access-Control-Expose-Headers', 'Retry-After');
    request.resume();

    if (request.method === 'OPTIONS') {
      response.writeHead(204).end();
      return;
    }
    const requestPath = request.url?.split('?')[0];
    if (request.method !== 'POST' || requestPath !== path) {
      const result = mode === 'bff' && requestPath === BFF_STATUS ? '{"authenticated":true}' : '{}';
      response.writeHead(200, { 'Content-Type': 'application/json' }).end(result);
      return;
    }

    posts.push(w.now());
    const reply = () => {
      if (status >= 500) response.setHeader('Retry-After', '5');
      response.writeHead(status, { 'Content-Type': plainText ? 'text/plain' : 'application/json' }).end(body);
    };
    if (posts.length === 1) sendFirst = reply;
    else reply();
  });

  const listening = once(listener, 'listening');
  listener.listen(0, '127.0.0.1');
  await listening;
  server = listener;
  const address = listener.address();
  if (!address || typeof address === 'string') throw new Error('Expected a loopback TCP address');
  const url = `http://127.0.0.1:${address.port}`;
  const tokenExchange =
    mode === 'bff'
      ? {
          enabled: true,
          callbackUrl: `${url}/bff/callback`,
          refreshUrl: `${url}${BFF_REFRESH}`,
          logoutUrl: `${url}/bff/logout`,
          statusUrl: `${url}${BFF_STATUS}`,
        }
      : undefined;
  const w = world(undefined, { config: { url, tokenExchange } });
  vi.mocked(AuthAPI.prototype.refreshToken).mockRestore();

  const tokens = pair(undefined, { expired: false });
  const initial = mode === 'bff' ? { id_token: tokens.id_token } : tokens;
  w.seed({ ...initial, scopes: tokens.scopes });
  const tab = w.open('A', { refreshStrikes: 10 });
  await w.ready();

  async function refresh() {
    const call = observe(tab.sdk.refreshToken());
    await until(w, () => sendFirst !== undefined, 'first refresh POST reached the server');
    expect(posts).toHaveLength(1);
    const starts = refreshStarts(tab);

    // Separate send time from answer time on the SDK clock.
    await w.run(250);
    const answeredAt = w.now();
    sendFirst?.();
    await until(w, () => call.status !== 'pending', 'SDK handled the HTTP answer');
    await w.run();
    expect(call.status).toBe('rejected');
    expect(refreshStarts(tab)).toBe(starts);
    return { answeredAt, error: call.error };
  }

  return { w, tab, posts, initial, refresh };
}

async function expectRetry({ w, tab, posts, initial }: Awaited<ReturnType<typeof setup>>, answeredAt: number) {
  const starts = refreshStarts(tab);
  expect(tab.sdk.getCachedTokens()).toMatchObject(initial);
  expect(await w.stored()).toMatchObject(initial);
  expectNoEnd(tab);

  // The public start event also catches an early attempt still in transit or doing preflight.
  await w.run(4_999);
  expect(refreshStarts(tab)).toBe(starts);
  expect(posts).toHaveLength(1);

  await w.run(1);
  await until(w, () => posts.length > 1, 'retry POST reached the server at the five-second boundary');
  expect(posts.slice(1)).toEqual([answeredAt + 5_000]);
  expectNoEnd(tab);
}

function refreshStarts(tab: PublicTab) {
  return tab.of(PassflowEvent.RefreshStart).length;
}

test.each([
  { status: 503, body: 'a structured error', plainText: false, id: UNAVAILABLE },
  { status: 503, body: 'plain text', plainText: true, id: 'error.service.unavailable' },
  { status: 500, body: 'plain text', plainText: true, id: 'error.http.500' },
])('JSON refresh keeps the session and waits five seconds on $status with $body', async ({ status, plainText, id }) => {
  const sdk = await setup('json', { status, plainText });
  const { answeredAt, error } = await sdk.refresh();

  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id, status, retryAfter: 5 });
  await expectRetry(sdk, answeredAt);
});

test('BFF refresh keeps the session and honors Retry-After from its refresh URL', async () => {
  const sdk = await setup('bff');
  const { answeredAt, error } = await sdk.refresh();

  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id: UNAVAILABLE, status: 503, retryAfter: 5 });
  await expectRetry(sdk, answeredAt);
});

test('BFF refresh expires the session on the first login gate refusal and does not retry', async () => {
  const { w, tab, posts, initial, refresh } = await setup('bff', { status: 403 });
  expect(tab.sdk.getCachedTokens()).toMatchObject(initial);

  const { error } = await refresh();
  expect(error).toMatchObject({ id: REFUSED, status: 403 });
  const expiry = [{ reason: 'refresh_failed', origin: 'this-tab' }];
  expect(tab.of(PassflowEvent.SessionExpired)).toEqual(expiry);
  expect(tab.sdk.getCachedTokens()).toBeUndefined();

  const starts = refreshStarts(tab);
  await w.run(120_000);
  expect(refreshStarts(tab)).toBe(starts);
  expect(posts).toHaveLength(1);
  expect(tab.of(PassflowEvent.SessionExpired)).toEqual(expiry);
  expect(tab.sdk.getCachedTokens()).toBeUndefined();
});
