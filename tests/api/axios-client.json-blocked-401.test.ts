/**
 * A 401 in JSON mode that says the server no longer accepts the user's token, `error.token.blocked`
 * and five more ids: one refresh, then the call once more.
 *
 * The server ended the session behind an access token that has not expired. In the first block a real
 * AxiosClient runs over a real StorageManager with a stubbed HTTP adapter, and the refresh handler
 * stands in for the refresh controller. The second runs a real `Passflow` with the refresh lock.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { AxiosClient, type AxiosRefreshHandler, withOwnBearer } from '../../lib/api/axios-client';
import { PassflowError } from '../../lib/api/model';
import { StorageManager } from '../../lib/storage';
import { PassflowEvent } from '../../lib/store';
import type { Tokens } from '../../lib/types';
import { createMockPlatform } from '../helpers/mock-platform';
import { createSharedStorage, createVirtualClock } from '../refresh/fakes';
import {
  blocked,
  createSdkWorld,
  endsOf,
  httpError,
  networkError,
  pairOf,
  rotationOf,
  type SdkWorld,
  type SentRequest,
  type Tab,
} from '../refresh/sdk-tabs';

type Adapter = (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;

const BLOCKED = 'error.token.blocked';
const ACCESS_ENDED = 'error.token.access_ended';
const DEVICE_DETACHED = 'error.device.is.detached';

/** The other ids of a refused token, with the status the server gives each at `/auth/refresh`. */
const REFUSED_AFTER_STRIKES: [id: string, refreshStatus: number][] = [
  ['error.grant.predates_credential_reset', 401],
  ['error.api.user.blocked', 403],
  ['error.user.not_found', 401],
];
const REFUSED_IDS = [ACCESS_ENDED, DEVICE_DETACHED, ...REFUSED_AFTER_STRIKES.map(([id]) => id)];

const ok = (config: InternalAxiosRequestConfig, data: unknown = { ok: true }): AxiosResponse => ({
  data,
  status: 200,
  statusText: 'OK',
  headers: {},
  config,
});

const unauthorized = (
  config: InternalAxiosRequestConfig,
  id = BLOCKED,
  headers: Record<string, string> = {},
): Promise<AxiosResponse> =>
  Promise.reject(
    new AxiosError('Request failed with status code 401', 'ERR_BAD_REQUEST', config, null, {
      data: { error: { id, message: 'Unauthorized', status: 401, location: '/user/me', time: '2026-11-18T00:00:00Z' } },
      status: 401,
      statusText: '401',
      headers,
      config,
    }),
  );

const setAdapter = (client: unknown, adapter: Adapter): void => {
  (client as { instance: { defaults: { adapter: Adapter } } }).instance.defaults.adapter = adapter;
};

const bearerOf = (config: InternalAxiosRequestConfig | undefined): unknown => config?.headers.get('Authorization');

const fresh = (sub = 'user-1'): Tokens => pairOf(sub, { fresh: true });

describe('AxiosClient: a 401 with one of the six ids of a refused token in JSON mode', () => {
  let storage: StorageManager;
  let stored: Tokens;
  let renewed: Tokens;
  /** The bearer of each request, read as it was sent. */
  let bearers: unknown[];
  let handler: ReturnType<typeof vi.fn<AxiosRefreshHandler>>;

  const clientWith = (adapter: Adapter): AxiosClient => {
    const client = new AxiosClient({ url: 'https://api.example.com', appId: 'app', platform: createMockPlatform() }, storage);
    setAdapter(client, (config) => {
      bearers.push(bearerOf(config));
      return adapter(config);
    });
    client.setRefreshHandler(handler);
    return client;
  };

  /** The server accepts only the bearer of `renewed`. */
  const onlyRenewed: Adapter = (config) =>
    bearerOf(config) === `Bearer ${renewed.access_token}` ? Promise.resolve(ok(config)) : unauthorized(config);

  beforeEach(() => {
    storage = new StorageManager({ storage: createSharedStorage(createVirtualClock()).view('page'), appId: 'app' });
    stored = fresh();
    renewed = fresh();
    storage.saveTokens(stored);
    bearers = [];
    handler = vi.fn<AxiosRefreshHandler>().mockImplementation(() => {
      storage.saveTokens(renewed);
      return Promise.resolve(renewed);
    });
  });

  test('one refresh, the call is sent again with the new bearer and succeeds', async () => {
    const client = clientWith(onlyRenewed);

    await expect(client.get('/user/me')).resolves.toEqual({ ok: true });

    expect(handler).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith({ trigger: 'pre-request', allowStale: false });
    expect(bearers).toEqual([`Bearer ${stored.access_token}`, `Bearer ${renewed.access_token}`]);
  });

  test.each(REFUSED_IDS)('a 401 %s: one refresh, the call is sent again with the new bearer and succeeds', async (id) => {
    const client = clientWith((config) =>
      bearerOf(config) === `Bearer ${renewed.access_token}` ? Promise.resolve(ok(config)) : unauthorized(config, id),
    );

    await expect(client.get('/user/me')).resolves.toEqual({ ok: true });

    expect(handler).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith({ trigger: 'pre-request', allowStale: false });
    expect(bearers).toEqual([`Bearer ${stored.access_token}`, `Bearer ${renewed.access_token}`]);
  });

  test('the second send is also answered 401: no further refresh or send, the call rejects with the 401', async () => {
    const client = clientWith((config) => unauthorized(config));

    const outcome = await client.get('/user/me').catch((error: unknown) => error);

    expect(outcome).toBeInstanceOf(PassflowError);
    expect(outcome).toMatchObject({ id: BLOCKED, status: 401 });
    expect(handler).toHaveBeenCalledTimes(1);
    expect(bearers).toHaveLength(2);
  });

  test('the stored token was replaced by a newer one of the same user before the 401: refreshed for and sent again', async () => {
    const newer = fresh();
    const client = clientWith((config) => {
      if (bearers.length === 1) storage.saveTokens(newer);
      return onlyRenewed(config);
    });

    await expect(client.get('/user/me')).resolves.toEqual({ ok: true });

    expect(handler).toHaveBeenCalledTimes(1);
    expect(bearers).toEqual([`Bearer ${stored.access_token}`, `Bearer ${renewed.access_token}`]);
  });

  test("the stored token is another user's when the 401 arrives: no refresh and no second send", async () => {
    const other = fresh('user-2');
    const client = clientWith((config) => {
      storage.saveTokens(other);
      return unauthorized(config);
    });

    await expect(client.get('/user/me')).rejects.toMatchObject({ id: BLOCKED, status: 401 });

    expect(handler).not.toHaveBeenCalled();
    expect(bearers).toHaveLength(1);
    expect(storage.getTokens()?.access_token).toBe(other.access_token);
  });

  test.each<[string, (client: AxiosClient) => Promise<unknown>]>([
    ['a call with its own bearer', (client) => client.get('/user/me', withOwnBearer(stored.access_token))],
    ['a sign-in', (client) => client.post('/auth/login', {})],
    ['a logout', (client) => client.post('/user/logout', {})],
    ['the refresh call', (client) => client.post('/auth/refresh', {})],
    ['a hosted session call', (client) => client.get('/auth/session/check')],
  ])('%s is not refreshed for or sent again', async (_name, call) => {
    const client = clientWith((config) => unauthorized(config));

    await expect(call(client)).rejects.toMatchObject({ id: BLOCKED, status: 401 });

    expect(handler).not.toHaveBeenCalled();
    expect(bearers).toHaveLength(1);
  });

  test('a step-up 401 is not refreshed for or sent again', async () => {
    const client = clientWith((config) =>
      unauthorized(config, BLOCKED, {
        'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="2"',
      }),
    );

    await expect(client.get('/user/me')).rejects.toBeInstanceOf(PassflowError);

    expect(handler).not.toHaveBeenCalled();
    expect(bearers).toHaveLength(1);
  });

  test('a 401 with another id is not refreshed for or sent again', async () => {
    const client = clientWith((config) => unauthorized(config, 'error.api.token.invalid'));

    await expect(client.get('/user/me')).rejects.toMatchObject({ id: 'error.api.token.invalid', status: 401 });

    expect(handler).not.toHaveBeenCalled();
    expect(bearers).toHaveLength(1);
  });

  test('without a stored refresh token there is no refresh and no second send', async () => {
    storage.deleteTokens();
    storage.saveTokens({ access_token: stored.access_token });
    const client = clientWith((config) => unauthorized(config));

    await expect(client.get('/user/me')).rejects.toMatchObject({ id: BLOCKED, status: 401 });

    expect(handler).not.toHaveBeenCalled();
    expect(bearers).toEqual([`Bearer ${stored.access_token}`]);
  });
});

describe('Passflow in JSON mode with the refresh lock', () => {
  let world: SdkWorld | undefined;

  afterEach(() => {
    world?.dispose();
    world = undefined;
    vi.restoreAllMocks();
  });

  /** A signed-in tab whose access token has not expired and is refused with `id`. */
  const openSignedIn = async (answer?: Parameters<typeof createSdkWorld>[0], id = BLOCKED) => {
    const w = createSdkWorld(answer);
    world = w;
    const seeded = fresh();
    w.seed(seeded);
    const tab: Tab = w.open('a');
    await w.ready();
    const bearers: unknown[] = [];
    setAdapter((tab.passflow as unknown as { userApi: { axiosClient: unknown } }).userApi.axiosClient, (config) => {
      bearers.push(bearerOf(config));
      return bearerOf(config) === `Bearer ${seeded.access_token}` ? unauthorized(config, id) : Promise.resolve(ok(config, []));
    });
    expect(tab.passflow.isAuthenticated()).toBe(true);
    return { w, tab, seeded, bearers };
  };

  test('the refresh is refused as blocked: the call rejects with its 401 and the session ends once', async () => {
    const { w, tab, bearers } = await openSignedIn(() => ({ error: blocked() }));

    const call = w.track(tab.passflow.getUserPasskeys());
    await w.run();

    expect(call.status).toBe('rejected');
    expect(call.error).toMatchObject({ id: BLOCKED, status: 401 });
    expect(endsOf(tab).map((e) => [e.event, e.payload])).toEqual([
      [PassflowEvent.SessionExpired, { reason: 'refresh_failed', origin: 'this-tab' }],
    ]);
    expect(tab.passflow.isAuthenticated()).toBe(false);
    expect(w.requests).toHaveLength(1);
    expect(bearers).toHaveLength(1);
  });

  test.each([ACCESS_ENDED, DEVICE_DETACHED])('the refresh is refused with %s: the session ends once, at once', async (id) => {
    const { w, tab, bearers } = await openSignedIn(() => ({ error: httpError(id, 401) }), id);

    const call = w.track(tab.passflow.getUserPasskeys());
    await w.run();

    expect(call.status).toBe('rejected');
    expect(call.error).toMatchObject({ id, status: 401 });
    expect(w.requests).toHaveLength(1);
    expect(endsOf(tab).map((e) => [e.event, e.payload])).toEqual([
      [PassflowEvent.SessionExpired, { reason: 'refresh_failed', origin: 'this-tab' }],
    ]);
    expect(tab.passflow.isAuthenticated()).toBe(false);

    await w.run(60_000);

    expect(w.requests).toHaveLength(1);
    expect(endsOf(tab)).toHaveLength(1);
    expect(bearers).toHaveLength(1);
  });

  test.each(REFUSED_AFTER_STRIKES)(
    'the refresh is refused with %s (%i): the session ends once, after the third refusal',
    async (id, status) => {
      const { w, tab, bearers } = await openSignedIn(() => ({ error: httpError(id, status) }), id);

      const call = w.track(tab.passflow.getUserPasskeys());
      await w.run();

      expect(call.status).toBe('rejected');
      expect(call.error).toMatchObject({ id, status: 401 });
      expect(w.requests).toHaveLength(1);
      expect(endsOf(tab)).toEqual([]);

      // The retries after 1 s and 3 s run without another call of the app.
      await w.run(1_000);
      expect(w.requests).toHaveLength(2);
      expect(endsOf(tab)).toEqual([]);

      await w.run(3_000);
      expect(w.requests).toHaveLength(3);
      expect(endsOf(tab).map((e) => [e.event, e.payload])).toEqual([
        [PassflowEvent.SessionExpired, { reason: 'refresh_failed', origin: 'this-tab' }],
      ]);
      expect(tab.passflow.isAuthenticated()).toBe(false);

      await w.run(60_000);

      expect(w.requests).toHaveLength(3);
      expect(endsOf(tab)).toHaveLength(1);
      expect(bearers).toHaveLength(1);
    },
  );

  test('two calls answered 401 together share one refresh and both succeed', async () => {
    const { w, tab, bearers } = await openSignedIn();

    const calls = [w.track(tab.passflow.getUserPasskeys()), w.track(tab.passflow.getUserPasskeys())];
    await w.run();

    expect(calls.map((call) => [call.status, call.value])).toEqual([
      ['resolved', []],
      ['resolved', []],
    ]);
    expect(w.requests).toHaveLength(1);
    expect(bearers).toHaveLength(4);
    expect(endsOf(tab)).toEqual([]);
    expect(tab.passflow.isAuthenticated()).toBe(true);
  });

  test.each<[string, (request: SentRequest | undefined) => void]>([
    ['rotated', (request) => request?.resolve(rotationOf(request.refreshToken))],
    ['blocked', (request) => request?.reject(blocked())],
  ])('the stored session changed while the refresh ran (%s): the call is not sent again', async (_name, finish) => {
    const { w, tab, seeded, bearers } = await openSignedIn(() => 'hold');
    const call = w.track(tab.passflow.getUserPasskeys());
    await w.run();
    expect(w.requests).toHaveLength(1);
    expect(call.status).toBe('pending');

    const other = fresh('user-2');
    tab.passflow.setTokens(other);
    finish(w.requests[0]);
    await w.run();

    expect(bearers).toEqual([`Bearer ${seeded.access_token}`]);
    expect(call.status).toBe('rejected');
    expect(call.error).toMatchObject({ id: BLOCKED, status: 401 });
    expect(w.stored()).toMatchObject({ access_token: other.access_token, refresh_token: other.refresh_token });
  });

  test('a network failure of the refresh: the call rejects with its 401 and the session is kept', async () => {
    const { w, tab, seeded, bearers } = await openSignedIn(() => ({ error: networkError() }));

    const call = w.track(tab.passflow.getUserPasskeys());
    await w.run();

    expect(call.status).toBe('rejected');
    expect(call.error).toMatchObject({ id: BLOCKED, status: 401 });
    expect(w.requests).toHaveLength(1);
    expect(bearers).toHaveLength(1);
    expect(endsOf(tab)).toEqual([]);
    expect(w.stored()).toMatchObject({ access_token: seeded.access_token, refresh_token: seeded.refresh_token });
    expect(tab.passflow.isAuthenticated()).toBe(true);
  });
});
