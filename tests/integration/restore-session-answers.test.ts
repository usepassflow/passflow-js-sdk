/**
 * Which answers to a cookie or BFF session check end the session.
 *
 * Real API clients and a real refresh controller; only axios's HTTP adapter and `fetch` are stubbed.
 */
import axios, { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { Passflow, type PassflowConfig, PassflowEvent } from '../../lib/index';
import { StorageManager } from '../../lib/storage';
import { TokenDeliveryMode } from '../../lib/types';
import { TEST_CONFIG } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const ID_TOKEN = jwt({ aud: [TEST_CONFIG.appId], sub: 'user-1', exp: 4_102_444_800 });
const BFF: Partial<PassflowConfig> = {
  tokenExchange: {
    enabled: true,
    callbackUrl: 'https://bff.example/callback',
    statusUrl: 'https://bff.example/status',
    refreshUrl: 'https://bff.example/refresh',
  },
};

/** A status and body, or no answer at all. */
type Answer = { status: number; data?: unknown } | 'network';
// The body names no status: only the answer's own says 401.
const REFUSED: Answer = { status: 401, data: { error: { id: 'error.token.invalid.error', message: 'invalid' } } };
const EXPIRED = { reason: 'token_invalid', origin: 'this-tab' };

/** The answers to the session check, in order; the last one repeats. */
let checks: Answer[];
let refreshAnswer: Answer;
let sdk: Passflow | undefined;

const answerTo = (url: string): Answer => {
  if (url.includes('refresh')) return refreshAnswer;
  if (!url.includes('/user/me') && !url.includes('/status')) return { status: 200, data: {} };
  return checks.length > 1 ? (checks.shift() as Answer) : (checks[0] as Answer);
};

const adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
  const answer = answerTo(config.url ?? '');
  if (answer === 'network') throw new AxiosError('Network Error', AxiosError.ERR_NETWORK, config);
  const { status, data } = answer;
  const response: AxiosResponse = { data, status, statusText: String(status), headers: {}, config };
  if (status < 400) return response;
  throw new AxiosError('Request failed with status code ' + status, 'ERR_BAD_REQUEST', config, null, response);
};

const stubFetch = async (input: RequestInfo | URL): Promise<Response> => {
  const answer = answerTo(String(input));
  if (answer === 'network') throw new TypeError('Failed to fetch');
  const body = typeof answer.data === 'string' ? answer.data : JSON.stringify(answer.data ?? {});
  return new Response(body, { status: answer.status });
};

const load = (config: Partial<PassflowConfig>) => {
  const instance = new Passflow({ ...TEST_CONFIG, refreshCoordination: 'none', ...config });
  sdk = instance;
  const expired: unknown[] = [];
  const restored: unknown[] = [];
  instance.subscribe({
    onAuthChange: (event, payload) => {
      if (event === PassflowEvent.SessionExpired) expired.push(payload);
      if (event === PassflowEvent.SessionRestored) restored.push(payload);
    },
  });
  const check = async () => {
    const result = instance.restoreSession();
    // Past the API client's own retries of a 429.
    await vi.advanceTimersByTimeAsync(30_000);
    return await result;
  };
  return { instance, expired, restored, check, sub: () => instance.getParsedTokens()?.id_token?.sub };
};

const defaultAdapter = axios.defaults.adapter;
beforeEach(() => {
  vi.useFakeTimers();
  localStorage.clear();
  refreshAnswer = REFUSED;
  axios.defaults.adapter = adapter;
  vi.stubGlobal('fetch', stubFetch);
});
afterEach(() => {
  sdk?.dispose();
  sdk = undefined;
  axios.defaults.adapter = defaultAdapter;
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const COOKIE_MODE = {
  name: 'cookie',
  mode: TokenDeliveryMode.Cookie,
  config: {},
  live: { status: 200, data: { id: 'user-1' } } as Answer,
  ended: { status: 200, data: { status: 'ok' } } as Answer,
};
const BFF_MODE = {
  name: 'BFF',
  mode: TokenDeliveryMode.BFF,
  config: BFF,
  live: { status: 200, data: { authenticated: true } } as Answer,
  ended: { status: 200, data: { authenticated: false } } as Answer,
};

const seed = (mode: TokenDeliveryMode) => {
  const storage = new StorageManager({ storage: localStorage, appId: TEST_CONFIG.appId });
  storage.setDeliveryMode(mode);
  storage.saveTokens({ id_token: ID_TOKEN }, mode);
};

describe.each([COOKIE_MODE, BFF_MODE])('a session check in $name mode', ({ mode, config, live, ended }) => {
  beforeEach(() => seed(mode));

  test.each<{ what: string; answer: Answer }>([
    { what: 'a network failure', answer: 'network' },
    ...[403, 404, 429, 500, 502, 503].map((status) => ({ what: 'a ' + status, answer: { status, data: {} } })),
  ])('$what ends nothing, and a later definite answer still does', async ({ answer }) => {
    checks = [answer];
    const { expired, restored, check, sub } = load(config);
    expect(await check()).toBe(false);
    expect(expired).toEqual([]);
    expect(sub()).toBe('user-1');

    checks = [ended];
    expect(await check()).toBe(false);
    expect(expired).toEqual([EXPIRED]);
    expect(sub()).toBeUndefined();
    expect(restored).toEqual([]);

    expect(await check()).toBe(false);
    expect(expired).toEqual([EXPIRED]);
  });

  test('a later check that succeeds restores an ended session and says so once', async () => {
    checks = [ended];
    const { instance, expired, restored, check, sub } = load(config);
    await check();
    expect(expired).toEqual([EXPIRED]);

    checks = [live];
    expect(await check()).toBe(true);
    expect(restored).toEqual([{ id: 'user-1' }]);
    expect(sub()).toBe('user-1');
    expect(instance.isAuthenticated()).toBe(true);
  });

  test('after an ended check, a refresh refused three times reports a second end', async () => {
    checks = [ended];
    const { instance, expired, check } = load(config);
    await check();

    const tokens = instance.getTokens(true);
    await vi.advanceTimersByTimeAsync(60_000);
    expect((await tokens)?.id_token).toBe(ID_TOKEN);
    expect(expired).toEqual([EXPIRED, { reason: 'refresh_failed', origin: 'this-tab' }]);
  });
});

describe('a session check in BFF mode, other answers', () => {
  beforeEach(() => seed(TokenDeliveryMode.BFF));

  test.each<{ what: string; answer: Answer }>([
    { what: 'a 401', answer: REFUSED },
    { what: 'an HTML page', answer: { status: 200, data: '<!doctype html>' } },
    { what: 'null', answer: { status: 200, data: 'null' } },
    { what: 'another object', answer: { status: 200, data: { valid: true } } },
  ])('$what ends the session', async ({ answer }) => {
    checks = [answer];
    const { expired, check, sub } = load(BFF);
    await check();
    expect(expired).toEqual([EXPIRED]);
    expect(sub()).toBeUndefined();
  });

  test.each([true, 1, 'true'])('authenticated: %j confirms the session', async (authenticated) => {
    checks = [{ status: 200, data: { authenticated } }];
    const { instance, expired, check, sub } = load(BFF);
    expect(await check()).toBe(true);
    expect(expired).toEqual([]);
    expect(sub()).toBe('user-1');
    expect(instance.isAuthenticated()).toBe(true);
  });

  test.each([false, 0, null, undefined])('authenticated: %j ends the session', async (authenticated) => {
    checks = [{ status: 200, data: { authenticated } }];
    const { expired, check, sub } = load(BFF);
    expect(await check()).toBe(false);
    expect(expired).toEqual([EXPIRED]);
    expect(sub()).toBeUndefined();
  });

  describe('that name a user', () => {
    const named = (fields: object): Answer => ({ status: 200, data: { authenticated: true, ...fields } });

    test.each<{ what: string; first: Answer }>([
      { what: 'cached', first: BFF_MODE.live },
      { what: 'taken out by an ended check', first: BFF_MODE.ended },
    ])('another user ends the session, once, when the claims were $what', async ({ first }) => {
      checks = [first];
      const { instance, expired, restored, check, sub } = load(BFF);
      await check();

      checks = [named({ sub: 'user-2' })];
      expect(await check()).toBe(false);
      expect(expired).toEqual([EXPIRED]);
      expect(sub()).toBeUndefined();
      expect(instance.isAuthenticated()).toBe(false);
      expect(await instance.getTokens(true)).toBeUndefined();

      // With no ID token left there is nothing to compare: a live session without claims.
      expect(await check()).toBe(true);
      expect(instance.isAuthenticated()).toBe(false);
      instance.subscribe({ onAuthChange: () => undefined });
      expect(sub()).toBeUndefined();
      expect(expired).toEqual([EXPIRED]);
      expect(restored).toEqual([]);
    });

    test.each([{ sub: 'user-1' }, { sub: 1 }, { sub: '' }, { sub: null }, { user: { id: 'user-2' } }])(
      'the same user, or no sub to compare (%j), changes nothing',
      async (fields) => {
        checks = [named(fields)];
        const { instance, expired, check, sub } = load(BFF);
        expect(await check()).toBe(true);
        expect(expired).toEqual([]);
        expect(sub()).toBe('user-1');
        expect(instance.isAuthenticated()).toBe(true);
      },
    );
  });

  test('a check that finds the session live, or recovers from an outage, restores nothing', async () => {
    checks = [BFF_MODE.live];
    const { instance, restored, check } = load(BFF);
    expect(await check()).toBe(true);
    checks = ['network'];
    expect(await check()).toBe(false);
    checks = [BFF_MODE.live];
    expect(await check()).toBe(true);
    expect(restored).toEqual([]);
    expect(instance.isAuthenticated()).toBe(true);
  });
});

describe('a cookie session check answered 401', () => {
  beforeEach(() => seed(TokenDeliveryMode.Cookie));

  test('ends the session once when its refresh is refused too, also after an outage', async () => {
    checks = ['network'];
    const { expired, check, sub } = load({});
    await check();
    expect(sub()).toBe('user-1');

    checks = [REFUSED];
    await check();
    expect(sub()).toBeUndefined();
    expect(expired).toEqual([{ reason: 'refresh_failed', origin: 'this-tab' }]);
  });

  test.each<{ second: Answer }>([{ second: { status: 503, data: {} } }, { second: 'network' }])(
    'is judged by its second send when the refresh succeeds: $second',
    async ({ second }) => {
      refreshAnswer = { status: 200, data: { id_token: ID_TOKEN, csrf_token: 'csrf-2', token_delivery: 'cookie' } };
      checks = [REFUSED, second];
      const { expired, sub } = load({});
      await vi.advanceTimersByTimeAsync(1_000);
      expect(expired).toEqual([]);
      expect(sub()).toBe('user-1');
    },
  );
});
