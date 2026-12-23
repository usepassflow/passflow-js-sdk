/**
 * A failed session check in cookie mode, with the refresh its 401 starts.
 *
 * Real API clients and a real refresh controller; only axios's HTTP adapter is stubbed.
 */
import axios, { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { Passflow, type PassflowConfig, PassflowEvent } from '../../lib/index';
import { StorageManager } from '../../lib/storage';
import { TokenDeliveryMode } from '../../lib/types';
import { TEST_CONFIG } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const ID_TOKEN = jwt({ aud: [TEST_CONFIG.appId], sub: 'user-1', exp: 4_102_444_800 });
const SESSION_KEY = `passflow_session_state:${TEST_CONFIG.appId}`;
const STATUS_URL = 'https://bff.example/status';
const BFF: Partial<PassflowConfig> = {
  tokenExchange: { enabled: true, callbackUrl: 'https://bff.example/callback', statusUrl: STATUS_URL },
};

type Answer = { status: number; data?: unknown };
const REFUSED: Answer = { status: 401, data: { error: { id: 'error.token.invalid.error', message: 'invalid' } } };
const UNAVAILABLE: Answer = { status: 503, data: {} };
const REFRESHED: Answer = { status: 200, data: { id_token: ID_TOKEN, csrf_token: 'csrf-2', token_delivery: 'cookie' } };

const defaultAdapter = axios.defaults.adapter;
/** The answers of `/auth/refresh` in order; the last one repeats. */
let refreshAnswers: Answer[] = [];
let userAnswer: Answer;
let refreshes = 0;
let sdk: Passflow | undefined;

const answerFor = (url = ''): Answer => {
  if (url.includes('/auth/refresh')) {
    refreshes += 1;
    return refreshAnswers[Math.min(refreshes, refreshAnswers.length) - 1] as Answer;
  }
  return url.includes('/user/me') ? userAnswer : { status: 200, data: {} };
};

const adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
  const { status, data } = answerFor(config.url);
  const response: AxiosResponse = { data, status, statusText: String(status), headers: {}, config };
  if (status < 400) return response;
  throw new AxiosError(`Request failed with status code ${status}`, 'ERR_BAD_REQUEST', config, null, response);
};

const seed = (mode: TokenDeliveryMode) => {
  const storage = new StorageManager({ storage: localStorage, appId: TEST_CONFIG.appId });
  storage.setDeliveryMode(mode);
  storage.saveTokens({ id_token: ID_TOKEN }, mode);
};

/** Builds the instance and collects its `SessionExpired` payloads. */
const load = (config: Partial<PassflowConfig> = {}) => {
  const instance = new Passflow({ ...TEST_CONFIG, refreshCoordination: 'none', ...config });
  sdk = instance;
  const expired: unknown[] = [];
  instance.subscribe({
    onAuthChange: (event, payload) => {
      if (event === PassflowEvent.SessionExpired) expired.push(payload);
    },
  });
  return { instance, expired };
};

beforeEach(() => {
  vi.useFakeTimers();
  localStorage.clear();
  refreshes = 0;
  refreshAnswers = [REFUSED];
  userAnswer = REFUSED;
  axios.defaults.adapter = adapter;
  vi.stubGlobal('fetch', () => Promise.resolve(Response.json({ authenticated: false })));
});
afterEach(() => {
  sdk?.dispose();
  sdk = undefined;
  axios.defaults.adapter = defaultAdapter;
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('a page load whose session check starts a refresh', () => {
  beforeEach(() => seed(TokenDeliveryMode.Cookie));

  test('an ended session reports SessionExpired once, from the refresh', async () => {
    const { instance, expired } = load();

    await vi.advanceTimersByTimeAsync(500);
    expect(refreshes).toBe(1);
    expect(instance.getParsedTokens()).toBeUndefined();
    expect(instance.isAuthenticated()).toBe(false);
    expect(expired).toEqual([]);

    await vi.advanceTimersByTimeAsync(60_000);
    expect(refreshes).toBe(3);
    expect(expired).toEqual([{ reason: 'refresh_failed', origin: 'this-tab' }]);
  });

  test('a refresh that fails with a 503 and then succeeds reports no end and brings the claims back', async () => {
    refreshAnswers = [UNAVAILABLE, REFRESHED];
    const { instance, expired } = load();

    await vi.advanceTimersByTimeAsync(500);
    expect(instance.getParsedTokens()).toBeUndefined();

    await vi.advanceTimersByTimeAsync(60_000);
    expect(refreshes).toBe(2);
    expect(expired).toEqual([]);
    expect(instance.getParsedTokens()?.id_token?.sub).toBe('user-1');
    expect(instance.isAuthenticated()).toBe(true);
  });
});

describe.each([
  { name: 'cookie', mode: TokenDeliveryMode.Cookie, config: {} },
  { name: 'BFF', mode: TokenDeliveryMode.BFF, config: BFF },
])('a reload with the session stored as invalid in $name mode', ({ mode, config }) => {
  beforeEach(() => {
    seed(mode);
    localStorage.setItem(SESSION_KEY, 'invalid');
    // A 503 never ends the session, so only the check could report an end.
    refreshAnswers = [UNAVAILABLE];
  });

  test('the claims are never read into the cache, and nothing is reported', async () => {
    const { instance, expired } = load(config);
    expect(instance.getParsedTokens()).toBeUndefined();

    await vi.advanceTimersByTimeAsync(500);
    expect(instance.getParsedTokens()).toBeUndefined();
    expect(instance.isAuthenticated()).toBe(false);
    expect(expired).toEqual([]);
  });

  test('getTokens(true) still answers with the stored ID token during an outage', async () => {
    const { instance } = load(config);
    await vi.advanceTimersByTimeAsync(500);

    const tokens = instance.getTokens(true);
    await vi.advanceTimersByTimeAsync(60_000);
    expect((await tokens)?.id_token).toBe(ID_TOKEN);
  });
});
