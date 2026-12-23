import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { AxiosClient } from '../../lib/api/axios-client';
import { Passflow, type PassflowConfig, PassflowEvent } from '../../lib/index';
import { StorageManager } from '../../lib/storage';
import { TokenDeliveryMode } from '../../lib/types';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const ID_TOKEN = jwt({ aud: [TEST_CONFIG.appId], sub: 'user-1', exp: 4_102_444_800 });
const SESSION_KEY = `passflow_session_state:${TEST_CONFIG.appId}`;
const STATUS_URL = 'https://bff.example/status';
const BFF: Partial<PassflowConfig> = {
  tokenExchange: { enabled: true, callbackUrl: 'https://bff.example/callback', statusUrl: STATUS_URL },
};

const store = (mode: TokenDeliveryMode) => {
  const storage = new StorageManager({ storage: localStorage, appId: TEST_CONFIG.appId });
  storage.setDeliveryMode(mode);
  storage.saveTokens({ id_token: ID_TOKEN }, mode);
};

/** Whether the server or the BFF says that the session is live. */
let live = false;
const clients: Passflow[] = [];

const create = (config: Partial<PassflowConfig> = {}) => {
  const sdk = new Passflow({ ...TEST_CONFIG, ...config });
  clients.push(sdk);
  return sdk;
};

/** Every `SessionExpired`, with what the instance answered inside the listener. */
const watch = (sdk: Passflow) => {
  const expired: unknown[] = [];
  sdk.subscribe({
    onAuthChange: (event, payload) => {
      if (event !== PassflowEvent.SessionExpired) return;
      expired.push({ payload, claims: sdk.getParsedTokens(), authenticated: sdk.isAuthenticated() });
    },
  });
  return expired;
};
const ONE = [{ payload: { reason: 'token_invalid', origin: 'this-tab' }, claims: undefined, authenticated: false }];

beforeEach(() => {
  localStorage.clear();
  live = false;
  vi.spyOn(AxiosClient.prototype, 'get').mockImplementation(((path: string) => {
    if (path !== '/user/me') return Promise.resolve({});
    return live ? Promise.resolve({ id: 'user-1' }) : Promise.reject(Object.assign(new Error('Unauthorized'), { status: 401 }));
  }) as never);
  vi.stubGlobal('fetch', () => Promise.resolve(Response.json({ authenticated: live })));
});
afterEach(() => {
  for (const sdk of clients.splice(0)) sdk.dispose();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe.each([
  { name: 'cookie', mode: TokenDeliveryMode.Cookie, config: {} },
  { name: 'BFF', mode: TokenDeliveryMode.BFF, config: BFF },
])('a session check that fails in $name mode', ({ mode, config }) => {
  beforeEach(() => store(mode));

  test('ends the session once, with its claims already gone', async () => {
    const sdk = create(config);
    const expired = watch(sdk);
    expect(sdk.getParsedTokens()?.id_token?.sub).toBe('user-1');

    await vi.waitFor(() => expect(localStorage.getItem(SESSION_KEY)).toBe('invalid'));
    expect(expired).toEqual(ONE);

    expect(await sdk.restoreSession()).toBe(false);
    expect(expired).toEqual(ONE);
  });

  test('a later subscribe does not bring the claims back', async () => {
    const sdk = create(config);
    await sdk.restoreSession();
    const expired = watch(sdk);

    expect(sdk.getParsedTokens()).toBeUndefined();
    await sdk.restoreSession();
    expect(expired).toEqual([]);
  });

  test('a later check that succeeds brings the claims back', async () => {
    const sdk = create(config);
    const expired = watch(sdk);
    await sdk.restoreSession();
    expect(sdk.getParsedTokens()).toBeUndefined();

    live = true;
    expect(await sdk.restoreSession()).toBe(true);
    expect(sdk.getParsedTokens()?.id_token?.sub).toBe('user-1');
    expect(sdk.isAuthenticated()).toBe(true);
    expect(expired).toEqual(ONE);
  });
});

test('with nobody signed in a failed BFF check reports nothing', async () => {
  const sdk = create(BFF);
  const expired = watch(sdk);
  expect(await sdk.restoreSession()).toBe(false);
  expect(expired).toEqual([]);
});

test('JSON mode reads stored tokens on subscribe whatever session state is stored', () => {
  localStorage.setItem(SESSION_KEY, 'invalid');
  const sdk = create();
  new StorageManager({ storage: localStorage, appId: TEST_CONFIG.appId }).saveTokens(VALID_TOKENS);
  watch(sdk);
  expect(sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
});
