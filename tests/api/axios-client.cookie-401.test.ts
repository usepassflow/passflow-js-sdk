/**
 * A 401 in cookie or BFF mode: one refresh, then the call once more. A 429 in every mode: a wait, then
 * the call once more.
 *
 * Real AxiosClient over a real StorageManager; only the HTTP adapter is stubbed. In the first
 * block the refresh handler stands in for the refresh controller; the second runs a real `Passflow`.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { AppAPI, AuthAPI } from '../../lib/api';
import { AxiosClient, type AxiosRefreshHandler, withOwnBearer } from '../../lib/api/axios-client';
import { PassflowError } from '../../lib/api/model';
import { Passflow } from '../../lib/passflow';
import { tokensSubject } from '../../lib/refresh/fence';
import { StorageManager } from '../../lib/storage';
import { TokenDeliveryMode } from '../../lib/token/delivery-manager';
import { TEST_CONFIG } from '../helpers/fixtures';
import { createMockPlatform } from '../helpers/mock-platform';
import { jwt } from '../refresh/jwt';

const memoryStorage = (): Storage => {
  const items = new Map<string, string>();
  return {
    get length() {
      return items.size;
    },
    clear: () => items.clear(),
    key: (index: number) => Array.from(items.keys())[index] ?? null,
    getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => {
      items.set(key, String(value));
    },
    removeItem: (key: string) => {
      items.delete(key);
    },
  };
};

type Adapter = (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;

const ok = (config: InternalAxiosRequestConfig): AxiosResponse => ({
  data: { ok: true },
  status: 200,
  statusText: 'OK',
  headers: {},
  config,
});

const unauthorized = (config: InternalAxiosRequestConfig, id?: string): Promise<AxiosResponse> =>
  Promise.reject(
    new AxiosError('Request failed with status code 401', 'ERR_BAD_REQUEST', config, null, {
      data: id ? { error: { id, message: 'Unauthorized', status: 401 } } : {},
      status: 401,
      statusText: '401',
      headers: {},
      config,
    }),
  );

/** 401 for the first `count` requests, 200 after. */
const unauthorizedTimes = (count: number): Adapter => {
  let seen = 0;
  return (config) => {
    seen += 1;
    return seen <= count ? unauthorized(config) : Promise.resolve(ok(config));
  };
};

/** The server asks to wait 0 s; `duringWait` runs before the client's own wait is over. */
const rateLimited = (config: InternalAxiosRequestConfig, duringWait: () => void = () => undefined): Promise<AxiosResponse> => {
  setTimeout(duringWait, 0);
  return Promise.reject(
    new AxiosError('Request failed with status code 429', 'ERR_BAD_REQUEST', config, null, {
      data: {},
      status: 429,
      statusText: '429',
      headers: { 'retry-after': '0' },
      config,
    }),
  );
};

const idToken = (sub = 'user-1') => jwt({ sub, exp: 4_102_444_800, iat: 1_700_000_000, jti: 'id-1', type: 'id' });

describe('AxiosClient: a 401 in cookie or BFF mode', () => {
  const SESSION_KEY = 'passflow_session_state:app';
  let raw: Storage;
  let storage: StorageManager;
  let sent: InternalAxiosRequestConfig[];
  let handler: ReturnType<typeof vi.fn<AxiosRefreshHandler>>;
  // The tab's own user, kept in memory as the refresh controller does.
  let sessionUser: string | undefined;

  const clientIn = (mode: TokenDeliveryMode | undefined, adapter: Adapter): AxiosClient => {
    if (mode) storage.setDeliveryMode(mode);
    const client = new AxiosClient(
      { url: 'https://api.example.com', appId: 'app', platform: createMockPlatform({ cookiesSupported: () => true }) },
      storage,
    );
    (client as unknown as { instance: { defaults: { adapter: Adapter } } }).instance.defaults.adapter = (config) => {
      sent.push(config);
      return adapter(config);
    };
    client.setRefreshHandler(handler);
    sessionUser = tokensSubject(storage.getTokens());
    client.setSessionUser(() => sessionUser);
    return client;
  };

  beforeEach(() => {
    raw = memoryStorage();
    storage = new StorageManager({ storage: raw, appId: 'app' });
    storage.setIdToken(idToken());
    sent = [];
    handler = vi.fn<AxiosRefreshHandler>().mockResolvedValue({ id_token: idToken() });
  });

  test.each([TokenDeliveryMode.Cookie, TokenDeliveryMode.BFF])(
    '%s mode: one refresh, the call is sent again and succeeds',
    async (mode) => {
      const client = clientIn(mode, unauthorizedTimes(1));

      await expect(client.get('/user/me')).resolves.toEqual({ ok: true });

      expect(handler).toHaveBeenCalledTimes(1);
      expect(handler).toHaveBeenCalledWith({ trigger: 'pre-request', allowStale: false });
      expect(sent).toHaveLength(2);
      expect(raw.getItem(SESSION_KEY)).not.toBe('invalid');
    },
  );

  describe.each([TokenDeliveryMode.Cookie, TokenDeliveryMode.BFF])(
    '%s mode: check the signed-in user before repeating a call',
    (mode) => {
      test('the call is not repeated when the signed-in user changed', async () => {
        handler.mockImplementation(() => {
          storage.setIdToken(idToken('user-2'));
          return Promise.resolve({ id_token: idToken('user-2') });
        });
        const client = clientIn(mode, unauthorizedTimes(1));

        const outcome = await client.get('/user/me').catch((error: unknown) => error);

        expect(sent).toHaveLength(1);
        expect(outcome).toBeInstanceOf(PassflowError);
        expect((outcome as PassflowError).status).toBe(401);
        expect(handler).toHaveBeenCalledTimes(1);
        expect(raw.getItem(SESSION_KEY)).not.toBe('invalid');
      });

      test('the call is not repeated when no ID token is stored after the refresh', async () => {
        // A new session without an ID token: the tab's user is not known any more either.
        handler.mockImplementation(() => {
          storage.saveTokens({}, mode, { replace: true });
          sessionUser = undefined;
          return Promise.resolve({});
        });
        const client = clientIn(mode, unauthorizedTimes(1));

        const outcome = await client.get('/user/me').catch((error: unknown) => error);

        expect(storage.getTokens()).toBeUndefined();
        expect(sent).toHaveLength(1);
        expect(outcome).toBeInstanceOf(PassflowError);
        expect((outcome as PassflowError).status).toBe(401);
        expect(handler).toHaveBeenCalledTimes(1);
        expect(raw.getItem(SESSION_KEY)).not.toBe('invalid');
      });

      test('the call is repeated when no ID token was stored before the refresh', async () => {
        storage.saveTokens({}, mode, { replace: true });
        handler.mockImplementation(() => {
          storage.setIdToken(idToken());
          return Promise.resolve({ id_token: idToken() });
        });
        const client = clientIn(mode, unauthorizedTimes(1));
        expect(storage.getTokens()).toBeUndefined();

        await expect(client.get('/user/me')).resolves.toEqual({ ok: true });

        expect(handler).toHaveBeenCalledTimes(1);
        expect(sent).toHaveLength(2);
      });
    },
  );

  describe.each([TokenDeliveryMode.JsonBody, TokenDeliveryMode.Cookie, TokenDeliveryMode.BFF])(
    '%s mode, a call answered 429: check the signed-in user before repeating a call',
    (mode) => {
      const signInAs = (sub: string): void => {
        const claims = { sub, exp: 4_102_444_800, iat: 1_700_000_000 };
        const tokens = {
          access_token: jwt({ ...claims, jti: `access-${sub}`, type: 'access' }),
          refresh_token: jwt({ ...claims, jti: `refresh-${sub}`, type: 'refresh' }),
          id_token: idToken(sub),
        };
        storage.saveTokens(tokens, mode, { replace: true });
        sessionUser = sub;
      };

      /** Answers in order, then 200. */
      const clientAnswering = (...answers: Adapter[]): AxiosClient => {
        signInAs('user-1');
        handler.mockImplementation(() => Promise.resolve(storage.getTokens()));
        return clientIn(mode, (config) => answers.shift()?.(config) ?? Promise.resolve(ok(config)));
      };

      test('the call is not repeated when the signed-in user changed during the wait', async () => {
        const client = clientAnswering(
          (config) => rateLimited(config, () => signInAs('user-2')),
          (config) => unauthorized(config, 'error.token.blocked'),
        );

        const outcome = await client.get('/user/me').catch((error: unknown) => error);

        expect(tokensSubject(storage.getTokens())).toBe('user-2');
        expect({ sent: sent.length, refreshes: handler.mock.calls.length, outcome }).toMatchObject({
          sent: 1,
          refreshes: 0,
          outcome: { response: { status: 429 } },
        });
      });

      test('the call is repeated when the signed-in user is the same', async () => {
        const client = clientAnswering((config) => rateLimited(config));

        await expect(client.get('/user/me')).resolves.toEqual({ ok: true });

        expect(sent).toHaveLength(2);
        expect(handler).not.toHaveBeenCalled();
      });
    },
  );

  describe('hosted session, a call answered 429: check the signed-in user before repeating a call', () => {
    /** The hosted login page stores no token: only the session names its user. */
    const hostedClient = (duringWait: (signInAs: (sub: string) => void) => void): AxiosClient => {
      let sub = 'user-1';
      let seen = 0;
      storage = new StorageManager({ storage: memoryStorage(), appId: 'app' });
      const client = new AxiosClient({ url: 'https://api.example.com', appId: 'app', platform: createMockPlatform() }, storage);
      client.setHostedSession({ onUnauthorized: vi.fn(), sessionSub: () => sub });
      (client as unknown as { instance: { defaults: { adapter: Adapter } } }).instance.defaults.adapter = (config) => {
        sent.push(config);
        seen += 1;
        if (seen > 1) return Promise.resolve(ok(config));
        return rateLimited(config, () =>
          duringWait((next) => {
            sub = next;
          }),
        );
      };
      return client;
    };

    test('the call is repeated when the signed-in user is the same', async () => {
      const client = hostedClient(() => undefined);

      await expect(client.get('/user/me')).resolves.toEqual({ ok: true });

      expect(sent).toHaveLength(2);
    });

    test('the call is not repeated when the signed-in user changed during the wait', async () => {
      const client = hostedClient((signInAs) => signInAs('user-2'));

      const outcome = await client.get('/user/me').catch((error: unknown) => error);

      expect({ sent: sent.length, outcome }).toMatchObject({ sent: 1, outcome: { response: { status: 429 } } });
    });
  });

  test('a failed refresh: the call fails with the 401 and the session is invalid', async () => {
    handler.mockRejectedValue(new Error('refresh failed'));
    const client = clientIn(TokenDeliveryMode.Cookie, unauthorizedTimes(1));

    const outcome = await client.get('/user/me').catch((error: unknown) => error);

    expect(outcome).toBeInstanceOf(PassflowError);
    expect((outcome as PassflowError).status).toBe(401);
    expect(sent).toHaveLength(1);
    expect(raw.getItem(SESSION_KEY)).toBe('invalid');
  });

  test('a refresh that ended the session: no second send, the session is invalid', async () => {
    handler.mockResolvedValue(undefined);
    const client = clientIn(TokenDeliveryMode.Cookie, unauthorizedTimes(1));

    await expect(client.get('/user/me')).rejects.toBeInstanceOf(PassflowError);

    expect(sent).toHaveLength(1);
    expect(raw.getItem(SESSION_KEY)).toBe('invalid');
  });

  test('the second send also gets a 401: no further refresh or send, the session is invalid', async () => {
    const client = clientIn(TokenDeliveryMode.Cookie, unauthorizedTimes(5));

    const outcome = await client.get('/user/me').catch((error: unknown) => error);

    expect((outcome as PassflowError).status).toBe(401);
    expect(handler).toHaveBeenCalledTimes(1);
    expect(sent).toHaveLength(2);
    expect(raw.getItem(SESSION_KEY)).toBe('invalid');
  });

  test('the mode set after the client was built counts', async () => {
    const client = clientIn(undefined, unauthorizedTimes(1));
    storage.setDeliveryMode(TokenDeliveryMode.Cookie);

    await expect(client.get('/user/me')).resolves.toEqual({ ok: true });

    expect(handler).toHaveBeenCalledTimes(1);
  });

  test('JSON mode: no refresh, the session is marked invalid', async () => {
    const client = clientIn(undefined, unauthorizedTimes(1));

    await expect(client.get('/user/me')).rejects.toBeInstanceOf(PassflowError);

    expect(handler).not.toHaveBeenCalled();
    expect(sent).toHaveLength(1);
    expect(raw.getItem(SESSION_KEY)).toBe('invalid');
  });

  test('no refresh handler: the call fails and the session is invalid', async () => {
    const client = clientIn(TokenDeliveryMode.Cookie, unauthorizedTimes(1));
    client.setRefreshHandler(undefined);

    await expect(client.get('/user/me')).rejects.toBeInstanceOf(PassflowError);

    expect(sent).toHaveLength(1);
    expect(raw.getItem(SESSION_KEY)).toBe('invalid');
  });

  test.each([
    ['the refresh call', (client: AxiosClient) => client.post('/auth/refresh', {})],
    ['a logout', (client: AxiosClient) => client.post('/user/logout', {})],
    ['a hosted session call', (client: AxiosClient) => client.get('/auth/session/check')],
    ['a sign-in', (client: AxiosClient) => client.post('/auth/login', {})],
    ['a call with its own bearer', (client: AxiosClient) => client.get('/user/me', withOwnBearer('tfa-token'))],
  ])('%s is not refreshed for or sent again', async (_name, call) => {
    const client = clientIn(TokenDeliveryMode.Cookie, unauthorizedTimes(1));

    await expect(call(client)).rejects.toBeInstanceOf(PassflowError);

    expect(handler).not.toHaveBeenCalled();
    expect(sent).toHaveLength(1);
  });
});

describe('Passflow in cookie mode', () => {
  let passflow: Passflow | undefined;

  afterEach(() => {
    passflow?.dispose();
    passflow = undefined;
    vi.restoreAllMocks();
  });

  test('two calls that both get a 401 share one refresh and both succeed', async () => {
    localStorage.clear();
    const seeded = new StorageManager({ storage: localStorage, appId: TEST_CONFIG.appId });
    seeded.setDeliveryMode(TokenDeliveryMode.Cookie);
    seeded.setIdToken(idToken());
    seeded.setCsrfToken('csrf-1');
    vi.spyOn(AuthAPI.prototype, 'validateSession').mockResolvedValue({ id: 'user-1' });
    const refreshToken = vi
      .spyOn(AuthAPI.prototype, 'refreshByCookie')
      .mockResolvedValue({ id_token: idToken(), token_delivery: 'cookie', cookies: ['access', 'refresh'], expires_in: 900 });
    const instance = new Passflow({ ...TEST_CONFIG, refreshCoordination: 'none' });
    passflow = instance;

    const sent: InternalAxiosRequestConfig[] = [];
    const userClient = (instance as unknown as { userApi: { axiosClient: unknown } }).userApi.axiosClient as {
      instance: { defaults: { adapter: Adapter } };
    };
    // The access cookie is good once the refresh answered.
    userClient.instance.defaults.adapter = (config) => {
      sent.push(config);
      return refreshToken.mock.calls.length === 0 ? unauthorized(config) : Promise.resolve({ ...ok(config), data: [] });
    };

    await expect(Promise.all([instance.getUserPasskeys(), instance.getUserPasskeys()])).resolves.toEqual([[], []]);

    expect(refreshToken).toHaveBeenCalledTimes(1);
    expect(sent).toHaveLength(4);
    expect(sent.slice(2).map((config) => config.headers.get('X-Passflow-CSRF'))).toEqual(['1', '1']);
    expect(sent.slice(2).map((config) => config.headers.get('X-CSRF-Token'))).toEqual([undefined, undefined]);
    expect(instance.isAuthenticated()).toBe(true);
  });

  /** A cookie-mode tab signed in as user-1. `answers` are given first, then 200. */
  const openAsFirstUser = (refresh: () => void) => {
    localStorage.clear();
    const seeded = new StorageManager({ storage: localStorage, appId: TEST_CONFIG.appId });
    seeded.setDeliveryMode(TokenDeliveryMode.Cookie);
    seeded.setIdToken(idToken());
    vi.spyOn(AuthAPI.prototype, 'validateSession').mockResolvedValue({ id: 'user-1' });
    // No ID token in the answer: the stored one stays.
    const refreshToken = vi.spyOn(AuthAPI.prototype, 'refreshByCookie').mockImplementation(() => {
      refresh();
      return Promise.resolve({ token_delivery: 'cookie', cookies: ['access', 'refresh'], expires_in: 900 } as never);
    });
    const instance = new Passflow({ ...TEST_CONFIG, refreshCoordination: 'none' });
    passflow = instance;
    const sent: InternalAxiosRequestConfig[] = [];
    const answers: Adapter[] = [];
    const userClient = (instance as unknown as { userApi: { axiosClient: unknown } }).userApi.axiosClient as {
      instance: { defaults: { adapter: Adapter } };
    };
    userClient.instance.defaults.adapter = (config) => {
      sent.push(config);
      return answers.shift()?.(config) ?? Promise.resolve({ ...ok(config), data: [] });
    };
    return { instance, seeded, sent, answers, refreshToken };
  };

  test('the call is not repeated when the signed-in user changed', async () => {
    const tab = openAsFirstUser(() => tab.seeded.setIdToken(idToken('user-2')));
    tab.answers.push(unauthorized);

    await expect(tab.instance.getUserPasskeys()).rejects.toMatchObject({ status: 401 });

    expect(tab.refreshToken).toHaveBeenCalledTimes(1);
    expect(tab.sent).toHaveLength(1);
  });

  test('a call sent after a sign-in as another user in the same tab is repeated', async () => {
    const tab = openAsFirstUser(() => undefined);
    await expect(tab.instance.getUserPasskeys()).resolves.toEqual([]);
    vi.spyOn(AuthAPI.prototype, 'signIn').mockResolvedValue({ id_token: idToken('user-2'), token_delivery: 'cookie' } as never);
    await tab.instance.signIn({ email: 'user@example.com', password: 'Password1!' });
    tab.answers.push(unauthorized);

    await expect(tab.instance.getUserPasskeys()).resolves.toEqual([]);

    expect(tab.refreshToken).toHaveBeenCalledTimes(1);
    expect(tab.sent).toHaveLength(3);
  });

  test('a cookie-mode sign-in on a page built in JSON mode: the next call carries credentials and the new CSRF header', async () => {
    localStorage.clear();
    vi.spyOn(AuthAPI.prototype, 'validateSession').mockResolvedValue({ id: 'user-1' });
    vi.spyOn(AuthAPI.prototype, 'signIn').mockResolvedValue({
      id_token: idToken(),
      csrf_token: 'csrf-1',
      token_delivery: 'cookie',
    } as never);
    const instance = new Passflow({ ...TEST_CONFIG, refreshCoordination: 'none' });
    passflow = instance;
    const sent: InternalAxiosRequestConfig[] = [];
    const userClient = (instance as unknown as { userApi: { axiosClient: unknown } }).userApi.axiosClient as {
      instance: { defaults: { adapter: Adapter } };
    };
    userClient.instance.defaults.adapter = (config) => {
      sent.push(config);
      return Promise.resolve({ ...ok(config), data: [] });
    };

    await instance.signIn({ email: 'user@example.com', password: 'Password1!' });
    await instance.getUserPasskeys();

    expect(sent).toHaveLength(1);
    expect(sent[0]?.withCredentials).toBe(true);
    expect(sent[0]?.headers.get('X-Passflow-CSRF')).toBe('1');
    expect(sent[0]?.headers.get('X-CSRF-Token')).toBeUndefined();
    expect(sent[0]?.headers.Authorization).toBeUndefined();
  });
});

describe('Passflow in BFF mode', () => {
  const REFRESH_URL = 'https://bff.example.test/refresh';
  let passflow: Passflow | undefined;

  afterEach(() => {
    passflow?.dispose();
    passflow = undefined;
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  /**
   * A page opened with a stored ID token signs in again through the app's server, then sends one call that
   * is answered 401 first and 200 after.
   */
  const callAfterSignIn = async (
    tokens: { id_token?: string },
    onRefresh: (stored: StorageManager) => void = () => undefined,
  ) => {
    localStorage.clear();
    const stored = new StorageManager({ storage: localStorage, appId: TEST_CONFIG.appId });
    stored.setDeliveryMode(TokenDeliveryMode.BFF);
    stored.setIdToken(idToken());
    const fetched: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string) => {
        fetched.push(url);
        if (url === REFRESH_URL) onRefresh(stored);
        return Promise.resolve(new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }));
      }),
    );
    vi.spyOn(AppAPI.prototype, 'getAppSettings').mockResolvedValue({ id: TEST_CONFIG.appId, pkce_enabled: false } as never);
    vi.spyOn(AuthAPI.prototype, 'signIn').mockResolvedValue({
      access_token: jwt({ sub: 'user-1', exp: 4_102_444_800, iat: 1_700_000_000, jti: 'access-1', type: 'access' }),
      refresh_token: jwt({ sub: 'user-1', exp: 4_102_444_800, iat: 1_700_000_000, jti: 'refresh-1', type: 'refresh' }),
      ...tokens,
    } as never);
    const instance = new Passflow({
      ...TEST_CONFIG,
      refreshCoordination: 'none',
      tokenExchange: { enabled: true, callbackUrl: 'https://bff.example.test/callback', refreshUrl: REFRESH_URL },
    });
    passflow = instance;
    const sent: InternalAxiosRequestConfig[] = [];
    const answer = unauthorizedTimes(1);
    const userClient = (instance as unknown as { userApi: { axiosClient: unknown } }).userApi.axiosClient as {
      instance: { defaults: { adapter: Adapter } };
    };
    userClient.instance.defaults.adapter = async (config) => {
      sent.push(config);
      return { ...(await answer(config)), data: [] };
    };

    await instance.signIn({ email: 'user@example.com', password: 'Password1!' });
    expect(stored.getTokens()).toEqual(tokens.id_token ? { id_token: tokens.id_token } : undefined);

    const outcome = await instance.getUserPasskeys().catch((error: unknown) => error);
    expect(fetched.filter((url) => url === REFRESH_URL)).toHaveLength(1);
    return { outcome, sent };
  };

  test('the sign-in gave no ID token: the call is repeated after the refresh', async () => {
    const { outcome, sent } = await callAfterSignIn({});

    expect(outcome).toEqual([]);
    expect(sent).toHaveLength(2);
  });

  test('the sign-in gave an ID token: the call is repeated after the refresh', async () => {
    const { outcome, sent } = await callAfterSignIn({ id_token: idToken() });

    expect(outcome).toEqual([]);
    expect(sent).toHaveLength(2);
  });

  test('the call is not repeated when the signed-in user changed', async () => {
    const { outcome, sent } = await callAfterSignIn({ id_token: idToken() }, (stored) => stored.setIdToken(idToken('user-2')));

    expect(outcome).toMatchObject({ status: 401 });
    expect(sent).toHaveLength(1);
  });

  describe('BFF mode: a sign-in sets the delivery mode again', () => {
    const CALLBACK_URL = 'https://bff.example.test/callback';
    const accessToken = jwt({ sub: 'user-1', exp: 4_102_444_800, iat: 1_700_000_000, jti: 'access-1', type: 'access' });
    const refreshToken = jwt({ sub: 'user-1', exp: 4_102_444_800, iat: 1_700_000_000, jti: 'refresh-1', type: 'refresh' });

    /** The JSON-mode entries of user-2: access, refresh and ID token, and the scopes. */
    const jsonEntries = {
      access: jwt({ sub: 'user-2', exp: 4_102_444_800, iat: 1_700_000_000, jti: 'access-2', type: 'access' }),
      refresh: jwt({ sub: 'user-2', exp: 4_102_444_800, iat: 1_700_000_000, jti: 'refresh-2', type: 'refresh' }),
      id_token: idToken('user-2'),
      tokens_scopes: 'id,offline',
    };
    const jsonTokens = [jsonEntries.access, jsonEntries.refresh, jsonEntries.id_token];

    /**
     * A page opened over a localStorage whose keys can be listed. It holds `stored`, by default nothing;
     * `answer` is what the sign-in returns beside the access and refresh token, by default an ID token.
     */
    const openPage = ({
      stored = {},
      answer = { id_token: idToken() },
    }: {
      stored?: Record<string, string>;
      answer?: { id_token?: string };
    } = {}) => {
      const page = memoryStorage();
      for (const [key, value] of Object.entries(stored)) page.setItem(key, value);
      vi.stubGlobal('localStorage', page);
      const fetched: string[] = [];
      vi.stubGlobal(
        'fetch',
        vi.fn((url: string) => {
          fetched.push(url);
          return Promise.resolve(new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }));
        }),
      );
      vi.spyOn(AppAPI.prototype, 'getAppSettings').mockResolvedValue({ id: TEST_CONFIG.appId, pkce_enabled: false } as never);
      vi.spyOn(AuthAPI.prototype, 'logOut').mockResolvedValue({ status: 'ok' } as never);
      vi.spyOn(AuthAPI.prototype, 'signIn').mockImplementation(() =>
        Promise.resolve({ access_token: accessToken, refresh_token: refreshToken, ...answer } as never),
      );
      const open = () => {
        passflow?.dispose();
        passflow = new Passflow({
          ...TEST_CONFIG,
          refreshCoordination: 'none',
          tokenExchange: { enabled: true, callbackUrl: CALLBACK_URL, refreshUrl: REFRESH_URL },
        });
        return passflow;
      };
      const instance = open();
      return {
        instance,
        /** A new Passflow on the same storage, in place of the one before. */
        reopen: open,
        signIn: () => instance.signIn({ email: 'user@example.com', password: 'Password1!' }),
        fetchedFrom: (address: string) => fetched.filter((url) => url === address).length,
        storedMode: () => new StorageManager({ storage: page, appId: TEST_CONFIG.appId }).getDeliveryMode(),
        entries: () =>
          Array.from({ length: page.length }, (_, index) => page.key(index) ?? '').map((key) => [key, page.getItem(key) ?? '']),
      };
    };

    /** The keys that hold an access or refresh token. */
    const accessOrRefreshKeys = (entries: string[][]) =>
      entries
        .filter(
          ([key = '', value = '']) =>
            /(^|_)(access|refresh)$/.test(key) || value.includes(accessToken) || value.includes(refreshToken),
        )
        .map(([key]) => key);

    test('sign in, sign out and sign in again on the same page', async () => {
      const page = openPage();
      await page.signIn();
      expect(page.fetchedFrom(CALLBACK_URL)).toBe(1);
      await page.instance.logOut();

      await page.signIn();

      const entries = page.entries();
      expect(entries.some(([, value]) => value === idToken())).toBe(true);
      expect({
        callbacks: page.fetchedFrom(CALLBACK_URL),
        storedMode: page.storedMode(),
        accessOrRefreshKeys: accessOrRefreshKeys(entries),
      }).toEqual({ callbacks: 2, storedMode: TokenDeliveryMode.BFF, accessOrRefreshKeys: [] });
    });

    describe('BFF mode: setTokens() sets the delivery mode', () => {
      const allTokens = { access_token: accessToken, refresh_token: refreshToken, id_token: idToken() };
      const storedAfter = (page: ReturnType<typeof openPage>) => ({
        idTokenStored: page.entries().some(([, value]) => value === idToken()),
        storedMode: page.storedMode(),
        accessOrRefreshKeys: accessOrRefreshKeys(page.entries()),
      });
      const onlyIdToken = { idTokenStored: true, storedMode: TokenDeliveryMode.BFF, accessOrRefreshKeys: [] };

      test('after a sign-in and a sign-out on the same page: only the ID token is stored', async () => {
        const page = openPage();
        await page.signIn();
        await page.instance.logOut();

        page.instance.setTokens(allTokens);

        expect(storedAfter(page)).toEqual(onlyIdToken);
      });

      test('on a page opened with nothing stored: only the ID token is stored', () => {
        const page = openPage();

        page.instance.setTokens(allTokens);

        expect(storedAfter(page)).toEqual(onlyIdToken);
      });
    });

    test('a page opened with no ID token stored: the ID token is read and a call answered 401 is repeated', async () => {
      const page = openPage();
      const sent: InternalAxiosRequestConfig[] = [];
      const answer = unauthorizedTimes(1);
      const userClient = (page.instance as unknown as { userApi: { axiosClient: unknown } }).userApi.axiosClient as {
        instance: { defaults: { adapter: Adapter } };
      };
      userClient.instance.defaults.adapter = async (config) => {
        sent.push(config);
        return { ...(await answer(config)), data: [] };
      };

      await page.signIn();
      const tokens = await page.instance.getTokens();
      const outcome = await page.instance.getUserPasskeys().catch((error: unknown) => error);

      expect({ tokens, refreshes: page.fetchedFrom(REFRESH_URL), sent: sent.length, outcome }).toEqual({
        tokens: { id_token: idToken() },
        refreshes: 1,
        sent: 2,
        outcome: [],
      });
    });

    test('JSON-mode tokens are stored: a sign-in with an ID token removes them', async () => {
      const page = openPage({ stored: jsonEntries });

      await page.signIn();

      const kept = page.entries().filter(([, value = '']) => jsonTokens.includes(value));
      expect({ kept, tokens: await page.instance.getTokens() }).toEqual({ kept: [], tokens: { id_token: idToken() } });
    });

    test('JSON-mode tokens are stored: a sign-in without an ID token removes them, and a new Passflow has none', async () => {
      const page = openPage({ stored: jsonEntries, answer: {} });

      await page.signIn();

      const kept = page.entries().filter(([, value = '']) => jsonTokens.includes(value));
      const reopened = page.reopen();
      expect({ kept, cached: reopened.getCachedTokens(), tokens: await reopened.getTokens() }).toEqual({
        kept: [],
        cached: undefined,
        tokens: undefined,
      });
    });

    test('JSON-mode tokens are stored: opening the page leaves storage as it is', () => {
      const page = openPage({ stored: jsonEntries });

      expect(Object.fromEntries(page.entries())).toEqual(jsonEntries);
    });
  });
});
