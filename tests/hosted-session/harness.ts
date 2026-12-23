import axios, { AxiosError } from 'axios';
import { afterEach, expect, vi } from 'vitest';
import { type Passflow, type PassflowConfig, PassflowEvent } from '../../lib';
import { GOOGLE_TOKEN } from '../helpers/google-native';
import { fault, harness, PATH, serialiseAll, type Request as WireRequest } from '../helpers/pkce-harness';

vi.hoisted(() => {
  if (typeof window !== 'undefined') return;
  for (const name of ['localStorage', 'sessionStorage']) {
    const items = new Map<string, string>();
    Object.defineProperty(globalThis, name, {
      configurable: true,
      value: {
        getItem: (key: string) => items.get(key) ?? null,
        setItem: (key: string, value: string) => items.set(key, String(value)),
        removeItem: (key: string) => items.delete(key),
        clear: () => items.clear(),
      },
    });
  }
});

export const INFO = '/auth/session/info';
export const LOGIN = '/auth/login';
export const ACCOUNT = '/user/2fa/status';
export const SERVER = 'https://api.passflow.cloud';
export const APP = 'test-app-id';
export const SESSION_APP = 'login-app';
export const REQUIRED = 'error.api.hosted_session.required';
export const INVALID = 'error.api.request.token.invalid';
export const UNSUPPORTED = 'error.hosted_session.unsupported';
export const HOSTED = { hosted_session: true, sign_in_method: 'password' } as const;
export const INFO_BODY = {
  sub: 'hosted-person',
  acr: '1',
  amr: ['pwd'],
  methods: ['totp'],
  auth_time: 1700000000,
  expires_at: 1702592000,
  app_id: SESSION_APP,
};
export const CREDENTIALS = { email: 'qa@example.com', password: 'fixture-password' };

const clients: Passflow[] = [];
afterEach(() => {
  for (const sdk of clients.splice(0)) sdk.twoFactor.clearPartialAuthState();
});

export const errorBody = (id: string, status: number) => ({
  error: { id, status, message: id, time: '2026-01-01T00:00:00Z', location: ACCOUNT },
});

export const failure = (status: number, id = 'error.fixture.request_failed') => fault('http', status, errorBody(id, status));

export function observe(sdk: Passflow) {
  const events: { event: PassflowEvent; payload: unknown; authenticated: boolean; state: unknown }[] = [];
  sdk.subscribe({
    onAuthChange: (event, payload) => {
      events.push({ event, payload, authenticated: sdk.isAuthenticated(), state: sdk.hostedSession?.state });
    },
  });
  return events;
}

export function hosted(options: { pkce?: boolean; url?: string; config?: Partial<PassflowConfig> } = {}) {
  const h = harness({
    pkce: options.pkce ?? false,
    url: options.url,
    config: { hostedSession: true, keyStoragePrefix: '', ...options.config },
  });
  const platform = { ...h.platform, identityCredentials: { get: async () => GOOGLE_TOKEN } };
  const wireHeaders = new WeakMap<WireRequest, Record<string, string>>();
  const adapter = axios.getAdapter(axios.defaults.adapter);
  axios.defaults.adapter = async (request) => {
    try {
      return await adapter(request);
    } catch (error) {
      const headers = wireHeaders.get(request);
      if (headers && error instanceof AxiosError && error.response) error.response.headers = headers;
      throw error;
    }
  };
  const client = (config?: Partial<PassflowConfig>) => {
    const { sdk } = h.client({ platform, ...config });
    clients.push(sdk);
    return { sdk, events: observe(sdk) };
  };
  const main = client();
  for (const path of [
    PATH.complete,
    PATH.status,
    PATH.info,
    PATH.decide,
    LOGIN,
    '/auth/validate',
    '/auth/2fa/verify',
    '/auth/2fa/recovery',
    '/user/logout',
    '/user/me',
  ]) {
    h.reply(path, undefined);
  }
  h.reply(INFO, INFO_BODY);
  h.reply(PATH.exchange, HOSTED);
  const httpError =
    (status: number, data: unknown, headers: Record<string, string> = {}) =>
    (request: WireRequest) => {
      wireHeaders.set(request, headers);
      return fault('http', status, data);
    };
  return {
    ...h,
    ...main,
    platform,
    client,
    session: main.sdk.hostedSession!,
    pkce: options.pkce ?? false,
    httpError,
    replyError(path: string, status: number, data: unknown, headers: Record<string, string> = {}) {
      h.reply(path, httpError(status, data, headers));
    },
    paths: () => h.requests.map((request) => new URL(request.url ?? '', SERVER).pathname),
  };
}

export type HostedHarness = ReturnType<typeof hosted>;

export function expectHeaders(headers: { get(name: string): unknown }, app: string = APP, csrf = '1') {
  expect(headers.get('X-Passflow-ClientID')).toBe(app);
  expect(headers.get('X-Passflow-CSRF')).toBe(csrf);
  expect(headers.get('X-Passflow-DeviceID')).toEqual(expect.any(String));
  expect(String(headers.get('X-Passflow-DeviceID'))).not.toBe('');
  expect(headers.get('Authorization') ?? undefined).toBeUndefined();
}

export function recordWrites(h: HostedHarness) {
  const extra: { store: string; key: string; value: unknown }[] = [];
  const setItem = Storage.prototype.setItem;
  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(function (this: Storage, key, value) {
    extra.push({ store: this === sessionStorage ? 'sessionStorage' : 'Storage', key, value });
    setItem.call(this, key, value);
  });
  const platformSet = h.platform.storage.setItem!;
  vi.spyOn(h.platform.storage, 'setItem').mockImplementation((key, value) => {
    extra.push({ store: 'platform', key, value });
    platformSet.call(h.platform.storage, key, value);
  });
  const cookie = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie')?.set;
  if (cookie) {
    vi.spyOn(Document.prototype, 'cookie', 'set').mockImplementation(function (this: Document, value) {
      extra.push({ store: 'cookie', key: value.split('=')[0], value });
      cookie.call(this, value);
    });
  }
  if (typeof IDBObjectStore !== 'undefined') {
    for (const method of ['put', 'add'] as const) {
      const write = IDBObjectStore.prototype[method];
      vi.spyOn(IDBObjectStore.prototype, method).mockImplementation(function (this: IDBObjectStore, value, key) {
        extra.push({ store: 'IndexedDB', key: this.name, value });
        return write.call(this, value, key);
      });
    }
  }
  return () => [...extra, ...h.writes.map((write) => ({ store: 'localStorage', ...write }))];
}

export function expectNoSecrets(writes: ReturnType<ReturnType<typeof recordWrites>>, secrets: string[]) {
  for (const write of writes) {
    for (const secret of secrets) expect(serialiseAll(write.value), write.key).not.toContain(secret);
  }
}

export function fetchWire(allowed: readonly string[], answer: (request: Request) => Response | Promise<Response>) {
  const requests: Request[] = [];
  const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    requests.push(request);
    if (!allowed.includes(request.url)) throw new Error('Unexpected fetch: ' + request.method + ' ' + request.url);
    return answer(request);
  };
  return { fetch, requests };
}

export const upgradeHeader = 'Bearer error="insufficient_user_authentication", acr_values="2"';

export const surfaces = ['core axios', 'withAuth', 'attachAuth', 'createClient', 'hostedSession.fetch'] as const;
export type Surface = (typeof surfaces)[number];

export function accountCall(
  h: HostedHarness,
  surface: Surface,
  fetcher: ReturnType<typeof fetchWire>,
  url = SERVER + ACCOUNT,
  headers?: Record<string, string>,
  origins?: string[],
): Promise<unknown> {
  switch (surface) {
    case 'core axios':
      return h.sdk.getTwoFactorStatus();
    case 'withAuth':
      return h.sdk.withAuth(fetcher.fetch, { origins })(url, { headers });
    case 'attachAuth': {
      const client = axios.create();
      const detach = h.sdk.attachAuth(client, { origins });
      return client.get(url, { headers }).finally(detach);
    }
    case 'createClient':
      return h.sdk.createClient({}, { origins }).get(url, { headers });
    case 'hostedSession.fetch':
      vi.stubGlobal('fetch', fetcher.fetch);
      return h.session.fetch(ACCOUNT, { headers });
  }
}

export const unexpectedFetch = () =>
  fetchWire([], (request) => {
    throw new Error('Unexpected fetch: ' + request.url);
  });
