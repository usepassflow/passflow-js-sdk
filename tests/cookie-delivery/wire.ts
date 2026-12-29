import { webcrypto } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { URLSearchParams } from 'node:url';
import axios, { type AxiosAdapter, AxiosError } from 'axios';
import { afterEach, beforeEach, expect, vi } from 'vitest';
import { Passflow, type PassflowConfig, PassflowEvent, type PassflowEventPayload, type PlatformAdapter } from '../../lib';
import { GOOGLE_TOKEN } from '../helpers/google-native';
import { createFakeChannelHub, createFakeLockManager, createSharedStorage, createVirtualClock, settle } from '../refresh/fakes';

export const APP = 'cookie-qa';
export const PAGE =
  window.location.origin === 'null'
    ? 'https://app.example.test/account/index'
    : new URL('/account/index', window.location.href).href;
export const HOST = 'https://auth.example.test';
export const LOGIN = '/auth/login';
export const SETTINGS = '/app/settings';
export const ME = '/user/me';
export const REFRESH = '/auth/refresh';
export const LOGOUT = '/auth/logout';
export const STATUS = '/user/2fa/status';
export const JOIN = '/user/tenant/join';
export const EXCHANGE = '/auth/pkce_exchange';
export const INVALID = 'error.api.request.token.invalid';
export const DENIED = 'error.api.origin.not.allowed';
export const BLOCKED = 'error.token.blocked';
export const ENDED = 'error.token.access_ended';
export const CSRF = 'X-Passflow-CSRF';
export const USER = { id: 'qa-user', email: 'qa@example.test' };
export const PASSWORD = { email: USER.email, password: 'qa-password' };
export const SESSION = 'cookie-session';
export const SCOPES = ['id', 'offline', 'openid'];
const EPOCH = 1_900_000_000_000;

export function jwt(extra: Record<string, unknown> = {}) {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return [
    encode({ alg: 'none', typ: 'JWT' }),
    encode({
      sub: USER.id,
      aud: [APP],
      iss: HOST,
      sid: SESSION,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 7200,
      type: 'id_token',
      acr: '1',
      ...extra,
    }),
    'c2ln',
  ].join('.');
}

export function pair(app = APP) {
  return {
    access_token: jwt({ aud: [app], type: 'access', jti: `access-${app}` }),
    refresh_token: jwt({ aud: [app], type: 'refresh', jti: `refresh-${app}` }),
    id_token: jwt({ aud: [app] }),
    scopes: [...SCOPES],
  };
}

export function cookie(id = jwt(), fields: Record<string, unknown> = {}) {
  return {
    token_delivery: 'cookie',
    cookies: ['access', 'refresh'],
    expires_in: 900,
    token_type: 'Bearer',
    id_token: id,
    ...fields,
  };
}

type Answer = { status: number; data?: unknown; headers?: Record<string, string> };
export const ok = (data: unknown): Answer => ({ status: 200, data });
export const empty = (): Answer => ({ status: 204 });
export const network = { status: 0 };
export const fault = (status: number, id = 'error.qa.http'): Answer => ({
  status,
  data: { error: { id, message: id, status, time: '2030-01-01T00:00:00Z', location: '/' } },
});

export type RequestOnWire = {
  url: URL;
  method: string;
  headers: Headers;
  credentials: RequestCredentials | undefined;
  body: unknown;
  /** Only for a `fetch`: the browser finishes it after the page is gone. */
  keepalive?: boolean;
  at: number;
};
type Route = Answer | ((request: RequestOnWire) => Answer | Promise<Answer>);

function decode(input: unknown) {
  if (typeof input !== 'string') return input;
  try {
    return JSON.parse(input) as unknown;
  } catch {
    return input;
  }
}

const originalAdapter = axios.defaults.adapter;
const clients = new Set<Passflow>();
const bases = new Set<HTMLBaseElement>();

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
  vi.setSystemTime(EPOCH);
  vi.stubGlobal('URLSearchParams', URLSearchParams);
  vi.stubGlobal('crypto', webcrypto);
  vi.stubGlobal('isSecureContext', true);
  sessionStorage.clear();
  localStorage.clear();
});

afterEach(async () => {
  for (const sdk of clients) sdk.dispose();
  clients.clear();
  for (const base of bases) base.remove();
  bases.clear();
  axios.defaults.adapter = originalAdapter;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
  await settle();
});

export function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

export function observe<T>(promise: Promise<T>) {
  const result: { state: 'pending' | 'fulfilled' | 'rejected'; value?: T; error?: unknown } = { state: 'pending' };
  promise.then(
    (value) => Object.assign(result, { state: 'fulfilled', value }),
    (error: unknown) => Object.assign(result, { state: 'rejected', error }),
  );
  return result;
}

export async function until(predicate: () => boolean, description: string) {
  for (let i = 0; i < 100 && !predicate(); i++) {
    await vi.advanceTimersByTimeAsync(0);
    await delay(5);
  }
  expect(predicate(), description).toBe(true);
}

export function world(options: { pkce?: boolean; coordinated?: boolean; settings?: Route; page?: string; host?: string } = {}) {
  const host = options.host ?? HOST;
  const clock = createVirtualClock();
  const locks = createFakeLockManager(clock);
  const hub = createFakeChannelHub(clock);
  const storage = createSharedStorage(clock);
  const requests: RequestOnWire[] = [];
  const writes: string[] = [];
  const routes = new Map<string, Route>();
  const queued = new Map<string, Route[]>();
  const jar = new Set<string>();
  const base = document.createElement('base');
  base.href = options.page ?? PAGE;
  document.head.prepend(base);
  bases.add(base);

  const reply = (key: string, answer: Route) => routes.set(key, answer);
  const queue = (key: string, ...answers: Route[]) => queued.set(key, answers);
  const wire = (key: string) =>
    requests.filter((request) => (key.startsWith('/') ? request.url.pathname === key : request.url.href === key));
  reply(
    SETTINGS,
    options.settings ??
      ok({
        id: APP,
        pkce_enabled: options.pkce ?? false,
        type: 'web',
        bot_mode: 'bot_friendly',
      }),
  );
  reply(ME, (request) => (request.credentials === 'include' && jar.has('access') ? ok(USER) : fault(401, INVALID)));
  reply(STATUS, ok({ enabled: false }));

  async function send(request: RequestOnWire): Promise<Answer> {
    requests.push(request);
    const path = request.url.pathname;
    const key = routes.has(request.url.href) || queued.has(request.url.href) ? request.url.href : path;
    const route = queued.get(key)?.shift() ?? routes.get(key);
    if (!route) throw new Error(`Unexpected HTTP request: ${request.method} ${request.url}`);
    const answer = typeof route === 'function' ? await route(request) : route;
    const delivered = answer.status >= 200 && answer.status < 300;
    if (delivered && request.credentials === 'include' && request.url.origin === host) {
      const cookies = (answer.data as { cookies?: string[] } | undefined)?.cookies ?? [];
      for (const name of cookies) jar.add(name);
      if (path === LOGOUT || (request.method === 'DELETE' && path === `/user/sessions/${SESSION}`)) jar.clear();
    }
    return answer;
  }

  const adapter: AxiosAdapter = async (config) => {
    const headers = new Headers();
    for (const [name, value] of Object.entries(config.headers.toJSON())) headers.set(name, String(value));
    const url = new URL(axios.getUri(config), document.baseURI);
    const answer = await send({
      url,
      headers,
      method: (config.method ?? 'get').toUpperCase(),
      credentials: config.withCredentials === true ? 'include' : undefined,
      body: decode(config.data),
      at: Date.now(),
    });
    const response = {
      config,
      data: answer.data,
      status: answer.status,
      statusText: '',
      headers: answer.headers ?? {},
    };
    if (!answer.status) throw new AxiosError('Network Error', 'ERR_NETWORK', config);
    if (answer.status >= 400) throw new AxiosError('Request failed', 'ERR_BAD_REQUEST', config, undefined, response);
    return response;
  };
  axios.defaults.adapter = adapter;

  const fetchStub: typeof fetch = async (input, init) => {
    const request = new Request(input instanceof Request ? input : new URL(String(input), document.baseURI), init);
    const answer = await send({
      url: new URL(request.url),
      method: request.method,
      headers: request.headers,
      credentials: request.credentials,
      body: decode(await request.text()),
      keepalive: request.keepalive,
      at: Date.now(),
    });
    if (!answer.status) throw new TypeError('Failed to fetch');
    return new Response(answer.data === undefined ? null : JSON.stringify(answer.data), {
      status: answer.status,
      headers: { 'Content-Type': 'application/json', ...answer.headers },
    });
  };
  vi.stubGlobal('fetch', fetchStub);

  let nextTab = 0;
  function open(config: Partial<PassflowConfig> = {}, device: 'web' | 'ios' | 'android' = 'web') {
    const id = `tab-${++nextTab}`;
    const view = storage.view(id);
    const navigations: string[] = [];
    const replacements: string[] = [];
    const popups: string[] = [];
    const wakeListeners = new Set<() => void>();
    const leaveListeners = new Set<() => void>();
    let page = new URL(options.page ?? PAGE);
    let popupAnswer = { callbackSearch: '?code=qa-code', callbackHash: '' };
    const platform: PlatformAdapter = {
      storage: {
        getItem: (key) => view.getItem?.(key) ?? null,
        setItem: (key, value) => {
          writes.push(value);
          view.setItem?.(key, value);
        },
        removeItem: (key) => view.removeItem?.(key),
      },
      storageSharedAcrossTabs: true,
      getCurrentUrl: () => ({
        href: page.href,
        origin: page.origin,
        hostname: page.hostname,
        pathname: page.pathname,
        hash: page.hash,
        search: page.search,
      }),
      replaceUrl: (url) => {
        replacements.push(url);
        page = new URL(url, page);
      },
      navigateTo: (url) => {
        navigations.push(url);
      },
      openAuthUrl: async (url) => {
        popups.push(url);
        return popupAnswer;
      },
      onForeground: (listener) => {
        wakeListeners.add(listener);
        return () => wakeListeners.delete(listener);
      },
      onBackground: () => () => {},
      onBeforeUnload: () => () => {},
      onPageHide: (listener) => {
        leaveListeners.add(listener);
        return () => leaveListeners.delete(listener);
      },
      isInForeground: () => true,
      passkeys: {
        startAuthentication: async () => ({
          id: 'assertion',
          rawId: 'assertion',
          type: 'public-key',
          clientExtensionResults: {},
          response: { authenticatorData: 'data', clientDataJSON: 'data', signature: 'signature' },
        }),
        startRegistration: async () => ({
          id: 'credential',
          rawId: 'credential',
          type: 'public-key',
          clientExtensionResults: {},
          response: { attestationObject: 'data', clientDataJSON: 'data' },
        }),
      },
      identityCredentials: { get: async () => GOOGLE_TOKEN },
      btoa: (value) => Buffer.from(value, 'binary').toString('base64'),
      atob: (value) => Buffer.from(value, 'base64').toString('binary'),
      cookiesSupported: () => true,
      getDeviceType: () => device,
    };
    const sdk = new Passflow({
      url: host,
      appId: APP,
      scopes: [...SCOPES],
      parseQueryParams: false,
      platform,
      refreshCoordination: options.coordinated
        ? {
            locks: locks.forTab(id),
            channel: hub.channel(id),
            tabId: id,
            clock: { ...clock.scheduler(id), now: () => Date.now() },
            onStorageChange: storage.storageEvents(id),
          }
        : 'none',
      ...config,
    });
    clients.add(sdk);
    const events: { event: PassflowEvent; payload: unknown }[] = [];
    sdk.subscribe({
      onAuthChange: (event, payload) => {
        events.push({ event, payload });
      },
    });
    return {
      sdk,
      events,
      navigations,
      replacements,
      popups,
      /** The tab comes to the foreground. */
      wake() {
        for (const listener of [...wakeListeners]) listener();
      },
      /** The page is left: a navigation, a reload or a closed tab. */
      leave() {
        for (const listener of [...leaveListeners]) listener();
      },
      land(url: string) {
        page = new URL(url, page);
      },
      popup(answer: typeof popupAnswer) {
        popupAnswer = answer;
      },
      of<E extends PassflowEvent>(event: E) {
        return events.filter((entry) => entry.event === event).map((entry) => entry.payload as PassflowEventPayload[E]);
      },
      close() {
        sdk.dispose();
        clients.delete(sdk);
      },
    };
  }

  async function advance(ms = 0) {
    await settle();
    await vi.advanceTimersByTimeAsync(ms);
    await clock.advance(ms, () => settle());
    await settle();
  }

  async function signIn(tab: ReturnType<typeof open>, id = jwt(), fields: Record<string, unknown> = {}) {
    reply(LOGIN, ok(cookie(id, fields)));
    await tab.sdk.signIn(PASSWORD);
    expect(tab.sdk.isAuthenticated()).toBe(true);
    return id;
  }

  return { open, reply, queue, requests, wire, jar, advance, signIn, fetch: fetchStub, storage, writes, base };
}

export function expectCookie(request: RequestOnWire | undefined, csrf = '1') {
  if (!request) throw new Error('Expected a cookie request');
  expect(request.credentials).toBe('include');
  expect(request.headers.get(CSRF)).toBe(csrf);
  expect(request.headers.has('X-CSRF-Token')).toBe(false);
  expect(request.headers.has('Authorization')).toBe(false);
}

export function expectNoEnd(tab: ReturnType<ReturnType<typeof world>['open']>) {
  expect(tab.of(PassflowEvent.SessionExpired)).toEqual([]);
  expect(tab.of(PassflowEvent.SignOut)).toEqual([]);
}
