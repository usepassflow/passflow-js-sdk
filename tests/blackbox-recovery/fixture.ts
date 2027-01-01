import { webcrypto } from 'node:crypto';
import { URLSearchParams } from 'node:url';
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders } from 'axios';
import { afterEach, beforeEach, expect, vi } from 'vitest';
import {
  type AccountRecoveryProof,
  type AccountRecoveryResult,
  type AppSettings,
  Passflow,
  type PassflowConfig,
  PassflowError,
  PassflowEvent,
  type PassflowOperation,
  type PlatformAdapter,
} from '../../lib';

export const path = {
  settings: '/app/settings',
  login: '/auth/login',
  me: '/user/me',
  account: '/user/2fa/status',
  refresh: '/auth/refresh',
  reset: '/auth/password/change',
  exchange: '/auth/pkce_exchange',
  validate: '/auth/validate',
  loginFactor: '/auth/2fa/verify',
  info: '/auth/session/info',
  issue: '/v2/user/2fa/setup/start',
  start: '/auth/recovery/start',
  admin: '/auth/recovery/admin-request',
  verify: '/auth/recovery/verify',
  send: '/auth/recovery/second-factor/send',
  prove: '/auth/recovery/second-factor/verify',
  passkeyStart: '/auth/recovery/passkey/start',
  passkeyComplete: '/auth/recovery/passkey/complete',
  password: '/auth/recovery/password',
};

export const APP = 'recovery-app';
export const API = 'https://api.passflow.example';
export const RP = 'app.example';
export const USER = { id: 'fixture-person', email: 'person@example.com' };
export const credentials = { email: USER.email, password: 'fixture-previous-password' };
export const password = 'fixture-replacement-password-A5!';
export const emailProof = { method: 'email_code', recovery_id: 'recovery-id-a', code: '67439018' } as const;
export const factorProof = { method: 'totp', code: '489271' } as const;
export const pendingSignIn = { tfa_token: 'fixture.signin.factor', challenge_id: 'signin-factor', requires_2fa: true };
export const sessions = { first: 'first.recovery.fixture', second: 'second.recovery.fixture' };
export const ended = 'error.recovery.session.ended';
export const started = { recovery_id: emailProof.recovery_id, expires_in: 600, code_length: 8 };
export const setup = { next: 'set_up', expires_in: 600, set_up: ['passkey', 'password'], recovery_codes_left: 7 };
export const factor = {
  next: 'second_factor',
  expires_in: 600,
  second_factors: [{ method: 'totp' }, { method: 'sms_otp', sent_to: '+61*****12' }, { method: 'email_otp' }],
};
export const sentCode = { challenge_id: 'second-factor-id', expires_in: 90, code_length: 6, sent_to: '+61*****12' };

export function finish(set_up: AccountRecoveryResult['set_up']): AccountRecoveryResult {
  return { status: 'recovered', set_up, removed: ['passkey', 'password', 'google'], recovery_codes_left: 6 };
}

export const ceremony = {
  challenge_id: 'registration-challenge',
  publicKey: {
    challenge: 'c2VydmVyLWNoYWxsZW5nZQ',
    rp: { id: RP, name: 'Recovery fixture' },
    user: { id: 'dXNlci1pZA', name: USER.email, displayName: 'Fixture person' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
    excludeCredentials: [{ type: 'public-key', id: 'b2xkLWNyZWRlbnRpYWw', transports: ['usb'] }],
    timeout: 73_000,
  },
};

type Register = NonNullable<PlatformAdapter['passkeys']>['startRegistration'];

export const passkeyData: NonNullable<Awaited<ReturnType<Register>>> = {
  id: 'bmV3LWNyZWRlbnRpYWw',
  rawId: 'bmV3LWNyZWRlbnRpYWw',
  type: 'public-key',
  clientExtensionResults: {},
  response: { attestationObject: 'YXR0ZXN0YXRpb24', clientDataJSON: 'Y2xpZW50' },
};

export function tokens(tag = 'original', accessLifetime = 7200) {
  const iat = Math.floor(Date.now() / 1000);
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const token = (type: string) =>
    [
      encode({ alg: 'none', typ: 'JWT' }),
      encode({
        type,
        sub: USER.id,
        sid: 'fixture-login',
        iat,
        exp: iat + (type === 'access' ? accessLifetime : 7200),
        iss: API,
        aud: [APP],
        acr: '2',
        jti: tag,
      }),
      'c2ln',
    ].join('.');
  return {
    access_token: token('access'),
    refresh_token: token('refresh'),
    id_token: token('id_token'),
    scopes: ['openid', 'offline', 'id'],
  };
}

export function hostedInfo() {
  const now = Math.floor(Date.now() / 1000);
  return { sub: USER.id, app_id: APP, acr: '1', amr: ['pwd'], auth_time: now, expires_at: now + 900 };
}

type Answer = { status: number; data?: unknown; headers?: Record<string, string> };
type Wire = { url: URL; method: string; headers: Headers; body: unknown; credentials: boolean };
type Route = Answer | ((request: Wire) => Answer | Promise<Answer>);

export const ok = (data: unknown): Answer => ({ status: 200, data });
export const network = { status: 0 };
export const refusal = (status: number, id: string, headers?: Record<string, string>): Answer => ({
  status,
  data: { error: { id, status, message: 'The request was refused.', time: new Date().toISOString(), location: '/auth' } },
  headers,
});

const clients: Passflow[] = [];
const originalAdapter = axios.defaults.adapter;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
  vi.setSystemTime(new Date('2030-01-01T00:00:00Z'));
  vi.stubGlobal('URLSearchParams', URLSearchParams);
  vi.stubGlobal('crypto', webcrypto);
});

afterEach(() => {
  for (const sdk of clients.splice(0)) sdk.dispose();
  axios.defaults.adapter = originalAdapter;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function decode(data: unknown): unknown {
  if (typeof data !== 'string' || !data) return data || undefined;
  try {
    return JSON.parse(data) as unknown;
  } catch {
    return data;
  }
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

export function world(options: { settings?: Partial<AppSettings>; hosted?: boolean; register?: Register } = {}) {
  const requests: Wire[] = [];
  const navigations: string[] = [];
  const platformWrites: { key: string; value: string }[] = [];
  const routes = new Map<string, Route>([
    [path.settings, ok({ id: APP, pkce_enabled: false, bot_mode: 'bot_friendly', ...options.settings })],
  ]);
  const reply = (uri: string, answer: Route) => {
    routes.set(uri, answer);
  };
  const send = async (request: Wire) => {
    requests.push(request);
    const route = routes.get(request.url.pathname);
    if (!route) throw new Error(`Unexpected HTTP request: ${request.method} ${request.url.pathname}`);
    return typeof route === 'function' ? route(request) : route;
  };
  const adapter: AxiosAdapter = async (config) => {
    const headers = new Headers();
    for (const [name, value] of Object.entries(config.headers.toJSON())) headers.set(name, String(value));
    const answer = await send({
      url: new URL(axios.getUri(config), API),
      method: (config.method ?? 'get').toUpperCase(),
      headers,
      body: decode(config.data),
      credentials: config.withCredentials === true,
    });
    if (!answer.status) throw new AxiosError('Network Error', AxiosError.ERR_NETWORK, config);
    const response = {
      config,
      data: answer.data,
      status: answer.status,
      statusText: '',
      headers: new AxiosHeaders(answer.headers ?? {}),
    };
    if (answer.status >= 400) throw new AxiosError('Request refused', AxiosError.ERR_BAD_REQUEST, config, {}, response);
    return response;
  };
  axios.defaults.adapter = adapter;
  const fetcher: typeof fetch = async (input, init) => {
    const request = new Request(input instanceof Request ? input : new URL(String(input), API), init);
    const answer = await send({
      url: new URL(request.url),
      method: request.method,
      headers: request.headers,
      body: decode(await request.text()),
      credentials: request.credentials === 'include',
    });
    if (!answer.status) throw new TypeError('Failed to fetch');
    const headers = new Headers(answer.headers);
    if (!headers.has('content-type')) headers.set('content-type', 'application/json');
    const body = headers.get('content-type')?.startsWith('text/plain') ? String(answer.data) : JSON.stringify(answer.data);
    return new Response(body, { status: answer.status, headers });
  };
  vi.stubGlobal('fetch', fetcher);

  const page = new URL('/reset', options.hosted ? API : `https://${RP}`);
  const platform: PlatformAdapter = {
    storage: {
      getItem: (key) => localStorage.getItem(key),
      setItem: (key, value) => {
        platformWrites.push({ key, value });
        localStorage.setItem(key, value);
      },
      removeItem: (key) => localStorage.removeItem(key),
    },
    getCurrentUrl: () => page,
    navigateTo: (url) => {
      navigations.push(url);
    },
    replaceUrl: (url) => {
      navigations.push(url);
    },
    openAuthUrl: async () => {
      throw new Error('Unexpected auth window');
    },
    onForeground: () => () => {},
    onBackground: () => () => {},
    onBeforeUnload: () => () => {},
    isInForeground: () => true,
    passkeys: {
      startRegistration: options.register ?? (async () => passkeyData),
      startAuthentication: async () => {
        throw new Error('Unexpected passkey authentication');
      },
    },
    btoa: (value) => Buffer.from(value, 'binary').toString('base64'),
    atob: (value) => Buffer.from(value, 'base64').toString('binary'),
    cookiesSupported: () => true,
    getDeviceType: () => 'web',
  };

  function open(config?: Partial<PassflowConfig>) {
    const sdk = new Passflow({
      appId: APP,
      url: API,
      scopes: ['openid', 'offline', 'id'],
      hostedSession: options.hosted,
      platform,
      parseQueryParams: false,
      refreshCoordination: 'none',
      ...config,
    });
    clients.push(sdk);
    const events: { event: PassflowEvent; payload: unknown }[] = [];
    sdk.subscribe({ onAuthChange: (event, payload) => events.push({ event, payload }) });
    return {
      sdk,
      events,
      of: (event: PassflowEvent) => events.filter((entry) => entry.event === event).map((entry) => entry.payload),
    };
  }

  const main = open();
  const wire = (uri: string) => requests.filter(({ url }) => url.pathname === uri);
  return {
    ...main,
    open,
    requests,
    navigations,
    platformWrites,
    reply,
    wire,
    post(uri: string, body: unknown, bearer?: string) {
      const sent = wire(uri);
      const request = sent[sent.length - 1];
      if (!request) throw new Error(`Expected POST ${uri}`);
      expect(request.method).toBe('POST');
      expect(request.url.origin).toBe(API);
      expect(request.headers.get('content-type')).toMatch(/^application\/json\b/i);
      expect(request.body).toEqual(body);
      if (bearer !== undefined) expect(request.headers.get('authorization')).toBe(`Bearer ${bearer}`);
      return request;
    },
    hold(uri: string) {
      const entered = deferred<Wire>();
      const answer = deferred<Answer>();
      reply(uri, (request) => {
        entered.resolve(request);
        return answer.promise;
      });
      return {
        observed: (pending: Promise<unknown>) =>
          Promise.race([
            entered.promise,
            pending.then(() => {
              throw new Error(`Call finished before reaching ${uri}`);
            }),
          ]),
        release: answer.resolve,
      };
    },
  };
}

export type World = ReturnType<typeof world>;

export async function begin(
  h: World,
  session = sessions.first,
  step: typeof setup | typeof factor = setup,
  proof: AccountRecoveryProof = emailProof,
) {
  h.reply(path.verify, ok({ ...step, recovery_session: session }));
  await expect(h.sdk.recovery.verify(proof)).resolves.toEqual(step);
}

export async function arrangePendingSignIn(h: World) {
  h.reply(path.login, ok(pendingSignIn));
  await expect(h.sdk.signIn(credentials)).resolves.toMatchObject(pendingSignIn);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  h.events.length = 0;
}

export async function rejected(call: Promise<unknown>): Promise<unknown> {
  try {
    await call;
  } catch (error) {
    return error;
  }
  throw new Error('Expected the call to reject');
}

export async function expectEnded(h: World, invoke: () => Promise<unknown> = () => h.sdk.recovery.sendSecondFactor('sms_otp')) {
  const count = h.requests.length;
  const error = await rejected(invoke());
  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id: ended, status: 401 });
  expect(h.requests).toHaveLength(count);
}

export function expectOneError(h: World, operation: PassflowOperation, code?: string) {
  expect(h.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation, ...(code ? { code } : {}) })]);
}

export function expectNoAuthEvents(h: World) {
  for (const event of [
    PassflowEvent.SignIn,
    PassflowEvent.Register,
    PassflowEvent.SignOut,
    PassflowEvent.SessionExpired,
    PassflowEvent.RefreshStart,
    PassflowEvent.Refresh,
  ]) {
    expect(h.of(event), event).toEqual([]);
  }
}

// Inspect Error.cause and other non-enumerable fields, not just the JSON view of an Error.
export function expectNoSecrets(value: unknown, secrets: readonly string[]) {
  const seen = new WeakSet<object>();
  const visit = (item: unknown): void => {
    if (typeof item === 'string') {
      for (const secret of secrets) expect(item.includes(secret), 'credential leaked').toBe(false);
    } else if (typeof item === 'object' && item !== null && !seen.has(item)) {
      seen.add(item);
      for (const key of Object.getOwnPropertyNames(item)) {
        visit(key);
        visit((item as Record<string, unknown>)[key]);
      }
    }
  };
  visit(value);
}
