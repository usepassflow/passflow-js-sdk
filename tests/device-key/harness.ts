/**
 * Device-key test bench: a real `Passflow` over a stubbed axios transport, a fresh fake IndexedDB
 * per test and Node's WebCrypto. Tests read the wire, the events, the platform storage and the
 * IndexedDB record through the store's own API.
 */
import 'fake-indexeddb/auto';
import { createHash, webcrypto } from 'node:crypto';
import { setTimeout as realDelay } from 'node:timers/promises';
import { URLSearchParams as NativeURLSearchParams } from 'node:url';
import axios, { type AxiosAdapter, AxiosError, type InternalAxiosRequestConfig } from 'axios';
import { IDBFactory } from 'fake-indexeddb';
import { afterEach, beforeEach, expect, vi } from 'vitest';
import { createDeviceKeyStore, type DeviceKeyRecord, type DeviceKeyStore } from '../../lib/device-key/store';
import { Passflow } from '../../lib/passflow';
import { type ErrorPayload, PassflowEvent } from '../../lib/store';
import { createMockPlatform } from '../helpers/mock-platform';
import { jwt } from '../refresh/jwt';

export const APP_ID = 'qa-app';
export const URL_BASE = 'https://passflow.invalid';
export const PROOF_HEADER = 'x-passflow-device-proof';
export const DEVICE_ID_HEADER = 'x-passflow-deviceid';
export const CHALLENGE_PATH = '/auth/device/challenge';
export const ENROL_PATH = '/user/device/key';
export const REFRESH_PATH = '/auth/refresh';
export const LOGIN_PATH = '/auth/login';
export const PASSKEY_COMPLETE_PATH = '/auth/passkey/authenticate/complete';
export const VERIFY_2FA_PATH = '/auth/2fa/verify';
export const PENDING_2FA = { requires_2fa: true, tfa_token: 'tfa.jwt.token', challenge_id: 'c-1' };
export const CREDENTIALS = { email: 'qa@example.com', password: 'Password123!' };
export const SCOPES = ['id', 'offline', 'openid'];

/** The documented database name: `passflow_device_key`, or `<prefix>_passflow_device_key`. */
export const dbNameFor = (prefix?: string) => (prefix ? `${prefix}_passflow_device_key` : 'passflow_device_key');

// ---------------------------------------------------------------- tokens

const SUB = 'qa-user';
const SID = 'qa-session';
let issued = 0;

export type Pair = { access_token: string; refresh_token: string; id_token: string; scopes: string[] };

/** A token pair of one session; a higher `iat` is a newer pair of the same session. */
export function pairAt(iat: number): Pair {
  issued += 1;
  const common = { sub: SUB, sid: SID, iat, aud: [APP_ID], iss: URL_BASE };
  return {
    access_token: jwt({ ...common, exp: 4_102_444_800, jti: `access-${issued}`, type: 'access' }),
    refresh_token: jwt({ ...common, exp: 4_102_444_800, jti: `refresh-${issued}`, type: 'refresh' }),
    id_token: jwt({ ...common, exp: 4_102_444_800, jti: `id-${issued}`, type: 'id' }),
    scopes: [...SCOPES],
  };
}

export const claimsOf = (token: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'));

/** The next pair of the session the given refresh token belongs to. */
export const successorOf = (refreshToken: string): Pair => pairAt(Number(claimsOf(refreshToken).iat) + 1);

/** A cookie-delivery token answer: only the ID token travels in the body. */
export function cookieAnswer(refreshChallenge?: string) {
  issued += 1;
  return {
    id_token: jwt({
      sub: SUB,
      sid: SID,
      aud: [APP_ID],
      iat: 1_700_000_000 + issued,
      exp: 4_102_444_800,
      jti: `cookie-id-${issued}`,
      type: 'id',
    }),
    csrf_token: `csrf-${issued}`,
    token_delivery: 'cookie',
    scopes: [...SCOPES],
    ...(refreshChallenge === undefined ? {} : { refresh_challenge: refreshChallenge }),
  };
}

/** Independent reference: base64url (no padding) of SHA-256 of the UTF-8 bytes. */
export const sha256Base64Url = (value: string) => createHash('sha256').update(value, 'utf8').digest('base64url');

// ---------------------------------------------------------------- proofs

export type DecodedProof = {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signature: Uint8Array;
  signingInput: string;
};

export function decodeProof(proof: string): DecodedProof {
  const parts = proof.split('.');
  expect(parts).toHaveLength(3);
  const [h, p, s] = parts as [string, string, string];
  return {
    header: JSON.parse(Buffer.from(h, 'base64url').toString('utf8')),
    payload: JSON.parse(Buffer.from(p, 'base64url').toString('utf8')),
    signature: new Uint8Array(Buffer.from(s, 'base64url')),
    signingInput: `${h}.${p}`,
  };
}

/** Verifies the JWS with the public key in its own header, as the server does. */
export async function verifyProof(proof: string): Promise<boolean> {
  const decoded = decodeProof(proof);
  const key = await webcrypto.subtle.importKey(
    'jwk',
    decoded.header.jwk as webcrypto.JsonWebKey,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  return webcrypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    decoded.signature,
    new TextEncoder().encode(decoded.signingInput),
  );
}

// ---------------------------------------------------------------- key store

export async function generateKey(): Promise<Pick<DeviceKeyRecord, 'keyPair' | 'jwk'>> {
  const keyPair = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'sign',
    'verify',
  ])) as unknown as CryptoKeyPair;
  const full = await webcrypto.subtle.exportKey('jwk', keyPair.publicKey as unknown as webcrypto.CryptoKey);
  return { keyPair, jwk: { kty: 'EC', crv: 'P-256', x: full.x as string, y: full.y as string } };
}

/** Puts a key record in place before the SDK runs, through the store's own API. */
export async function seedKey(options: { enrolled: boolean; prefix?: string }): Promise<DeviceKeyStore> {
  const store = createDeviceKeyStore(dbNameFor(options.prefix));
  await store.ensure(generateKey);
  if (options.enrolled) await store.markEnrolled();
  return store;
}

export const keyStore = (prefix?: string) => createDeviceKeyStore(dbNameFor(prefix));

// ---------------------------------------------------------------- async helpers

/** Yields real macrotasks (fake IndexedDB runs on setImmediate) and fake timers at 0 ms. */
export async function settle(rounds = 30): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise<void>((resolve) => setImmediate(resolve));
    if (vi.isFakeTimers()) await vi.advanceTimersByTimeAsync(0);
  }
}

/**
 * Yields until `check` holds; fails the test when it never does. Returns as soon as it holds.
 * WebCrypto signs on a worker thread, so a proof takes real time, not a number of event-loop
 * turns: each round yields one real millisecond (node:timers, untouched by fake timers), for
 * about 5 s at most.
 */
export async function until(check: () => boolean | Promise<boolean>, rounds = 5000): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    if (await check()) return;
    await realDelay(1);
    if (vi.isFakeTimers()) await vi.advanceTimersByTimeAsync(0);
  }
  expect(await check(), 'the observable result never settled').toBe(true);
}

export const FAKE_NOW = 1_900_000_000_000;

/** Fake clock for the refresh retry schedule. setImmediate stays real for IndexedDB. */
export function useFakeClock(): void {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
  vi.setSystemTime(FAKE_NOW);
}

export async function advance(ms: number): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
  await settle();
}

// ---------------------------------------------------------------- wire

export type Recorded = {
  method: string;
  path: string;
  headers: Record<string, string>;
  data: unknown;
  withCredentials: boolean | undefined;
};

export type Fault = { fault: true; status: number; data?: unknown };
export const fault = (status: number, data?: unknown): Fault => ({ fault: true, status, data });
export const apiError = (id: string, status: number): Fault =>
  fault(status, { error: { id, message: id, status, location: '/', time: '2026-12-03T00:00:00Z' } });
export const networkDown = { network: true } as const;

type Answer = unknown;
type Reply = Answer | ((request: Recorded) => Answer | Promise<Answer>);

const headerMap = (request: InternalAxiosRequestConfig): Record<string, string> => {
  const raw = request.headers as unknown as { toJSON?: () => Record<string, unknown> } & Record<string, unknown>;
  const flat = typeof raw?.toJSON === 'function' ? raw.toJSON() : { ...(raw ?? {}) };
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(flat)) if (v !== undefined && v !== null && v !== false) out[k.toLowerCase()] = String(v);
  return out;
};

const safeJson = (value: unknown) => {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
};

export const bearerOf = (request: Recorded | undefined) => request?.headers.authorization?.replace(/^Bearer\s+/i, '');
export const proofOf = (request: Recorded | undefined) => request?.headers[PROOF_HEADER];

const clients: Passflow[] = [];
const originalAdapter = axios.defaults.adapter;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  vi.stubGlobal('URLSearchParams', NativeURLSearchParams);
  vi.stubGlobal('crypto', webcrypto);
  vi.stubGlobal('indexedDB', new IDBFactory());
});

afterEach(async () => {
  for (const sdk of clients.splice(0)) sdk.dispose();
  axios.defaults.adapter = originalAdapter;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

export type BenchOptions = {
  deviceKey?: boolean;
  keyStoragePrefix?: string;
  config?: Record<string, unknown>;
  storage?: Map<string, string>;
};

export function bench(options: BenchOptions = {}) {
  const requests: Recorded[] = [];
  const replies = new Map<string, Reply>();
  const queues = new Map<string, Reply[]>();
  const items = options.storage ?? new Map<string, string>();
  let challenges = 0;

  replies.set('/app/settings', { pkce_enabled: false });
  replies.set(CHALLENGE_PATH, () => {
    challenges += 1;
    return { challenge: `challenge-${challenges}`, expires_in: 120 };
  });
  replies.set(LOGIN_PATH, () => ({ ...pairAt(1_700_000_000) }));
  replies.set('/auth/passkey/authenticate/start', { challenge_id: 'pk-auth', publicKey: { challenge: 'ch', rpId: 'rp' } });
  replies.set(PASSKEY_COMPLETE_PATH, () => ({ ...pairAt(1_700_000_000) }));
  replies.set(VERIFY_2FA_PATH, () => ({ success: true, ...pairAt(1_700_000_000) }));
  replies.set(ENROL_PATH, { status: 'ok' });
  replies.set(REFRESH_PATH, (request: Recorded) => {
    const sent = bearerOf(request);
    return sent ? successorOf(sent) : cookieAnswer();
  });
  replies.set('/user/logout', { status: 'ok' });

  const adapter: AxiosAdapter = async (request) => {
    const path = new URL(request.url ?? '', URL_BASE).pathname;
    const recorded: Recorded = {
      method: (request.method ?? 'get').toUpperCase(),
      path,
      headers: headerMap(request),
      data: safeJson(request.data),
      withCredentials: request.withCredentials,
    };
    requests.push(recorded);
    const queue = queues.get(path);
    let answer: unknown = queue?.length ? queue.shift() : replies.get(path);
    if (typeof answer === 'function') answer = await (answer as (r: Recorded) => unknown)(recorded);
    if (answer && typeof answer === 'object' && 'network' in answer) {
      throw new AxiosError('Network Error', 'ERR_NETWORK', request);
    }
    if (answer && typeof answer === 'object' && 'fault' in answer) {
      const f = answer as Fault;
      throw new AxiosError(
        'Request failed',
        'ERR_BAD_REQUEST',
        request,
        {},
        {
          status: f.status,
          statusText: 'Failure',
          data: f.data ?? {},
          headers: {},
          config: request,
        },
      );
    }
    return { data: answer ?? {}, status: 200, statusText: 'OK', headers: {}, config: request };
  };
  axios.defaults.adapter = adapter;

  const platform = createMockPlatform({
    storage: {
      getItem: (key: string) => items.get(key) ?? null,
      setItem: (key: string, value: string) => {
        items.set(key, String(value));
      },
      removeItem: (key: string) => {
        items.delete(key);
      },
    },
    passkeys: {
      startRegistration: vi.fn().mockResolvedValue({ id: 'reg-id', rawId: 'reg-id', type: 'public-key', response: {} }),
      startAuthentication: vi.fn().mockResolvedValue({ id: 'auth-id', rawId: 'auth-id', type: 'public-key', response: {} }),
    },
  });

  const sdk = new Passflow({
    url: URL_BASE,
    appId: APP_ID,
    scopes: [...SCOPES],
    parseQueryParams: false,
    refreshCoordination: 'none',
    platform,
    ...(options.deviceKey === undefined ? {} : { deviceKey: options.deviceKey }),
    ...(options.keyStoragePrefix ? { keyStoragePrefix: options.keyStoragePrefix } : {}),
    ...(options.config ?? {}),
  } as ConstructorParameters<typeof Passflow>[0]);
  clients.push(sdk);

  const events: Array<{ event: PassflowEvent; payload: unknown }> = [];
  sdk.subscribe({ onAuthChange: (event, payload) => events.push({ event, payload }) });

  return {
    sdk,
    platform,
    requests,
    events,
    items,
    reply: (path: string, reply: Reply) => replies.set(path, reply),
    queue: (path: string, ...answers: Reply[]) => queues.set(path, answers),
    wire: (path: string) => requests.filter((r) => r.path === path),
    withProof: () => requests.filter((r) => r.headers[PROOF_HEADER] !== undefined),
    of: (event: PassflowEvent) => events.filter((e) => e.event === event).map((e) => e.payload),
    errors: () => events.filter((e) => e.event === PassflowEvent.Error).map((e) => e.payload as ErrorPayload),
    /** True when any value in the platform storage contains `text`. */
    stores: (text: string) => [...items.values()].some((value) => value.includes(text)),
    clear: () => {
      requests.length = 0;
      events.length = 0;
    },
  };
}

export type Bench = ReturnType<typeof bench>;

/** Settles a promise into an outcome without an unhandled rejection. */
export function observe<T>(promise: Promise<T>) {
  const out: { status: 'pending' | 'resolved' | 'rejected'; value?: T; error?: unknown } = { status: 'pending' };
  promise.then(
    (value) => {
      out.status = 'resolved';
      out.value = value;
    },
    (error: unknown) => {
      out.status = 'rejected';
      out.error = error;
    },
  );
  return out;
}
