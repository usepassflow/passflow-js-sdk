/**
 * Errors the SDK passes on carry no request data: a rejected `AxiosError` that reaches the caller,
 * and the same error on the `Error` event, hold no request body, no request headers and no request
 * object. The request itself still goes out whole.
 * Real Axios interceptors and the real SDK event store run; no requests leave the test.
 */
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { AxiosClient } from '../../lib/api/axios-client';
import { Passflow, PassflowError, PassflowEvent } from '../../lib/index';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';

const CONFIG = {
  ...TEST_CONFIG,
  url: 'https://passflow.example.test',
  keyStoragePrefix: '',
  parseQueryParams: false,
  refreshCoordination: 'none' as const,
};
const PENDING = { requires_2fa: true, tfa_token: 'pending.2fa.token', challenge_id: 'challenge-1' };

/** Values that only the request body carries; none may show up on the error. */
const CODE = '918273';
const PHONE = '+15550009999';

type Failure = 'untyped-429' | 'timeout';
type Request = InternalAxiosRequestConfig;

let instance: Passflow | undefined;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  instance?.dispose();
  instance = undefined;
  vi.restoreAllMocks();
});

function setup(failing: string, failure: Failure) {
  const requests: Request[] = [];
  const adapter: AxiosAdapter = async (config) => {
    requests.push({ ...config, headers: new AxiosHeaders(config.headers) });
    const answer = (status: number, data: unknown) => ({
      config,
      data,
      headers: new AxiosHeaders({ 'content-type': 'application/json' }),
      status,
      statusText: '',
    });
    if (config.url === failing) {
      if (failure === 'timeout') {
        throw new AxiosError('timeout of 1000ms exceeded', AxiosError.ECONNABORTED, config, {});
      }
      const response = answer(
        429,
        failing === '/auth/login'
          ? { error: { id: 'error.unrelated.limit' } }
          : { error: { id: 'error.unrelated.limit', status: 429, message: 'Slow down.', time: '2026-12-01T00:00:00Z' } },
      );
      throw new AxiosError('HTTP 429', AxiosError.ERR_BAD_REQUEST, config, {}, response);
    }
    if (config.url === '/app/settings') return answer(200, { id: CONFIG.appId, pkce_enabled: false });
    if (config.url === '/auth/login') return answer(200, PENDING);
    throw new Error('Unexpected SDK request: ' + axios.getUri(config));
  };
  const create = axios.create.bind(axios);
  vi.spyOn(axios, 'create').mockImplementation((config) => create({ ...config, adapter }));
  const passflow = new Passflow(CONFIG);
  instance = passflow;
  const events: Array<{ originalError?: unknown }> = [];
  passflow.subscribe({ onAuthChange: (_event, payload) => events.push(payload as never) }, [PassflowEvent.Error]);
  return { passflow, requests, events };
}

async function rejection(result: Promise<unknown>): Promise<unknown> {
  try {
    await result;
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to reject');
}

function expectNoRequestData(error: unknown, secrets: string[]) {
  expect(axios.isAxiosError(error)).toBe(true);
  const e = error as AxiosError;
  expect(e.config?.data).toBeUndefined();
  expect(e.config?.headers?.get('Authorization')).toBeUndefined();
  expect(e.request).toBeUndefined();
  if (e.response) {
    expect(e.response.config).toBe(e.config);
    expect(e.response.request).toBeUndefined();
  }
  const serialized = JSON.stringify(e.toJSON());
  for (const secret of secrets) expect(serialized).not.toContain(secret);
}

const cases = [
  {
    label: 'updateProfile',
    route: '/user/profile',
    secrets: [CODE, PHONE, VALID_TOKENS.access_token],
    run: async (passflow: Passflow) => {
      passflow.setTokens(VALID_TOKENS);
      return passflow.updateProfile(
        { phone_number: PHONE },
        { method: 'sms_otp', challenge_id: 'proof-challenge', code: CODE },
      );
    },
  },
  {
    label: 'completeRecoveryCodesByCode',
    route: '/v2/user/2fa/setup/complete',
    secrets: [CODE, VALID_TOKENS.access_token],
    run: async (passflow: Passflow) => {
      passflow.setTokens(VALID_TOKENS);
      return passflow.twoFactor.completeRecoveryCodesByCode('setup-1', CODE);
    },
  },
  {
    label: 'verifyV2',
    route: '/v2/auth/2fa/verify',
    secrets: [CODE, PENDING.tfa_token],
    run: async (passflow: Passflow) => {
      await passflow.signIn({ email: 'hello@example.com', password: 'test-password' });
      return passflow.twoFactor.verifyV2({ challenge_id: 'challenge-2', method: 'sms_otp', response: CODE });
    },
  },
];

describe.each(cases)('$label failing with an untyped error', ({ route, secrets, run }) => {
  test.each(['untyped-429', 'timeout'] as const)(
    '%s: the thrown error and the Error event hold no request data',
    async (failure) => {
      const { passflow, requests, events } = setup(route, failure);

      const error = await rejection(run(passflow));

      expectNoRequestData(error, secrets);
      expect(events.length).toBeGreaterThan(0);
      for (const event of events) {
        expect(event.originalError).toBe(error);
      }

      // The request that went out was whole.
      const sent = requests.filter((request) => request.url === route);
      expect(sent).toHaveLength(1);
      expect(String(sent[0]?.data)).toContain(CODE);
      expect(sent[0]?.headers.get('Authorization')).toBeTruthy();
    },
  );
});

describe('REQ-4 sign-in request data stays out of errors', () => {
  test.each(['untyped-429', 'timeout'] as const)(
    '%s: sends the login once and rejects and emits without exposing credentials',
    async (failure) => {
      const route = '/auth/login';
      const email = 'signin-redaction@example.test';
      const password = 'signin-password-7f53';
      const { passflow, requests, events } = setup(route, failure);

      const error = await rejection(passflow.signIn({ email, password }));

      function expectRedacted(candidate: unknown) {
        expectNoRequestData(candidate, [email, password]);
        const config = (candidate as AxiosError).config;
        const serialized = JSON.stringify(config);
        expect(serialized).not.toContain(email);
        expect(serialized).not.toContain(password);
        expect(Object.keys(AxiosHeaders.from(config?.headers).toJSON())).toHaveLength(0);
      }

      expectRedacted(error);
      const raw = error as AxiosError<{ error: { id: string } }>;
      expect(raw.config?.url).toBe(route);
      expect(raw.config?.method).toBe('post');
      if (failure === 'untyped-429') {
        expect(raw.response?.status).toBe(429);
        expect(raw.response?.data.error.id).toBe('error.unrelated.limit');
      }

      expect(events.length).toBeGreaterThan(0);
      for (const event of events) {
        expectRedacted(event.originalError);
        expect(event.originalError).toBe(error);
      }

      const sent = requests.filter((request) => request.url === route);
      expect(sent).toHaveLength(1);
      expect(sent[0].method).toBe('post');
      expect(JSON.parse(sent[0].data as string)).toMatchObject({ email });
    },
  );
});

describe('a credential in the request path stays out of the error', () => {
  const SECRET = 'link-secret-4f2a9c';

  function client(answer: 'passflow-404' | 'untyped-429') {
    const sent: string[] = [];
    const adapter: AxiosAdapter = async (config) => {
      sent.push(axios.getUri(config));
      const path = new URL(axios.getUri(config)).pathname;
      const status = answer === 'passflow-404' ? 404 : 429;
      const data =
        answer === 'passflow-404'
          ? { error: { id: 'error.not.found', status, message: 'Not found.', location: path, time: '2026-12-01T00:00:00Z' } }
          : { error: { id: 'error.unrelated.limit', status, message: 'Slow down.', time: '2026-12-01T00:00:00Z' } };
      const response = { config, data, headers: new AxiosHeaders(), status, statusText: '' };
      throw new AxiosError('HTTP ' + status, AxiosError.ERR_BAD_REQUEST, config, {}, response);
    };
    const create = axios.create.bind(axios);
    vi.spyOn(axios, 'create').mockImplementation((config) => create({ ...config, adapter }));
    return { api: new AxiosClient(CONFIG), sent };
  }

  test.each([
    ['/auth/2fa-setup/' + SECRET, '/auth/2fa-setup/:token'],
    ['/cli/auth/status/' + SECRET, '/cli/auth/status/:sessionId'],
  ])('%s: a PassflowError location and an AxiosError url hold the placeholder', async (path, placeholder) => {
    const typed = client('passflow-404');
    const passflowError = await rejection(typed.api.get(path));
    expect(passflowError).toBeInstanceOf(PassflowError);
    expect((passflowError as PassflowError).location).toBe(placeholder);
    expect(JSON.stringify(passflowError)).not.toContain(SECRET);
    expect(typed.sent).toEqual([CONFIG.url + path]);

    vi.restoreAllMocks();
    const raw = client('untyped-429');
    const axiosError = await rejection(raw.api.post(path, { any: 'body' }));
    expect(axios.isAxiosError(axiosError)).toBe(true);
    expect((axiosError as AxiosError).config?.url).toBe(placeholder);
    expect(JSON.stringify((axiosError as AxiosError).toJSON())).not.toContain(SECRET);
    // The request that went out kept its path.
    expect(raw.sent).toEqual([CONFIG.url + path]);
  });

  test('a path without a credential is kept as it is', async () => {
    const { api } = client('passflow-404');
    const error = await rejection(api.get('/user/passkey/passkey-1'));
    expect((error as PassflowError).location).toBe('/user/passkey/passkey-1');
  });
});
