/**
 * Errors the SDK passes on carry no request data: a rejected `AxiosError` that reaches the caller,
 * and the same error on the `Error` event, hold no request body, no request headers and no request
 * object. The request itself still goes out whole.
 * Real Axios interceptors and the real SDK event store run; no requests leave the test.
 */
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { Passflow, PassflowEvent } from '../../lib/index';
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
    requests.push(config);
    const answer = (status: number, data: unknown) => ({
      config,
      data,
      headers: new AxiosHeaders({ 'content-type': 'application/json' }),
      status,
      statusText: '',
    });
    if (config.url === '/app/settings') return answer(200, { id: CONFIG.appId, pkce_enabled: false });
    if (config.url === '/auth/login') return answer(200, PENDING);
    if (config.url !== failing) throw new Error('Unexpected SDK request: ' + axios.getUri(config));
    if (failure === 'timeout') {
      throw new AxiosError('timeout of 1000ms exceeded', AxiosError.ECONNABORTED, config, {});
    }
    const response = answer(429, {
      error: { id: 'error.unrelated.limit', status: 429, message: 'Slow down.', time: '2026-12-01T00:00:00Z' },
    });
    throw new AxiosError('HTTP 429', AxiosError.ERR_BAD_REQUEST, config, {}, response);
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
