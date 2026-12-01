/**
 * The address-change proof through the Passflow facade: asking for a proof code, a profile save
 * that carries the proof, and the typed refusals.
 * Real Axios interceptors and the real SDK event store run; no requests leave the test.
 */
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { APP_ID_HEADER_KEY } from '../../lib/constants';
import {
  ADDRESS_CHANGE_PROOF_REQUIRED_ERROR_ID,
  type AddressChangeProof,
  type AddressChangeProofResponse,
  Passflow,
  PassflowAddressChangeProofRequiredError,
  PassflowError,
  PassflowEvent,
  PassflowSendLimitError,
  PassflowSmsQuotaExceededError,
} from '../../lib/index';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';

const CONFIG = {
  ...TEST_CONFIG,
  url: 'https://passflow.example.test',
  keyStoragePrefix: '',
  parseQueryParams: false,
  refreshCoordination: 'none' as const,
};
const STORED_BEARER = 'Bearer ' + VALID_TOKENS.access_token;

const PROOF = '/v2/user/address-change/proof';
const PROFILE = '/user/profile';

const PROOF_REQUIRED_ID = 'error.user.address.change.proof.required';
const PROOF_REQUIRED_MESSAGE = 'Confirm the change with a code from your current address.';
const SMS_QUOTA_ID = 'error.2fa.sms.quota.exceeded';
const SMS_QUOTA_MESSAGE =
  'Too many text messages were sent to this account this month. Use another method or try again next month.';
const SEND_LIMIT_ID = 'error.2fa.rate_limit_exceeded';
const SEND_LIMIT_MESSAGE = 'Too many codes were requested. Try again later.';
const USER = { id: 'user-123', email: 'test@example.com', phone_number: '+15550001234' };

type Answer = { status: number; data: unknown; headers?: Record<string, string> };
type Request = InternalAxiosRequestConfig;

const ok = (data: unknown): Answer => ({ status: 200, data });
const refusal = (status: number, id: string, message: string, headers?: Record<string, string>): Answer => ({
  status,
  data: { error: { id, status, message, time: '2026-12-01T00:00:00Z' } },
  headers,
});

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

function setup(routes: Record<string, Answer>) {
  const requests: Request[] = [];
  const adapter: AxiosAdapter = async (config) => {
    requests.push(config);
    let reply: Answer | undefined;
    if (config.url === '/app/settings') reply = ok({ id: CONFIG.appId, pkce_enabled: false });
    else if (config.url !== undefined) reply = routes[config.url];
    if (!reply) throw new Error('Unexpected SDK request: ' + axios.getUri(config));
    const response = {
      config,
      data: JSON.parse(JSON.stringify(reply.data)) as unknown,
      headers: new AxiosHeaders(reply.headers ?? {}),
      status: reply.status,
      statusText: '',
    };
    if (reply.status >= 400) {
      throw new AxiosError('HTTP ' + reply.status, undefined, config, undefined, response);
    }
    return response;
  };
  const create = axios.create.bind(axios);
  vi.spyOn(axios, 'create').mockImplementation((config) => create({ ...config, adapter }));
  const passflow = new Passflow(CONFIG);
  instance = passflow;
  passflow.setTokens(VALID_TOKENS);
  return { passflow, requests };
}

function captureErrors(passflow: Passflow) {
  const events: unknown[] = [];
  passflow.subscribe({ onAuthChange: (_event, payload) => events.push(payload) }, [PassflowEvent.Error]);
  return events;
}

const onRoute = (requests: Request[], path: string) => requests.filter((request) => request.url === path);

function expectCall(request: Request, method: 'post' | 'patch', path: string, body: Record<string, unknown>) {
  expect(request.method).toBe(method);
  expect(axios.getUri(request)).toBe(CONFIG.url + path);
  expect(request.headers.get(APP_ID_HEADER_KEY)).toBe(CONFIG.appId);
  expect(request.headers.get('Authorization')).toBe(STORED_BEARER);
  expect(JSON.parse(request.data as string)).toEqual(body);
}

async function rejection(result: Promise<unknown>): Promise<unknown> {
  try {
    await result;
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to reject');
}

const SMS_PROOF: AddressChangeProof = { method: 'sms_otp', challenge_id: 'proof-1', code: '123456' };

const sendingCalls = [
  {
    label: 'requestAddressChangeProof',
    route: PROOF,
    operation: 'profile.address-proof',
    call: (pf: Passflow) => pf.requestAddressChangeProof('sms_otp'),
  },
  {
    label: 'updateProfile',
    route: PROFILE,
    operation: 'profile.update',
    call: (pf: Passflow) => pf.updateProfile({ phone_number: '+15550009999' }, SMS_PROOF),
  },
];

describe('REQ-14 requestAddressChangeProof', () => {
  test.each(['sms_otp', 'email_otp'] as const)(
    'TEST-23 %s posts exactly {method} with the stored access token and returns challenge_id and code_sent_to',
    async (method) => {
      const answer = { challenge_id: 'proof-1', code_sent_to: 'j***@e***.com' };
      const { passflow, requests } = setup({ [PROOF]: ok(answer) });
      const errors = captureErrors(passflow);

      const result: AddressChangeProofResponse = await passflow.requestAddressChangeProof(method);

      const sent = onRoute(requests, PROOF);
      expect(sent).toHaveLength(1);
      expectCall(sent[0], 'post', PROOF, { method });
      expect(result).toEqual(answer);
      expect(errors).toEqual([]);
    },
  );

  test('TEST-24 a 400 not_supported is a PassflowError with operation profile.address-proof', async () => {
    const { passflow } = setup({ [PROOF]: refusal(400, 'error.2fa.method.not_supported', 'Codes cannot go there.') });
    const errors = captureErrors(passflow);

    const error = await rejection(passflow.requestAddressChangeProof('email_otp'));

    expect(error).toBeInstanceOf(PassflowError);
    expect((error as PassflowError).id).toBe('error.2fa.method.not_supported');
    expect((error as PassflowError).message).toBe('Codes cannot go there.');
    expect(errors).toEqual([
      expect.objectContaining({ operation: 'profile.address-proof', code: 'error.2fa.method.not_supported' }),
    ]);
  });
});

describe('REQ-15 updateProfile carries a proof only when given', () => {
  test('TEST-25 without a proof the PATCH body is just the patch', async () => {
    const { passflow, requests } = setup({ [PROFILE]: ok(USER) });

    await passflow.updateProfile({ given_name: 'Jo' });

    const sent = onRoute(requests, PROFILE);
    expect(sent).toHaveLength(1);
    expectCall(sent[0], 'patch', PROFILE, { given_name: 'Jo' });
    expect(JSON.parse(sent[0].data as string)).not.toHaveProperty('proof');
  });

  test.each([
    { label: 'sms_otp', proof: { method: 'sms_otp', challenge_id: 'proof-1', code: '123456' } as AddressChangeProof },
    { label: 'email_otp', proof: { method: 'email_otp', challenge_id: 'proof-2', code: '654321' } as AddressChangeProof },
  ])('TEST-26 a $label proof goes with its challenge_id', async ({ proof }) => {
    const { passflow, requests } = setup({ [PROFILE]: ok(USER) });

    await passflow.updateProfile({ phone_number: '+15550009999' }, proof);

    const sent = onRoute(requests, PROFILE);
    expect(sent).toHaveLength(1);
    expectCall(sent[0], 'patch', PROFILE, { phone_number: '+15550009999', proof });
  });

  test.each([
    { label: 'totp', proof: { method: 'totp', code: '123456' } as AddressChangeProof },
    { label: 'recovery_codes', proof: { method: 'recovery_codes', code: 'AAAA-BBBB-CCCC' } as AddressChangeProof },
  ])('TEST-27 a $label proof goes without a challenge_id', async ({ proof }) => {
    const { passflow, requests } = setup({ [PROFILE]: ok(USER) });

    await passflow.updateProfile({ email: 'new@example.com' }, proof);

    const sent = onRoute(requests, PROFILE);
    expect(sent).toHaveLength(1);
    const body = JSON.parse(sent[0].data as string) as { proof: Record<string, unknown> };
    expectCall(sent[0], 'patch', PROFILE, { email: 'new@example.com', proof });
    expect(body.proof).not.toHaveProperty('challenge_id');
  });
});

describe('REQ-16 a change without a valid proof (403 error.user.address.change.proof.required)', () => {
  test('the exported id is the server wire id', () => {
    expect(ADDRESS_CHANGE_PROOF_REQUIRED_ERROR_ID).toBe(PROOF_REQUIRED_ID);
  });

  test('TEST-28 updateProfile rejects with PassflowAddressChangeProofRequiredError', async () => {
    const { passflow, requests } = setup({ [PROFILE]: refusal(403, PROOF_REQUIRED_ID, PROOF_REQUIRED_MESSAGE) });
    const errors = captureErrors(passflow);

    const error = await rejection(passflow.updateProfile({ email: 'new@example.com' }));

    expect(error).toBeInstanceOf(PassflowAddressChangeProofRequiredError);
    expect(error).toBeInstanceOf(PassflowError);
    const typed = error as PassflowAddressChangeProofRequiredError;
    expect(typed.id).toBe(PROOF_REQUIRED_ID);
    expect(typed.status).toBe(403);
    expect(typed.message).toBe(PROOF_REQUIRED_MESSAGE);
    expect(typed.name).toBe('PassflowAddressChangeProofRequiredError');
    expect(onRoute(requests, PROFILE)).toHaveLength(1);
    expect(errors).toEqual([expect.objectContaining({ operation: 'profile.update', code: PROOF_REQUIRED_ID })]);
    expect((errors[0] as { originalError?: unknown }).originalError).toBe(error);
  });
});

describe('REQ-17 send refusals on the proof calls', () => {
  test.each(sendingCalls)(
    'TEST-29 $label: 429 sms quota is PassflowSmsQuotaExceededError',
    async ({ route, operation, call }) => {
      const { passflow, requests } = setup({ [route]: refusal(429, SMS_QUOTA_ID, SMS_QUOTA_MESSAGE) });
      const errors = captureErrors(passflow);

      const error = await rejection(call(passflow));

      expect(error).toBeInstanceOf(PassflowSmsQuotaExceededError);
      expect(error).toBeInstanceOf(PassflowError);
      const typed = error as PassflowSmsQuotaExceededError;
      expect(typed.id).toBe(SMS_QUOTA_ID);
      expect(typed.status).toBe(429);
      expect(typed.message).toBe(SMS_QUOTA_MESSAGE);
      expect(onRoute(requests, route)).toHaveLength(1);
      expect(errors).toEqual([expect.objectContaining({ operation, code: SMS_QUOTA_ID })]);
    },
  );

  test.each(sendingCalls)(
    'TEST-30 $label: 429 send limit is PassflowSendLimitError with retryAfter',
    async ({ route, call }) => {
      const { passflow, requests } = setup({
        [route]: refusal(429, SEND_LIMIT_ID, SEND_LIMIT_MESSAGE, { 'retry-after': '30' }),
      });

      const error = await rejection(call(passflow));

      expect(error).toBeInstanceOf(PassflowSendLimitError);
      expect(error).toBeInstanceOf(PassflowError);
      const typed = error as PassflowSendLimitError;
      expect(typed.id).toBe(SEND_LIMIT_ID);
      expect(typed.status).toBe(429);
      expect(typed.message).toBe(SEND_LIMIT_MESSAGE);
      expect(typed.retryAfter).toBe(30);
      expect(onRoute(requests, route)).toHaveLength(1);
    },
  );
});
