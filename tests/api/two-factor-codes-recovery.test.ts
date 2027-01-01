/**
 * Recovery codes for a user whose second factor is an emailed or texted code: setup start and
 * complete on the wire, the step-up refusal with its RFC 9470 challenge, and the typed send refusals.
 * Real Axios interceptors and the real SDK event store run; no requests leave the test.
 */
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { APP_ID_HEADER_KEY } from '../../lib/constants';
import {
  Passflow,
  PassflowError,
  PassflowEvent,
  PassflowRecoveryCodesStepUpRequiredError,
  PassflowSendLimitError,
  PassflowSmsQuotaExceededError,
  RECOVERY_CODES_STEP_UP_REQUIRED_ERROR_ID,
  type TwoFactorRecoveryCodesByCodeCompleteResponse,
  type TwoFactorRecoveryCodesByCodeStartResponse,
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

const START = '/v2/user/2fa/setup/start';
const COMPLETE = '/v2/user/2fa/setup/complete';

const STEP_UP_ID = 'error.2fa.recovery_codes.step_up_required';
const STEP_UP_MESSAGE = 'Sign in again with your second factor to manage recovery codes.';
const STEP_UP_HEADER = 'Bearer error="insufficient_user_authentication", acr_values="2"';
const SMS_QUOTA_ID = 'error.2fa.sms.quota.exceeded';
const SMS_QUOTA_MESSAGE =
  'Too many text messages were sent to this account this month. Use another method or try again next month.';
const SEND_LIMIT_ID = 'error.2fa.rate_limit_exceeded';
const SEND_LIMIT_MESSAGE = 'Too many codes were requested. Try again later.';
const CODES = [
  'AAAA-BBBB-CCCC',
  'DDDD-EEEE-FFFF',
  'GGGG-HHHH-JJJJ',
  'KKKK-MMMM-NNNN',
  'PPPP-QQQQ-RRRR',
  'SSSS-TTTT-UUUU',
  'VVVV-WWWW-XXXX',
  'YYYY-ZZZZ-2222',
];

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

function expectPost(request: Request, path: string, body: Record<string, unknown>) {
  expect(request.method).toBe('post');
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

const recoveryCalls = [
  {
    label: 'startRecoveryCodesByCode',
    route: START,
    operation: '2fa.recovery-codes.start',
    call: (pf: Passflow) => pf.twoFactor.startRecoveryCodesByCode('sms_otp'),
  },
  {
    label: 'completeRecoveryCodesByCode',
    route: COMPLETE,
    operation: '2fa.recovery-codes.complete',
    call: (pf: Passflow) => pf.twoFactor.completeRecoveryCodesByCode('setup-1', '123456'),
  },
];

describe('REQ-10 startRecoveryCodesByCode', () => {
  test.each(['sms_otp', 'email_otp'] as const)(
    'TEST-15 via %s posts method recovery_codes and via with the stored access token',
    async (via) => {
      const answer = { setup_id: 'setup-1', method: 'recovery_codes', code_sent_to: 'j***@e***.com' };
      const { passflow, requests } = setup({ [START]: ok(answer) });

      const result: TwoFactorRecoveryCodesByCodeStartResponse = await passflow.twoFactor.startRecoveryCodesByCode(via);

      const sent = onRoute(requests, START);
      expect(sent).toHaveLength(1);
      expectPost(sent[0], START, { method: 'recovery_codes', via });
      expect(result).toEqual(answer);
      expect(result.setup_id).toBe('setup-1');
      expect(result.code_sent_to).toBe('j***@e***.com');
    },
  );
});

describe('REQ-11 completeRecoveryCodesByCode', () => {
  test('TEST-16 posts method, setup_id and code and returns the new recovery codes', async () => {
    const answer = { confirmed: true, recovery_codes: CODES };
    const { passflow, requests } = setup({ [COMPLETE]: ok(answer) });
    const errors = captureErrors(passflow);

    const result: TwoFactorRecoveryCodesByCodeCompleteResponse = await passflow.twoFactor.completeRecoveryCodesByCode(
      'setup-1',
      '123456',
    );

    const sent = onRoute(requests, COMPLETE);
    expect(sent).toHaveLength(1);
    expectPost(sent[0], COMPLETE, { method: 'recovery_codes', setup_id: 'setup-1', code: '123456' });
    expect(result.confirmed).toBe(true);
    expect(result.recovery_codes).toEqual(CODES);
    expect(errors).toEqual([]);
  });
});

describe('REQ-12 the step-up refusal (403 error.2fa.recovery_codes.step_up_required)', () => {
  test('the exported id is the server wire id', () => {
    expect(RECOVERY_CODES_STEP_UP_REQUIRED_ERROR_ID).toBe(STEP_UP_ID);
  });

  test.each(recoveryCalls)(
    'TEST-17 $label rejects with the challenge read from WWW-Authenticate',
    async ({ route, operation, call }) => {
      const { passflow, requests } = setup({
        [route]: refusal(403, STEP_UP_ID, STEP_UP_MESSAGE, { 'www-authenticate': STEP_UP_HEADER }),
      });
      const errors = captureErrors(passflow);

      const error = await rejection(call(passflow));

      expect(error).toBeInstanceOf(PassflowRecoveryCodesStepUpRequiredError);
      expect(error).toBeInstanceOf(PassflowError);
      const typed = error as PassflowRecoveryCodesStepUpRequiredError;
      expect(typed.id).toBe(STEP_UP_ID);
      expect(typed.status).toBe(403);
      expect(typed.message).toBe(STEP_UP_MESSAGE);
      expect(typed.name).toBe('PassflowRecoveryCodesStepUpRequiredError');
      expect(typed.challenge).toMatchObject({ acrValues: '2', requiredLevel: 2, status: 403 });
      expect(onRoute(requests, route)).toHaveLength(1);
      expect(errors).toEqual([expect.objectContaining({ operation, code: STEP_UP_ID })]);
      expect((errors[0] as { originalError?: unknown }).originalError).toBe(error);
    },
  );

  test.each(recoveryCalls)('TEST-18 $label without the header still asks for level 2', async ({ route, call }) => {
    const { passflow } = setup({ [route]: refusal(403, STEP_UP_ID, STEP_UP_MESSAGE) });

    const error = await rejection(call(passflow));

    expect(error).toBeInstanceOf(PassflowRecoveryCodesStepUpRequiredError);
    expect(error).toBeInstanceOf(PassflowError);
    const typed = error as PassflowRecoveryCodesStepUpRequiredError;
    expect(typed.message).toBe(STEP_UP_MESSAGE);
    expect(typed.challenge).toMatchObject({ acrValues: '2', requiredLevel: 2 });
  });

  test('TEST-19 another 403 on setup is not the step-up error', async () => {
    const { passflow } = setup({ [START]: refusal(403, 'error.forbidden', 'forbidden') });

    const error = await rejection(passflow.twoFactor.startRecoveryCodesByCode('email_otp'));

    expect(error).toBeInstanceOf(PassflowError);
    expect(error).not.toBeInstanceOf(PassflowRecoveryCodesStepUpRequiredError);
    expect((error as PassflowError).id).toBe('error.forbidden');
  });
});

describe('REQ-13 send refusals on recovery-code setup', () => {
  test.each(recoveryCalls)(
    'TEST-20 $label: 429 sms quota is PassflowSmsQuotaExceededError',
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

  test.each(recoveryCalls)(
    'TEST-21 $label: 429 send limit is PassflowSendLimitError with retryAfter',
    async ({ route, call }) => {
      const { passflow, requests } = setup({
        [route]: refusal(429, SEND_LIMIT_ID, SEND_LIMIT_MESSAGE, { 'retry-after': '45' }),
      });

      const error = await rejection(call(passflow));

      expect(error).toBeInstanceOf(PassflowSendLimitError);
      expect(error).toBeInstanceOf(PassflowError);
      const typed = error as PassflowSendLimitError;
      expect(typed.id).toBe(SEND_LIMIT_ID);
      expect(typed.status).toBe(429);
      expect(typed.message).toBe(SEND_LIMIT_MESSAGE);
      expect(typed.retryAfter).toBe(45);
      expect(onRoute(requests, route)).toHaveLength(1);
    },
  );

  test('TEST-22 another 429 id on setup start is not typed and stays the raw AxiosError', async () => {
    const { passflow } = setup({ [START]: refusal(429, 'error.rate_limit.exceeded', 'slow down') });

    const error = await rejection(passflow.twoFactor.startRecoveryCodesByCode('sms_otp'));

    expect(error).not.toBeInstanceOf(PassflowSmsQuotaExceededError);
    expect(error).not.toBeInstanceOf(PassflowSendLimitError);
    expect((error as { isAxiosError?: boolean }).isAxiosError).toBe(true);
  });
});

describe('issueRecoveryCodes, without a code', () => {
  const answer = { confirmed: true, recovery_codes: CODES };

  test('posts only the method with the stored access token and returns the codes', async () => {
    const { passflow, requests } = setup({ [START]: ok(answer) });
    const errors = captureErrors(passflow);

    expect(await passflow.twoFactor.issueRecoveryCodes()).toEqual(answer);

    const sent = onRoute(requests, START);
    expect(sent).toHaveLength(1);
    expectPost(sent[0], START, { method: 'recovery_codes' });
    expect(errors).toEqual([]);
  });

  test.each([
    { name: 'no header', headers: undefined, maxAge: 600 },
    { name: 'a header without max_age', headers: { 'www-authenticate': STEP_UP_HEADER }, maxAge: 600 },
    { name: 'a header with max_age', headers: { 'www-authenticate': STEP_UP_HEADER + ', max_age="300"' }, maxAge: 300 },
  ])('the refusal asks for a recent login ($name)', async ({ headers, maxAge }) => {
    const { passflow } = setup({ [START]: refusal(403, STEP_UP_ID, STEP_UP_MESSAGE, headers) });
    const errors = captureErrors(passflow);

    const error = await rejection(passflow.twoFactor.issueRecoveryCodes());

    expect(error).toBeInstanceOf(PassflowRecoveryCodesStepUpRequiredError);
    expect(error).toMatchObject({
      id: STEP_UP_ID,
      status: 403,
      message: STEP_UP_MESSAGE,
      challenge: { acrValues: '2', requiredLevel: 2, status: 403, maxAge },
    });
    expect(errors).toEqual([expect.objectContaining({ operation: '2fa.recovery-codes.issue', code: STEP_UP_ID })]);
    expect((errors[0] as { originalError?: unknown }).originalError).toBe(error);
  });

  test('the calls with a code keep a challenge without maxAge', async () => {
    const { passflow } = setup({ [START]: refusal(403, STEP_UP_ID, STEP_UP_MESSAGE) });

    const error = await rejection(passflow.twoFactor.startRecoveryCodesByCode('sms_otp'));

    expect((error as PassflowRecoveryCodesStepUpRequiredError).challenge).not.toHaveProperty('maxAge');
  });
});
