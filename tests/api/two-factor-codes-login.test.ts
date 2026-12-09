/**
 * Emailed and texted second-factor codes during a pending sign-in: the challenge, alternative and
 * verify calls on the wire, their typed answers, and the typed send refusals (429).
 * Real Axios interceptors and the real SDK event store run; no requests leave the test.
 */
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { APP_ID_HEADER_KEY } from '../../lib/constants';
import {
  Passflow,
  PassflowError,
  PassflowEvent,
  PassflowSendLimitError,
  PassflowSendRefusedError,
  PassflowSmsQuotaExceededError,
  TWO_FACTOR_SEND_LIMIT_ERROR_ID,
  TWO_FACTOR_SMS_QUOTA_EXCEEDED_ERROR_ID,
  type TwoFactorChallengeResponse,
  type TwoFactorEnrollmentResponse,
} from '../../lib/index';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';

const CONFIG = {
  ...TEST_CONFIG,
  url: 'https://passflow.example.test',
  keyStoragePrefix: '',
  parseQueryParams: false,
  refreshCoordination: 'none' as const,
};
const PENDING = { requires_2fa: true, tfa_token: 'pending.2fa.token', challenge_id: 'challenge-1' };
const PENDING_BEARER = 'Bearer ' + PENDING.tfa_token;

const CHALLENGE = '/v2/auth/2fa/challenge';
const ALTERNATIVE = '/v2/auth/2fa/alternative';
const VERIFY = '/v2/auth/2fa/verify';
const ENROLLMENT = '/auth/2fa/enrollment';

const SMS_QUOTA_ID = 'error.2fa.sms.quota.exceeded';
const SEND_LIMIT_ID = 'error.2fa.rate_limit_exceeded';
const SMS_QUOTA_MESSAGE =
  'Too many text messages were sent to this account this month. Use another method or try again next month.';
const SEND_LIMIT_MESSAGE = 'Too many codes were requested. Try again later.';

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
    else if (config.url === '/auth/login') reply = ok(PENDING);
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
  return { passflow, requests };
}

async function pendingSignIn(routes: Record<string, Answer>) {
  const { passflow, requests } = setup(routes);
  await passflow.signIn({ email: 'hello@example.com', password: 'test-password' });
  expect(passflow.isTwoFactorVerificationRequired()).toBe(true);
  requests.length = 0;
  return { passflow, requests };
}

function captureErrors(passflow: Passflow) {
  const events: unknown[] = [];
  passflow.subscribe({ onAuthChange: (_event, payload) => events.push(payload) }, [PassflowEvent.Error]);
  return events;
}

const onRoute = (requests: Request[], path: string) => requests.filter((request) => request.url === path);

const bodyOf = (request: Request) => JSON.parse(request.data as string) as Record<string, unknown>;

function expectPost(request: Request, path: string, body: Record<string, unknown>) {
  expect(request.method).toBe('post');
  expect(axios.getUri(request)).toBe(CONFIG.url + path);
  expect(request.headers.get(APP_ID_HEADER_KEY)).toBe(CONFIG.appId);
  expect(request.headers.get('Authorization')).toBe(PENDING_BEARER);
  expect(bodyOf(request)).toEqual(body);
}

async function rejection(result: Promise<unknown>): Promise<unknown> {
  try {
    await result;
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to reject');
}

const codeAnswer = (method: 'email_otp' | 'sms_otp', challengeId = 'challenge-2') => ({
  challenge_id: challengeId,
  method,
  suggested_method: method,
  alternative_methods: method === 'email_otp' ? ['sms_otp', 'totp'] : ['email_otp'],
  expires_at: '2099-01-01T00:05:00Z',
  code_sent_to: method === 'email_otp' ? 'j***@e***.com' : '+1 ***-***-1234',
  expires_in_minutes: 5,
  device_trust_available: true,
});

const sendingCalls = [
  {
    label: 'requestChallenge',
    route: CHALLENGE,
    operation: '2fa.challenge.request',
    call: (pf: Passflow) => pf.twoFactor.requestChallenge({}),
  },
  {
    label: 'switchToAlternative',
    route: ALTERNATIVE,
    operation: '2fa.method.switch',
    call: (pf: Passflow) => pf.twoFactor.switchToAlternative({ challenge_id: PENDING.challenge_id, method: 'sms_otp' }),
  },
];

describe('relying_party_id on pending sign-in requests', () => {
  const answer = ok({
    challenge_id: 'challenge-2',
    method: 'passkey',
    expires_at: '2099-01-01T00:05:00Z',
    webauthn_options: {},
  });
  const relyingPartyId = 'App.Example.test';
  const cases = [
    {
      scenario: 'forwards a non-empty ID verbatim',
      input: { relying_party_id: relyingPartyId },
      wire: { relying_party_id: relyingPartyId },
    },
    { scenario: 'leaves the ID out when omitted', input: {}, wire: {} },
    { scenario: 'omits an explicitly undefined ID', input: { relying_party_id: undefined }, wire: {} },
    { scenario: 'omits an empty ID', input: { relying_party_id: '' }, wire: {} },
    { scenario: 'omits a null ID from JavaScript', input: { relying_party_id: null }, wire: {} },
  ];

  test.each(cases)('REQ-1 requestChallenge $scenario and preserves the other fields', async ({ input, wire }) => {
    const { passflow, requests } = await pendingSignIn({ [CHALLENGE]: answer });
    const fields = { first_factor_method: 'password', trust_device: true, resend: false };

    // Include null and explicit undefined as a JavaScript caller can.
    await passflow.twoFactor.requestChallenge({
      ...fields,
      ...input,
    } as Parameters<Passflow['twoFactor']['requestChallenge']>[0]);

    const sent = onRoute(requests, CHALLENGE);
    expect(sent).toHaveLength(1);
    expectPost(sent[0], CHALLENGE, { ...fields, ...wire });
    if (!('relying_party_id' in wire)) expect(bodyOf(sent[0])).not.toHaveProperty('relying_party_id');
  });

  test.each(cases)('REQ-2 switchToAlternative $scenario and preserves the other fields', async ({ input, wire }) => {
    const { passflow, requests } = await pendingSignIn({ [ALTERNATIVE]: answer });
    const fields = { challenge_id: PENDING.challenge_id, method: 'passkey' as const, resend: false };

    // Include null and explicit undefined as a JavaScript caller can.
    await passflow.twoFactor.switchToAlternative({
      ...fields,
      ...input,
    } as Parameters<Passflow['twoFactor']['switchToAlternative']>[0]);

    const sent = onRoute(requests, ALTERNATIVE);
    expect(sent).toHaveLength(1);
    expectPost(sent[0], ALTERNATIVE, { ...fields, ...wire });
    if (!('relying_party_id' in wire)) expect(bodyOf(sent[0])).not.toHaveProperty('relying_party_id');
  });
});

describe('error ids', () => {
  test('REQ-5 REQ-6 the exported ids are the server wire ids', () => {
    expect(TWO_FACTOR_SMS_QUOTA_EXCEEDED_ERROR_ID).toBe(SMS_QUOTA_ID);
    expect(TWO_FACTOR_SEND_LIMIT_ERROR_ID).toBe(SEND_LIMIT_ID);
  });
});

describe('REQ-1 requestChallenge with an emailed code', () => {
  test('TEST-1 sends no resend flag when not asked and returns code_sent_to and expires_in_minutes', async () => {
    const answer = codeAnswer('email_otp');
    const { passflow, requests } = await pendingSignIn({ [CHALLENGE]: ok(answer) });

    const result: TwoFactorChallengeResponse = await passflow.twoFactor.requestChallenge({
      first_factor_method: 'password',
    });

    const sent = onRoute(requests, CHALLENGE);
    expect(sent).toHaveLength(1);
    expectPost(sent[0], CHALLENGE, { first_factor_method: 'password' });
    expect(bodyOf(sent[0])).not.toHaveProperty('resend');
    expect(result).toEqual(answer);
    const sentTo: string | undefined = result.code_sent_to;
    const minutes: number | undefined = result.expires_in_minutes;
    expect(sentTo).toBe('j***@e***.com');
    expect(minutes).toBe(5);
  });

  test('TEST-2 sends resend: true when asked and returns the new challenge_id', async () => {
    const answer = codeAnswer('email_otp', 'challenge-new');
    const { passflow, requests } = await pendingSignIn({ [CHALLENGE]: ok(answer) });

    const result = await passflow.twoFactor.requestChallenge({ first_factor_method: 'password', resend: true });

    const sent = onRoute(requests, CHALLENGE);
    expect(sent).toHaveLength(1);
    expectPost(sent[0], CHALLENGE, { first_factor_method: 'password', resend: true });
    expect(result.challenge_id).toBe('challenge-new');
    expect(result.code_sent_to).toBe(answer.code_sent_to);
    expect(result.expires_in_minutes).toBe(5);
  });

  test('TEST-3 resend: false does not ask for a new code', async () => {
    const { passflow, requests } = await pendingSignIn({ [CHALLENGE]: ok(codeAnswer('email_otp')) });

    await passflow.twoFactor.requestChallenge({ resend: false });

    const sent = onRoute(requests, CHALLENGE);
    expect(sent).toHaveLength(1);
    expect(bodyOf(sent[0]).resend ?? false).toBe(false);
  });
});

describe('REQ-2 switchToAlternative to a texted code', () => {
  test('TEST-4 posts challenge_id and method without resend and returns the code fields', async () => {
    const answer = codeAnswer('sms_otp');
    const { passflow, requests } = await pendingSignIn({ [ALTERNATIVE]: ok(answer) });

    const result: TwoFactorChallengeResponse = await passflow.twoFactor.switchToAlternative({
      challenge_id: PENDING.challenge_id,
      method: 'sms_otp',
    });

    const sent = onRoute(requests, ALTERNATIVE);
    expect(sent).toHaveLength(1);
    expectPost(sent[0], ALTERNATIVE, { challenge_id: PENDING.challenge_id, method: 'sms_otp' });
    expect(result).toEqual(answer);
    expect(result.method).toBe('sms_otp');
    expect(result.code_sent_to).toBe('+1 ***-***-1234');
    expect(result.expires_in_minutes).toBe(5);
  });

  test('TEST-5 posts resend: true when asked', async () => {
    const { passflow, requests } = await pendingSignIn({ [ALTERNATIVE]: ok(codeAnswer('sms_otp', 'challenge-3')) });

    const result = await passflow.twoFactor.switchToAlternative({
      challenge_id: PENDING.challenge_id,
      method: 'sms_otp',
      resend: true,
    });

    const sent = onRoute(requests, ALTERNATIVE);
    expect(sent).toHaveLength(1);
    expectPost(sent[0], ALTERNATIVE, { challenge_id: PENDING.challenge_id, method: 'sms_otp', resend: true });
    expect(result.challenge_id).toBe('challenge-3');
  });
});

describe('REQ-3 verifyV2 with a delivered code', () => {
  test.each(['email_otp', 'sms_otp'] as const)(
    'TEST-6 method %s posts exactly challenge_id, method and response with the 2FA Bearer',
    async (method) => {
      const { passflow, requests } = await pendingSignIn({ [VERIFY]: ok(VALID_TOKENS) });

      await passflow.twoFactor.verifyV2({ challenge_id: 'challenge-2', method, response: '123456' });

      const sent = onRoute(requests, VERIFY);
      expect(sent).toHaveLength(1);
      expectPost(sent[0], VERIFY, { challenge_id: 'challenge-2', method, response: '123456' });
    },
  );
});

describe('REQ-5 the monthly text quota (429 error.2fa.sms.quota.exceeded)', () => {
  test.each(sendingCalls)('TEST-7 $label rejects with PassflowSmsQuotaExceededError', async ({ route, operation, call }) => {
    const { passflow, requests } = await pendingSignIn({ [route]: refusal(429, SMS_QUOTA_ID, SMS_QUOTA_MESSAGE) });
    const errors = captureErrors(passflow);

    const error = await rejection(call(passflow));

    expect(error).toBeInstanceOf(PassflowSmsQuotaExceededError);
    expect(error).toBeInstanceOf(PassflowError);
    expect(error).not.toBeInstanceOf(PassflowSendLimitError);
    const typed = error as PassflowSmsQuotaExceededError;
    expect(typed.id).toBe(SMS_QUOTA_ID);
    expect(typed.status).toBe(429);
    expect(typed.message).toBe(SMS_QUOTA_MESSAGE);
    expect(typed.name).toBe('PassflowSmsQuotaExceededError');
    // No retry of a refused send.
    expect(onRoute(requests, route)).toHaveLength(1);
    expect(errors).toEqual([expect.objectContaining({ operation, code: SMS_QUOTA_ID })]);
    expect((errors[0] as { originalError?: unknown }).originalError).toBe(error);
  });
});

describe('REQ-6 the send limit (429 error.2fa.rate_limit_exceeded)', () => {
  test.each(sendingCalls)(
    'TEST-8 $label rejects with PassflowSendLimitError and retryAfter from seconds',
    async ({ route, operation, call }) => {
      const { passflow, requests } = await pendingSignIn({
        [route]: refusal(429, SEND_LIMIT_ID, SEND_LIMIT_MESSAGE, { 'retry-after': '30' }),
      });
      const errors = captureErrors(passflow);

      const error = await rejection(call(passflow));

      expect(error).toBeInstanceOf(PassflowSendLimitError);
      expect(error).toBeInstanceOf(PassflowError);
      expect(error).not.toBeInstanceOf(PassflowSmsQuotaExceededError);
      const typed = error as PassflowSendLimitError;
      expect(typed.id).toBe(SEND_LIMIT_ID);
      expect(typed.status).toBe(429);
      expect(typed.message).toBe(SEND_LIMIT_MESSAGE);
      expect(typed.name).toBe('PassflowSendLimitError');
      expect(typed.retryAfter).toBe(30);
      expect(onRoute(requests, route)).toHaveLength(1);
      expect(errors).toEqual([expect.objectContaining({ operation, code: SEND_LIMIT_ID })]);
    },
  );

  test.each(sendingCalls)('TEST-9 $label reads an HTTP-date Retry-After as seconds from now', async ({ route, call }) => {
    const retryAt = new Date(Date.now() + 120_000).toUTCString();
    const { passflow } = await pendingSignIn({
      [route]: refusal(429, SEND_LIMIT_ID, SEND_LIMIT_MESSAGE, { 'retry-after': retryAt }),
    });

    const error = await rejection(call(passflow));

    expect(error).toBeInstanceOf(PassflowSendLimitError);
    expect(error).toBeInstanceOf(PassflowError);
    const typed = error as PassflowSendLimitError;
    expect(typed.message).toBe(SEND_LIMIT_MESSAGE);
    expect(typed.retryAfter).toEqual(expect.any(Number));
    // HTTP-dates have whole-second precision; allow for that and the test's own run time.
    expect(typed.retryAfter).toBeGreaterThanOrEqual(110);
    expect(typed.retryAfter).toBeLessThanOrEqual(121);
  });

  test('TEST-10 without Retry-After the send limit has no retryAfter', async () => {
    const { passflow } = await pendingSignIn({ [CHALLENGE]: refusal(429, SEND_LIMIT_ID, SEND_LIMIT_MESSAGE) });

    const error = await rejection(passflow.twoFactor.requestChallenge({}));

    expect(error).toBeInstanceOf(PassflowSendLimitError);
    expect(error).toBeInstanceOf(PassflowError);
    expect((error as PassflowSendLimitError).message).toBe(SEND_LIMIT_MESSAGE);
    expect((error as PassflowSendLimitError).retryAfter).toBeUndefined();
  });
});

describe('REQ-7 other 429s keep what callers got before', () => {
  test.each(sendingCalls)('TEST-11 $label with another 429 id is not typed as a send refusal', async ({ route, call }) => {
    const { passflow } = await pendingSignIn({
      [route]: refusal(429, 'error.rate_limit.exceeded', 'slow down', { 'retry-after': '5' }),
    });

    const error = await rejection(call(passflow));

    expect(error).not.toBeInstanceOf(PassflowSmsQuotaExceededError);
    expect(error).not.toBeInstanceOf(PassflowSendLimitError);
    expect((error as { isAxiosError?: boolean }).isAxiosError).toBe(true);
  });

  test('TEST-12 a send-limit 429 on a POST that sends no code still rejects with the raw AxiosError', async () => {
    const { passflow } = await pendingSignIn({
      [VERIFY]: refusal(429, SEND_LIMIT_ID, SEND_LIMIT_MESSAGE, { 'retry-after': '30' }),
    });

    const error = await rejection(
      passflow.twoFactor.verifyV2({ challenge_id: 'challenge-2', method: 'email_otp', response: '123456' }),
    );

    expect((error as { isAxiosError?: boolean }).isAxiosError).toBe(true);
    expect(error).not.toBeInstanceOf(PassflowSendLimitError);
    expect(error).not.toBeInstanceOf(PassflowSmsQuotaExceededError);
    expect(error).not.toBeInstanceOf(PassflowError);
    expect((error as AxiosError).response?.status).toBe(429);
  });
});

describe('REQ-10 the challenge beside a refused login-code send', () => {
  const refusingCalls = [
    ...sendingCalls,
    {
      label: 'requestChallenge with resend',
      route: CHALLENGE,
      operation: '2fa.challenge.request',
      call: (pf: Passflow) => pf.twoFactor.requestChallenge({ resend: true }),
    },
  ];
  const refusals = [
    { kind: 'text quota', id: SMS_QUOTA_ID, message: SMS_QUOTA_MESSAGE, type: PassflowSmsQuotaExceededError },
    { kind: 'send limit', id: SEND_LIMIT_ID, message: SEND_LIMIT_MESSAGE, type: PassflowSendLimitError },
  ];
  const cases = refusingCalls.flatMap((c) => refusals.map((r) => ({ ...c, ...r })));

  const withChallenge = (id: string, message: string, extra: Record<string, unknown>): Answer => {
    const answer = refusal(429, id, message, id === SEND_LIMIT_ID ? { 'retry-after': '30' } : undefined);
    return { ...answer, data: { ...(answer.data as object), ...extra } };
  };

  test.each(cases)('TEST-15 $label, $kind: challenge_id, suggested and alternative methods', async (c) => {
    const body = { challenge_id: 'challenge-live', suggested_method: 'sms_otp', alternative_methods: ['totp', 'email_otp'] };
    const { passflow } = await pendingSignIn({ [c.route]: withChallenge(c.id, c.message, body) });

    const error = await rejection(c.call(passflow));

    expect(error).toBeInstanceOf(c.type);
    const typed = error as PassflowSmsQuotaExceededError | PassflowSendLimitError;
    expect(typed.id).toBe(c.id);
    expect(typed.message).toBe(c.message);
    expect(typed.challenge).toEqual(body);
    if (typed instanceof PassflowSendLimitError) expect(typed.retryAfter).toBe(30);
  });

  test.each(cases)('TEST-16 $label, $kind: no alternative_methods leaves them undefined', async (c) => {
    const body = { challenge_id: 'challenge-live', suggested_method: 'sms_otp' };
    const { passflow } = await pendingSignIn({ [c.route]: withChallenge(c.id, c.message, body) });

    const error = (await rejection(c.call(passflow))) as PassflowSmsQuotaExceededError | PassflowSendLimitError;

    expect(error).toBeInstanceOf(c.type);
    expect(error.challenge).toEqual({ challenge_id: 'challenge-live', suggested_method: 'sms_otp' });
    expect(error.challenge?.alternative_methods).toBeUndefined();
  });

  test.each(cases)('TEST-17 $label, $kind: no challenge_id leaves challenge undefined', async (c) => {
    const { passflow } = await pendingSignIn({
      [c.route]: withChallenge(c.id, c.message, { suggested_method: 'sms_otp', alternative_methods: ['totp'] }),
    });

    const error = (await rejection(c.call(passflow))) as PassflowSmsQuotaExceededError | PassflowSendLimitError;

    expect(error).toBeInstanceOf(c.type);
    expect(error.challenge).toBeUndefined();
  });
});

describe('REQ-11 any refused login-code send with a challenge_id keeps the challenge', () => {
  const refusingCalls = [
    ...sendingCalls,
    {
      label: 'requestChallenge with resend',
      route: CHALLENGE,
      operation: '2fa.challenge.request',
      call: (pf: Passflow) => pf.twoFactor.requestChallenge({ resend: true }),
    },
    {
      label: 'switchToAlternative with resend',
      route: ALTERNATIVE,
      operation: '2fa.method.switch',
      call: (pf: Passflow) =>
        pf.twoFactor.switchToAlternative({ challenge_id: PENDING.challenge_id, method: 'sms_otp', resend: true }),
    },
  ];
  const refusals = [
    { status: 402, id: 'error.sms.credit.empty', message: 'Text messages are not available right now.' },
    { status: 403, id: 'error.sms.country.not_allowed', message: 'Text messages cannot be sent to this country.' },
    { status: 429, id: 'error.sms.project.spend_cap', message: 'The text message spend cap is reached.' },
    { status: 429, id: 'error.sms.project.daily_cap', message: 'The daily text message cap is reached.' },
    { status: 400, id: 'error.sms.number.invalid', message: 'This phone number cannot receive text messages.' },
    { status: 503, id: 'error.rate_limit.unavailable', message: 'Try again later.' },
  ];
  const cases = refusingCalls.flatMap((c) => refusals.map((r) => ({ ...c, ...r })));
  const live = { challenge_id: 'challenge-live', suggested_method: 'email_otp', alternative_methods: ['totp', 'email_otp'] };

  const withBody = (status: number, id: string, message: string, extra: Record<string, unknown>): Answer => {
    const answer = refusal(status, id, message, { 'retry-after': '30' });
    return { ...answer, data: { ...(answer.data as object), ...extra } };
  };

  test.each(cases)('TEST-18 $label, $status $id: PassflowSendRefusedError with challenge', async (c) => {
    const { passflow, requests } = await pendingSignIn({ [c.route]: withBody(c.status, c.id, c.message, live) });
    const errors = captureErrors(passflow);

    const error = await rejection(c.call(passflow));

    expect(error).toBeInstanceOf(PassflowSendRefusedError);
    expect(error).toBeInstanceOf(PassflowError);
    expect(error).not.toBeInstanceOf(PassflowSendLimitError);
    expect(error).not.toBeInstanceOf(PassflowSmsQuotaExceededError);
    const typed = error as PassflowSendRefusedError;
    expect(typed.name).toBe('PassflowSendRefusedError');
    expect(typed.id).toBe(c.id);
    expect(typed.status).toBe(c.status);
    expect(typed.message).toBe(c.message);
    expect(typed.challenge).toEqual(live);
    // A refused send is not retried, whatever its status.
    expect(onRoute(requests, c.route)).toHaveLength(1);
    expect(errors).toEqual([expect.objectContaining({ operation: c.operation, code: c.id })]);
  });

  test.each([
    { status: 403, id: SMS_QUOTA_ID, message: SMS_QUOTA_MESSAGE, type: PassflowSmsQuotaExceededError },
    { status: 503, id: SEND_LIMIT_ID, message: SEND_LIMIT_MESSAGE, type: PassflowSendLimitError },
  ])('TEST-19 a known id at $status with a challenge_id keeps its own class', async (c) => {
    const { passflow } = await pendingSignIn({ [CHALLENGE]: withBody(c.status, c.id, c.message, live) });

    const error = await rejection(passflow.twoFactor.requestChallenge({ resend: true }));

    expect(error).toBeInstanceOf(c.type);
    expect(error).not.toBeInstanceOf(PassflowSendRefusedError);
    const typed = error as PassflowSmsQuotaExceededError | PassflowSendLimitError;
    expect(typed.id).toBe(c.id);
    expect(typed.status).toBe(c.status);
    expect(typed.challenge).toEqual(live);
  });

  test.each(refusals.filter((r) => r.status !== 429))(
    'TEST-20 $status $id without challenge_id stays a plain PassflowError',
    async (c) => {
      const { passflow } = await pendingSignIn({
        [CHALLENGE]: withBody(c.status, c.id, c.message, { suggested_method: 'email_otp', alternative_methods: ['totp'] }),
      });

      const error = await rejection(passflow.twoFactor.requestChallenge({}));

      expect(error).toBeInstanceOf(PassflowError);
      expect(error).not.toBeInstanceOf(PassflowSendRefusedError);
      expect(error?.constructor).toBe(PassflowError);
      expect((error as PassflowError).id).toBe(c.id);
      expect((error as PassflowError).status).toBe(c.status);
    },
  );

  test.each(refusals.filter((r) => r.status === 429))(
    'TEST-21 429 $id without challenge_id still rejects with the raw AxiosError',
    async (c) => {
      const { passflow } = await pendingSignIn({ [CHALLENGE]: withBody(c.status, c.id, c.message, {}) });

      const error = await rejection(passflow.twoFactor.requestChallenge({}));

      expect((error as { isAxiosError?: boolean }).isAxiosError).toBe(true);
      expect(error).not.toBeInstanceOf(PassflowError);
    },
  );

  test('TEST-22 an empty challenge_id counts as none', async () => {
    const { passflow } = await pendingSignIn({
      [CHALLENGE]: withBody(402, 'error.sms.credit.empty', 'No credit.', { challenge_id: '' }),
    });

    const error = await rejection(passflow.twoFactor.requestChallenge({}));

    expect(error?.constructor).toBe(PassflowError);
  });

  test('TEST-23 a challenge_id on a call that sends no code changes nothing', async () => {
    const { passflow } = await pendingSignIn({
      [VERIFY]: withBody(400, 'error.sms.number.invalid', 'Bad number.', live),
    });

    const error = await rejection(
      passflow.twoFactor.verifyV2({ challenge_id: 'challenge-2', method: 'email_otp', response: '123456' }),
    );

    expect(error?.constructor).toBe(PassflowError);
  });

  test('TEST-24 a challenge_id on a marked call that is not a login-code send changes nothing', async () => {
    const PUSH_STATUS = '/v2/auth/2fa/push/status';
    const { passflow } = await pendingSignIn({
      [PUSH_STATUS]: withBody(403, 'error.sms.country.not_allowed', 'Not here.', live),
    });

    const error = await rejection(passflow.twoFactor.pushStatus('challenge-2'));

    expect(error?.constructor).toBe(PassflowError);
    expect((error as PassflowError).id).toBe('error.sms.country.not_allowed');
  });
});

describe('REQ-8 existing TOTP behaviour', () => {
  test('TEST-13 a TOTP challenge answer is returned unchanged without code fields', async () => {
    const answer = {
      challenge_id: 'challenge-2',
      method: 'totp',
      alternative_methods: ['email_otp'],
      expires_at: '2099-01-01T00:05:00Z',
      totp_digits: 6,
      totp_period: 30,
      device_trust_available: true,
    };
    const { passflow, requests } = await pendingSignIn({ [CHALLENGE]: ok(answer) });

    const result = await passflow.twoFactor.requestChallenge({ first_factor_method: 'password' });

    expect(result).toEqual(answer);
    expect(result.totp_digits).toBe(6);
    expect(result.totp_period).toBe(30);
    expect(result.code_sent_to).toBeUndefined();
    expect(result.expires_in_minutes).toBeUndefined();
    expectPost(onRoute(requests, CHALLENGE)[0], CHALLENGE, { first_factor_method: 'password' });
  });
});

describe('REQ-9 enrolment answer', () => {
  test('TEST-14 verify_address passes through with enrollment unavailable', async () => {
    const answer = { enrollment: 'unavailable', verify_address: true };
    const { passflow, requests } = await pendingSignIn({ [ENROLLMENT]: ok(answer) });

    const result: TwoFactorEnrollmentResponse = await passflow.getTwoFactorEnrollment();

    expect(result).toEqual(answer);
    const verifyAddress: boolean | undefined = result.verify_address;
    expect(verifyAddress).toBe(true);
    const sent = onRoute(requests, ENROLLMENT);
    expect(sent).toHaveLength(1);
    expect(sent[0].method).toBe('get');
    expect(sent[0].headers.get('Authorization')).toBe(PENDING_BEARER);
  });
});
