/**
 * Second-factor SDK contracts, from the public entry points to the HTTP adapter.
 * Real Axios interceptors and the real SDK event store run; no requests leave the test.
 */
import axios, { type AxiosAdapter, AxiosError, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { APP_ID_HEADER_KEY } from '../../lib/constants';
import { Passflow, PassflowError, PassflowEvent, type TwoFactorMethod } from '../../lib/index';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';

const CONFIG = {
  ...TEST_CONFIG,
  url: 'https://passflow.example.test',
  keyStoragePrefix: '',
  parseQueryParams: false,
  refreshCoordination: 'none' as const,
};
const SESSION_STATE_KEY = 'passflow_session_state:' + CONFIG.appId;
const PREFERRED_METHOD = '/v2/user/2fa/preferred-method';
const SETUP_LINK = '/auth/2fa-setup/setup-link-token';
const PENDING = { requires_2fa: true, tfa_token: 'pending.2fa.token', challenge_id: 'challenge-1' };
const STORED_BEARER = 'Bearer ' + VALID_TOKENS.access_token;
const PENDING_BEARER = 'Bearer ' + PENDING.tfa_token;
const BYPASS_CODE = 'ABCD-EFGH-JKMN';

type Answer = { status: number; data: unknown };
type Request = InternalAxiosRequestConfig;
type WireMethod = 'get' | 'put' | 'delete' | 'post';

const ok = (data: unknown): Answer => ({ status: 200, data });
const refusal = (status: number, id: string): Answer => ({
  status,
  data: { error: { id, status, message: id, location: 'test-api', time: '2026-11-30T00:00:00Z' } },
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

function setup(route: string, answer: Answer, { storedSession = false } = {}) {
  const requests: Request[] = [];
  const adapter: AxiosAdapter = async (config) => {
    requests.push(config);
    let reply: Answer;
    switch (config.url) {
      case '/app/settings':
        reply = ok({ id: CONFIG.appId, pkce_enabled: false });
        break;
      case '/auth/login':
        reply = ok(PENDING);
        break;
      case route:
        reply = answer;
        break;
      default:
        throw new Error('Unexpected SDK request: ' + axios.getUri(config));
    }
    // JSON responses are fresh objects, separate from the assertions' fixtures.
    const response = {
      config,
      data: JSON.parse(JSON.stringify(reply.data)) as unknown,
      headers: {},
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
  if (storedSession) passflow.setTokens(VALID_TOKENS);
  return { passflow, requests };
}

async function pendingSignIn(route: string, answer: Answer, options?: { storedSession?: boolean }) {
  const { passflow, requests } = setup(route, answer, options);
  await passflow.signIn({ email: 'hello@example.com', password: 'test-password' });
  expect(passflow.isTwoFactorVerificationRequired()).toBe(true);
  requests.length = 0;
  return { passflow, requests };
}

function captureEvents(passflow: Passflow, ...names: PassflowEvent[]) {
  const events: { event: PassflowEvent; payload: unknown }[] = [];
  passflow.subscribe({ onAuthChange: (event, payload) => events.push({ event, payload }) }, names);
  return events;
}

function expectRequest(
  request: Request,
  method: WireMethod,
  path: string,
  bearer: string | undefined,
  body?: Record<string, unknown>,
) {
  expect(request.method).toBe(method);
  expect(axios.getUri(request)).toBe(CONFIG.url + path);
  expect(request.headers.get(APP_ID_HEADER_KEY)).toBe(CONFIG.appId);
  if (bearer === undefined) {
    expect(Object.keys(request.headers.toJSON()).map((key) => key.toLowerCase())).not.toContain('authorization');
  } else {
    expect(request.headers.get('Authorization')).toBe(bearer);
  }
  if (body === undefined) {
    expect(request.data ?? undefined).toBeUndefined();
  } else {
    expect(request.headers.get('Content-Type')).toContain('application/json');
    expect(JSON.parse(request.data as string)).toEqual(body);
  }
}

async function expectRefusal(result: Promise<unknown>, status: number, id: string) {
  await expect(result).rejects.toBeInstanceOf(PassflowError);
  await expect(result).rejects.toMatchObject({ status, id });
}

const operationError = (operation: string) => ({
  event: PassflowEvent.Error,
  payload: expect.objectContaining({ operation }),
});

describe('preferred second factor', () => {
  test.each(['totp', null])('TEST-1 REQ-1: reads %s from the response with the stored bearer', async (preferredMethod) => {
    const { passflow, requests } = setup(PREFERRED_METHOD, ok({ preferred_method: preferredMethod }), { storedSession: true });

    await expect(passflow.getPreferredTwoFactorMethod()).resolves.toBe(preferredMethod);

    expect(requests).toHaveLength(1);
    expectRequest(requests[0], 'get', PREFERRED_METHOD, STORED_BEARER);
  });

  test('TEST-2 REQ-1: puts exactly the selected method and returns the stored choice', async () => {
    const { passflow, requests } = setup(PREFERRED_METHOD, ok({ preferred_method: 'email_otp' }), { storedSession: true });

    await expect(passflow.setPreferredTwoFactorMethod('email_otp')).resolves.toBe('email_otp');

    expect(requests).toHaveLength(1);
    expectRequest(requests[0], 'put', PREFERRED_METHOD, STORED_BEARER, { method: 'email_otp' });
  });

  test('TEST-3 REQ-1: clear resolves to void even when called again without a preference', async () => {
    const { passflow, requests } = setup(PREFERRED_METHOD, ok({ preferred_method: null }), { storedSession: true });

    await expect(passflow.clearPreferredTwoFactorMethod()).resolves.toBeUndefined();
    await expect(passflow.clearPreferredTwoFactorMethod()).resolves.toBeUndefined();

    expect(requests).toHaveLength(2);
    for (const request of requests) expectRequest(request, 'delete', PREFERRED_METHOD, STORED_BEARER);
  });

  test.each([
    ['an empty method', ''],
    ['an unknown method', 'unknown_method'],
    ['recovery_codes', 'recovery_codes'],
    ['a known method unavailable at this app', 'sms_otp'],
  ])('TEST-4 REQ-1: forwards %s and reports the 400 without signing out', async (_description, method) => {
    const id = 'error.2fa.preferred_method.unavailable';
    const { passflow, requests } = setup(PREFERRED_METHOD, refusal(400, id), { storedSession: true });
    const events = captureEvents(passflow, PassflowEvent.Error, PassflowEvent.SignOut);
    expect(passflow.isAuthenticated()).toBe(true);

    // Untyped consumers can still supply strings not in TwoFactorMethod.
    await expectRefusal(passflow.setPreferredTwoFactorMethod(method as TwoFactorMethod), 400, id);

    expect(requests).toHaveLength(1);
    expectRequest(requests[0], 'put', PREFERRED_METHOD, STORED_BEARER, { method });
    expect(events).toEqual([operationError('2fa.preferred-method.set')]);
    expect(localStorage.getItem(SESSION_STATE_KEY)).not.toBe('invalid');
    expect(passflow.isAuthenticated()).toBe(true);
  });

  const preferenceCalls = [
    { method: 'get', operation: '2fa.preferred-method.read', call: (pf: Passflow) => pf.getPreferredTwoFactorMethod() },
    { method: 'put', operation: '2fa.preferred-method.set', call: (pf: Passflow) => pf.setPreferredTwoFactorMethod('totp') },
    { method: 'delete', operation: '2fa.preferred-method.clear', call: (pf: Passflow) => pf.clearPreferredTwoFactorMethod() },
  ] as const;

  describe.each(preferenceCalls)('$method', ({ method, operation, call }) => {
    test.each([
      [501, 'error.not.implemented'],
      [401, 'error.token.expired'],
    ])('TEST-5 REQ-1: surfaces %i and reports one operation error', async (status, id) => {
      const { passflow, requests } = setup(PREFERRED_METHOD, refusal(status, id), { storedSession: true });
      const events = captureEvents(passflow, PassflowEvent.Error);
      expect(localStorage.getItem(SESSION_STATE_KEY)).not.toBe('invalid');

      await expectRefusal(call(passflow), status, id);

      expectRequest(requests[0], method, PREFERRED_METHOD, STORED_BEARER, method === 'put' ? { method: 'totp' } : undefined);
      expect(events).toEqual([operationError(operation)]);
      if (status === 401) expect(localStorage.getItem(SESSION_STATE_KEY)).toBe('invalid');
    });
  });
});

describe('challenge and enrolment answers', () => {
  const challengeRoutes = [
    {
      route: '/v2/auth/2fa/challenge',
      payload: { first_factor_method: 'password' },
      call: (pf: Passflow) => pf.twoFactor.requestChallenge({ first_factor_method: 'password' }),
      method: 'totp',
      alternatives: ['email_otp'],
      event: PassflowEvent.TwoFactorChallengeReceived,
    },
    {
      route: '/v2/auth/2fa/alternative',
      payload: { challenge_id: PENDING.challenge_id, method: 'email_otp' },
      call: (pf: Passflow) => pf.twoFactor.switchToAlternative({ challenge_id: PENDING.challenge_id, method: 'email_otp' }),
      method: 'email_otp',
      alternatives: ['totp'],
      event: PassflowEvent.TwoFactorMethodSwitched,
    },
  ];

  describe.each(challengeRoutes)('$route', ({ route, payload, call, method, alternatives, event }) => {
    test.each([
      { label: 'v0.84.1 fields', fields: { suggested_method: 'totp', account_hint: 'h***@example.com' } },
      { label: 'older-server fields only', fields: {} },
    ])('TEST-6 REQ-2: returns $label and emits the challenge event', async ({ fields }) => {
      const answer = {
        challenge_id: 'challenge-2',
        method,
        alternative_methods: alternatives,
        expires_at: '2099-01-01T00:05:00Z',
        device_trust_available: true,
        ...fields,
      };
      const { passflow, requests } = await pendingSignIn(route, ok(answer));
      const events = captureEvents(passflow, event);

      const result = await call(passflow);

      expect(result).toEqual(answer);
      expect(result.suggested_method).toBe(fields.suggested_method);
      expect(result.account_hint).toBe(fields.account_hint);
      expect(requests).toHaveLength(1);
      expectRequest(requests[0], 'post', route, PENDING_BEARER, payload);
      expect(events).toEqual([
        {
          event,
          payload: expect.objectContaining({ challengeId: 'challenge-2', method, alternativeMethods: alternatives }),
        },
      ]);
    });
  });

  test.each(['h***@example.com', '***@example.com', '***-***-1234', 'u***', undefined])(
    'TEST-7 REQ-2: enrolment preserves an account_hint of %s',
    async (hint) => {
      const route = '/auth/2fa/enrollment';
      const answer = { enrollment: 'verify', totp_digits: 8, ...(hint === undefined ? {} : { account_hint: hint }) };
      const { passflow, requests } = await pendingSignIn(route, ok(answer));

      const result = await passflow.getTwoFactorEnrollment();

      expect(result).toEqual(answer);
      expect(result.account_hint).toBe(hint);
      expect(requests).toHaveLength(1);
      expectRequest(requests[0], 'get', route, PENDING_BEARER);
    },
  );
});

describe('registered second factors', () => {
  const methods = [
    { method: 'totp', id: 'totp-1', reaches_acr_max: true, requires_prepare: false, recommended: false, preferred: true },
    {
      method: 'email_otp',
      id: 'email-1',
      reaches_acr_max: false,
      requires_prepare: true,
      code_sent_to_hint: 'h***@example.com',
      recommended: true,
      preferred: false,
    },
  ];
  const olderMethods = [{ method: 'totp', id: 'totp-1' }];

  test.each([
    { label: 'true and false flags', data: { registered_methods: methods, total_count: 2 }, expected: methods },
    { label: 'an absent flag', data: { registered_methods: olderMethods, total_count: 1 }, expected: olderMethods },
    { label: 'no list', data: { total_count: 0 }, expected: [] },
  ])('TEST-8 REQ-3: preserves discovery with $label', async ({ data, expected }) => {
    const route = '/v2/user/2fa/methods';
    const { passflow, requests } = setup(route, ok(data), { storedSession: true });

    const result = await passflow.twoFactor.getRegisteredMethods();

    expect(result).toEqual(expected);
    if (expected === olderMethods) expect(result[0]?.preferred).toBeUndefined();
    expect(requests).toHaveLength(1);
    expectRequest(requests[0], 'get', route, STORED_BEARER);
  });
});

describe('setup-link validation', () => {
  test.each([
    { label: 'reset link', wire: { reset: true }, reset: true, appId: undefined },
    { label: 'non-reset link', wire: { reset: false, app_id: CONFIG.appId }, reset: false, appId: CONFIG.appId },
    { label: 'older-server link', wire: {}, reset: false, appId: undefined },
  ])('TEST-9 REQ-4: exposes reset=$reset for a valid $label', async ({ wire, reset, appId }) => {
    const server = { valid: true, user_id: 'user-1', session_token: 'setup.session.token', expires_in: 3600, ...wire };
    const { passflow, requests } = setup(SETUP_LINK, ok(server), { storedSession: true });
    const events = captureEvents(passflow, PassflowEvent.TwoFactorSetupMagicLinkValidated);
    const payload = { userId: 'user-1', appId, sessionToken: 'setup.session.token', expiresIn: 3600, reset };

    const result = await passflow.validateTwoFactorSetupMagicLink('setup-link-token');

    expect(requests).toHaveLength(1);
    expectRequest(requests[0], 'get', SETUP_LINK, undefined);
    expect(result).toEqual({ success: true, ...payload });
    expect(passflow.getMagicLinkSession()?.reset).toBe(reset);
    expect(events).toStrictEqual([{ event: PassflowEvent.TwoFactorSetupMagicLinkValidated, payload }]);
  });

  test.each([
    { label: 'valid: false', answer: ok({ valid: false }) },
    { label: 'an HTTP refusal', answer: refusal(400, 'error.2fa.setup.token.expired') },
  ])('TEST-10 REQ-4: $label resolves as a failure without reset', async ({ answer }) => {
    const { passflow, requests } = setup(SETUP_LINK, answer);
    const events = captureEvents(passflow, PassflowEvent.TwoFactorSetupMagicLinkValidated);

    const result = await passflow.validateTwoFactorSetupMagicLink('setup-link-token');

    expect(result.success).toBe(false);
    expect(result.error).toBeDefined();
    expect(result).not.toHaveProperty('reset');
    expect(passflow.getMagicLinkSession()).toBeFalsy();
    expect(events).toEqual([]);
    expect(requests).toHaveLength(1);
    expectRequest(requests[0], 'get', SETUP_LINK, undefined);
  });
});

describe('a pending sign-in', () => {
  const completions = [
    {
      route: '/auth/2fa/verify',
      operation: '2fa.verify',
      payload: { code: '123456' },
      call: (pf: Passflow) => pf.verifyTwoFactor('123456'),
    },
    {
      route: '/auth/2fa/recovery',
      operation: '2fa.recovery.use',
      payload: { recovery_code: BYPASS_CODE },
      call: (pf: Passflow) => pf.useTwoFactorRecoveryCode(BYPASS_CODE),
    },
    {
      route: '/v2/auth/2fa/verify',
      operation: '2fa.challenge.verify',
      payload: { challenge_id: PENDING.challenge_id, method: 'totp', response: '123456' },
      call: (pf: Passflow) => pf.twoFactor.verifyV2({ challenge_id: PENDING.challenge_id, method: 'totp', response: '123456' }),
    },
  ];

  test.each(completions)(
    'TEST-11 REQ-5: a not_enabled 400 from $route does not retry, invalidate or sign out',
    async ({ route, operation, payload, call }) => {
      const id = 'error.2fa.not_enabled';
      const { passflow, requests } = await pendingSignIn(route, refusal(400, id), { storedSession: true });
      const events = captureEvents(passflow, PassflowEvent.Error, PassflowEvent.SignOut);
      expect(localStorage.getItem(SESSION_STATE_KEY)).not.toBe('invalid');

      await expectRefusal(call(passflow), 400, id);

      expect(requests).toHaveLength(1);
      expectRequest(requests[0], 'post', route, PENDING_BEARER, payload);
      expect(requests[0].withCredentials).toBe(true);
      expect(events).toEqual([operationError(operation)]);
      expect(localStorage.getItem(SESSION_STATE_KEY)).not.toBe('invalid');
      expect(passflow.isTwoFactorVerificationRequired()).toBe(true);
    },
  );

  test.each([
    { label: 'uppercase', code: BYPASS_CODE, options: undefined, trust: {} },
    { label: 'lowercase', code: 'abcd-efgh-jkmn', options: { trustDevice: false }, trust: {} },
    { label: 'padded lowercase', code: ' abcd-efgh-jkmn ', options: { trustDevice: true }, trust: { trust_device: true } },
  ])(
    'TEST-12 REQ-6: an accepted $label bypass code completes sign-in without count warnings',
    async ({ code, options, trust }) => {
      const route = '/auth/2fa/recovery';
      const { passflow, requests } = await pendingSignIn(route, ok(VALID_TOKENS));
      const events = captureEvents(
        passflow,
        PassflowEvent.TwoFactorRecoveryUsed,
        PassflowEvent.TwoFactorVerified,
        PassflowEvent.SignIn,
        PassflowEvent.TwoFactorRecoveryCodesLow,
        PassflowEvent.TwoFactorRecoveryCodesExhausted,
      );

      const result = await passflow.useTwoFactorRecoveryCode(code, options);

      expect(result).toMatchObject({ access_token: VALID_TOKENS.access_token });
      expect(result.remaining_recovery_codes).toBeUndefined();
      expect(passflow.isTwoFactorVerificationRequired()).toBe(false);
      expect(requests).toHaveLength(1);
      expectRequest(requests[0], 'post', route, PENDING_BEARER, { recovery_code: BYPASS_CODE, ...trust });
      expect(requests[0].withCredentials).toBe(true);
      expect(events.map(({ event }) => event)).toEqual([
        PassflowEvent.TwoFactorRecoveryUsed,
        PassflowEvent.TwoFactorVerified,
        PassflowEvent.SignIn,
      ]);
      expect((events[0]?.payload as { remainingCodes?: number } | undefined)?.remainingCodes).toBeUndefined();
    },
  );
});
