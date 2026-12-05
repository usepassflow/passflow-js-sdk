import axios from 'axios';
import { describe, expect, expectTypeOf, test } from 'vitest';
import {
  ANTI_BOT_FAILED_ERROR_ID,
  ANTI_BOT_REQUIRED_ERROR_ID,
  ANTI_BOT_UNAVAILABLE_ERROR_ID,
  ENTERPRISE_CONNECTION_AMBIGUOUS_ERROR_ID,
  ENTERPRISE_EMAIL_INVALID_ERROR_ID,
  ENTERPRISE_NO_CONNECTION_ERROR_ID,
  ENTERPRISE_START_INPUT_ERROR_ID,
  type Passflow,
  PassflowEndpointPaths,
  type PassflowEnterpriseAuthPayload,
  type PassflowEnterpriseConnection,
  type PassflowEnterpriseProtocol,
  type PassflowEnterpriseResolveResponse,
  type PassflowEnterpriseStartBody,
  type PassflowEnterpriseTarget,
  PassflowError,
  PassflowEvent,
} from '../../lib/index';
import {
  ANTI_BOT,
  apiError,
  BOT_FRIENDLY,
  EMAIL,
  fault,
  type Harness,
  HUMAN_BUILTIN,
  HUMAN_BYO,
  harness,
  header,
  outcome,
} from '../anti-bot/harness';
import { TEST_CONFIG } from '../helpers/fixtures';

const resolve = '/auth/enterprise/resolve';
const start = '/auth/enterprise/start';
const callback = 'https://rp.example/return?a=1&b=2';
const appHeader = 'X-Passflow-Clientid';
const emailTarget = { email: 'alex+sso@example.com' };
const connection = { connection_id: 'acme-42' };
const fields = {
  redirect_url: callback,
  scopes: ['openid', 'qa:read'],
  invite_token: 'invite+A/B',
  create_tenant: true,
  code_challenge: 'caller-s256-challenge',
  code_challenge_method: 'S256' as const,
  state: 'state & value',
  parent_challenge_id: 'parent-7',
};
const device = expect.stringMatching(/\S/);

function expectOneError(h: Harness, operation: string, code?: string) {
  const errors = h.of(PassflowEvent.Error) as Array<{ operation?: string; code?: string }>;
  expect(errors).toHaveLength(1);
  expect(errors[0].operation).toBe(operation);
  expect(errors[0].code).toBe(code);
}

describe('enterprise resolve', () => {
  const alpha = { connection_id: 'z-9', display_name: 'Alpha', protocol: 'saml' } as const;
  const beta = { connection_id: 'a-1', display_name: 'Beta', protocol: 'oidc' } as const;
  const answers: PassflowEnterpriseResolveResponse[] = [
    { available: false, connections: [] },
    { available: true, connections: [beta] },
    { available: true, connections: [alpha, beta] },
  ];

  test.each(answers)('TEST-1 REQ-1 returns the picker data unchanged: $connections', async (answer) => {
    const h = harness(HUMAN_BUILTIN);
    h.reply(resolve, answer);

    await expect(h.sdk.enterpriseResolve(EMAIL)).resolves.toEqual(answer);
    expect(h.wire(resolve)).toHaveLength(1);
    const [request] = h.wire(resolve);
    expect(request.method).toBe('POST');
    expect(request.data).toEqual({ email: EMAIL });
    expect(header(request, appHeader)).toBe(TEST_CONFIG.appId);
    expect(header(request, ANTI_BOT)).toBeUndefined();
    expect(h.challenges()).toEqual([]);
  });

  test.each([
    ['  not one plain address  ', 'error.api.enterprise.email_invalid', 400],
    [EMAIL, 'error.app.missing', 400],
    [EMAIL, 'error.rate_limit.unavailable', 503],
  ] as const)('TEST-9 REQ-5 resolve surfaces %s / %s', async (email, id, status) => {
    const h = harness(BOT_FRIENDLY, { config: { appId: id === 'error.app.missing' ? undefined : TEST_CONFIG.appId } });
    h.reply(resolve, apiError(id, status));
    const error = await outcome(h.sdk.enterpriseResolve(email));
    expect(h.wire(resolve).map((r) => r.data)).toEqual([{ email }]);
    expect(error).toBeInstanceOf(PassflowError);
    expect(error).toMatchObject({ id, status });
    expectOneError(h, 'enterprise.resolve', id);
  });
});

describe('enterprise navigation address', () => {
  test.each(['defaults', 'explicit', 'both selectors'] as const)('TEST-2 REQ-2 builds a URL with %s', (variant) => {
    const h = harness({ ...BOT_FRIENDLY, pkce_enabled: true });
    const target =
      variant === 'defaults' ? emailTarget : variant === 'explicit' ? connection : { ...emailTarget, ...connection };
    const input = variant === 'defaults' ? { ...target, create_tenant: false } : { ...target, ...fields };
    h.clear();

    // JavaScript callers can omit redirect_url or supply both selectors.
    const url = new URL(h.sdk.createEnterpriseAuthUrl(input as PassflowEnterpriseAuthPayload));
    expect(url.origin + url.pathname).toBe(TEST_CONFIG.url + start);
    const expected = {
      ...target,
      ...(variant === 'defaults'
        ? { scopes: TEST_CONFIG.scopes.join(' '), redirect_url: h.platform.getCurrentUrl().origin }
        : { ...fields, scopes: fields.scopes.join(' '), create_tenant: 'true' }),
      appId: TEST_CONFIG.appId,
      device,
    };
    expect(Object.fromEntries(url.searchParams)).toEqual(expected);
    expect([...url.searchParams.keys()].sort()).toEqual(Object.keys(expected).sort());
    expect(h.requests).toEqual([]);
    expect(h.events).toEqual([]);
    expect(h.navigations).toEqual([]);
  });

  test('TEST-3 REQ-2 missing app id throws synchronously without traffic or events', () => {
    const h = harness(BOT_FRIENDLY, { config: { appId: undefined } });
    h.clear();
    expect(() => h.sdk.createEnterpriseAuthUrl({ ...connection, redirect_url: callback })).toThrow(
      'AppId is required for federated auth',
    );
    expect(h.requests).toEqual([]);
    expect(h.events).toEqual([]);
  });
});

describe('enterprise POST start', () => {
  test.each(['http:', 'https:'] as const)('TEST-4 REQ-3 returns the %s continuation without navigating', async (scheme) => {
    const h = harness({ ...BOT_FRIENDLY, pkce_enabled: true });
    const answer = { auth_url: scheme + '//login.example/continue?session=123' };
    h.reply(start, answer);
    const explicit = scheme === 'https:';
    const input = explicit ? { ...emailTarget, ...fields } : { ...connection, create_tenant: false };

    await expect(h.sdk.enterpriseStart(input as PassflowEnterpriseAuthPayload)).resolves.toEqual(answer);
    expect(h.wire(start)).toHaveLength(1);
    const [request] = h.wire(start);
    expect(header(request, appHeader)).toBe(TEST_CONFIG.appId);
    expect(request).toMatchObject({ method: 'POST', withCredentials: true });
    expect(request.data).toEqual(
      explicit
        ? { ...emailTarget, ...fields, device }
        : { ...connection, device, scopes: TEST_CONFIG.scopes, redirect_url: h.platform.getCurrentUrl().origin },
    );
    expect(h.navigations).toEqual([]);
    expect(h.opened).toEqual([]);
  });

  test.each(['javascript:void(0)', 'not an address'])('TEST-5 REQ-3 rejects an unusable continuation: %s', async (auth_url) => {
    const h = harness(BOT_FRIENDLY);
    h.reply(start, { auth_url });
    const error = await outcome(h.sdk.enterpriseStart({ ...connection, redirect_url: callback }));
    expect(error).toBeInstanceOf(Error);
    expect(error).toMatchObject({ message: 'The federated start returned an address that is not http or https' });
    expect(h.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation: 'enterprise.start' })]);
    expect(h.navigations).toEqual([]);
    expect(h.opened).toEqual([]);
  });

  test('TEST-7 REQ-4 provider context and progress identify the federated start', async () => {
    const h = harness(HUMAN_BYO);
    const contexts: unknown[] = [];
    h.sdk.setAntiBotTokenProvider(async (context) => {
      contexts.push(context);
      return 'provider-proof';
    });

    await h.sdk.enterpriseStart({ ...emailTarget, redirect_url: callback });
    expect(contexts).toEqual([{ action: 'passflow_auth', operation: 'federated.start', provider: 'turnstile', siteKey: 'k' }]);
    expect(header(h.wire(start)[0], ANTI_BOT)).toBe('provider-proof');
    expect(h.challenges()).toEqual([]);
    expect(h.antiBotEvents()).toEqual([
      { event: PassflowEvent.AntiBotSolving, payload: expect.objectContaining({ operation: 'federated.start' }) },
      { event: PassflowEvent.AntiBotSolved, payload: expect.objectContaining({ operation: 'federated.start' }) },
    ]);
  });

  test.each([
    [ANTI_BOT_REQUIRED_ERROR_ID, 403, 1],
    [ANTI_BOT_FAILED_ERROR_ID, 403, 2],
    [ANTI_BOT_UNAVAILABLE_ERROR_ID, 503, 1],
  ] as const)('TEST-8 REQ-4 preserves %s after the allowed attempts', async (id, status, attempts) => {
    const h = harness(HUMAN_BUILTIN);
    h.reply(start, apiError(id, status));
    const error = await outcome(h.sdk.enterpriseStart({ ...connection, redirect_url: callback }));
    expect(h.wire(start)).toHaveLength(attempts);
    expect(h.challenges()).toHaveLength(attempts);
    expect(error).toMatchObject({ id, status });
    expectOneError(h, 'enterprise.start', id);
  });

  test.each([
    [{}, 'error.api.enterprise.start_input'],
    [{ ...connection, ...emailTarget }, 'error.api.enterprise.start_input'],
    [{ email: 'not an address' }, 'error.api.enterprise.email_invalid'],
    [emailTarget, 'error.api.enterprise.no_connection'],
    [emailTarget, 'error.api.enterprise.connection_ambiguous'],
    [connection, 'error.federated.connection.unavailable'],
  ] as const)('TEST-9 REQ-5 sends the target and surfaces the server refusal: %j / %s', async (target, id) => {
    const h = harness(BOT_FRIENDLY);
    h.reply(start, apiError(id, 400));
    const error = await outcome(h.sdk.enterpriseStart({ ...target, redirect_url: callback } as PassflowEnterpriseAuthPayload));
    expect(h.wire(start).map((r) => r.data)).toEqual([
      { ...target, device, redirect_url: callback, scopes: TEST_CONFIG.scopes },
    ]);
    expect(error).toBeInstanceOf(PassflowError);
    expect(error).toMatchObject({ id, status: 400 });
    expectOneError(h, 'enterprise.start', id);
  });
});

test.each(['enterprise.resolve', 'enterprise.start'] as const)(
  'TEST-10 REQ-5 %s preserves a raw 429 without retry',
  async (op) => {
    const h = harness(BOT_FRIENDLY);
    const path = op === 'enterprise.resolve' ? resolve : start;
    const data = { error: { id: 'error.api.rate_limited', status: 429, message: 'slow down' } };
    h.reply(path, fault(429, data, { 'retry-after': '17' }));

    const error = await outcome(
      op === 'enterprise.resolve'
        ? h.sdk.enterpriseResolve(EMAIL)
        : h.sdk.enterpriseStart({ email: EMAIL, redirect_url: callback }),
    );
    expect(h.wire(path)).toHaveLength(1);
    expect(axios.isAxiosError(error)).toBe(true);
    expect(error).not.toBeInstanceOf(PassflowError);
    expect(error).toMatchObject({ response: { status: 429, data, headers: { 'retry-after': '17' } } });
    expectOneError(h, op);
  },
);

test('TEST-12 REQ-7 enterprise exports describe the wire contract', () => {
  expect([PassflowEndpointPaths.enterpriseResolve, PassflowEndpointPaths.enterpriseStart]).toEqual([resolve, start]);
  expect([
    ENTERPRISE_EMAIL_INVALID_ERROR_ID,
    ENTERPRISE_START_INPUT_ERROR_ID,
    ENTERPRISE_NO_CONNECTION_ERROR_ID,
    ENTERPRISE_CONNECTION_AMBIGUOUS_ERROR_ID,
  ]).toEqual([
    'error.api.enterprise.email_invalid',
    'error.api.enterprise.start_input',
    'error.api.enterprise.no_connection',
    'error.api.enterprise.connection_ambiguous',
  ]);
  expectTypeOf<PassflowEnterpriseProtocol>().toEqualTypeOf<'oidc' | 'saml'>();
  expectTypeOf<PassflowEnterpriseConnection>().toEqualTypeOf<{
    connection_id: string;
    display_name: string;
    protocol: PassflowEnterpriseProtocol;
  }>();
  expectTypeOf<Passflow['enterpriseResolve']>().returns.resolves.toEqualTypeOf<PassflowEnterpriseResolveResponse>();
  expectTypeOf<PassflowEnterpriseResolveResponse['connections']>().toEqualTypeOf<PassflowEnterpriseConnection[]>();
  expectTypeOf<{ email: string }>().toMatchTypeOf<PassflowEnterpriseTarget>();
  expectTypeOf<{ connection_id: string }>().toMatchTypeOf<PassflowEnterpriseTarget>();
  expectTypeOf<{}>().not.toMatchTypeOf<PassflowEnterpriseTarget>();
  expectTypeOf<{ email: string; connection_id: string }>().not.toMatchTypeOf<PassflowEnterpriseTarget>();
  expectTypeOf<PassflowEnterpriseAuthPayload>().toMatchTypeOf<PassflowEnterpriseTarget>();
  expectTypeOf<PassflowEnterpriseStartBody>().toMatchTypeOf<
    PassflowEnterpriseTarget & { redirect_url: string; scopes: string[] }
  >();
});
