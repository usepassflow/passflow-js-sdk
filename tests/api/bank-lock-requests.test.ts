/**
 * Bank-lock app API: what goes on the wire for every BankLockAPI call, how answers map to
 * results, and how every documented error answer maps to the SDK's errors.
 *
 * Requests run through the real AxiosClient, interceptors included, and stop at a recording
 * adapter (see tests/helpers/bank-lock-fixtures.ts).
 */
import axios, { type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import {
  BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID,
  BANK_LOCK_NOT_CONFIGURED_ERROR_ID,
  BANK_LOCK_ORIGIN_NOT_ALLOWED_ERROR_ID,
  BankLockAPI,
  type BankLockRequest,
  Passflow,
  PassflowBankLockStepUpRequiredError,
  PassflowError,
  type Tokens,
} from '../../lib';
import { TwoFactorApiClient } from '../../lib/api/two-factor';
import { StorageManager } from '../../lib/storage';
import {
  type Answer,
  assertionCredential,
  attestationCredential,
  bodyOf,
  type Captured,
  capture,
  errorBody,
  headerOf,
  queryOf,
  REQUEST_ID,
  recordingAdapter,
  STEP_UP_HEADER_KEY,
  STEP_UP_HEADER_VETO,
  sampleClosedRequest,
  sampleKey,
  sampleKeyStart,
  sampleList,
  sampleRequest,
  sampleSignStart,
  TENANT,
  where,
} from '../helpers/bank-lock-fixtures';
import { TEST_CONFIG } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const CONFIG = {
  ...TEST_CONFIG,
  url: 'https://passflow.example.test',
  keyStoragePrefix: '',
  parseQueryParams: false,
  refreshCoordination: 'none' as const,
};

const BASE = '/user/bank-lock';
const T = TENANT;
const R = REQUEST_ID;

async function rejection(result: Promise<unknown>): Promise<unknown> {
  try {
    await result;
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to reject');
}

const newApi = () => new BankLockAPI(CONFIG, new StorageManager({ prefix: '' }));

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('BankLockAPI wire format', () => {
  test('REQ-1 listRequests without a query sends GET on the tenant requests path with no query string', async () => {
    const api = newApi();
    const list = sampleList();
    const requests = capture(api, () => ({ status: 200, data: list }));

    await expect(api.listRequests(T)).resolves.toEqual(list);

    expect(requests).toHaveLength(1);
    expect(where(requests[0])).toMatchObject({
      method: 'GET',
      path: `${BASE}/tenants/${T}/requests`,
      search: '',
      origin: CONFIG.url,
    });
    expect(bodyOf(requests[0])).toBeUndefined();
  });

  test('REQ-1 listRequests URL-encodes the tenant id', async () => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 200, data: { requests: [], next_cursor: null } }));

    await expect(api.listRequests('t 1')).resolves.toEqual({ requests: [], next_cursor: null });

    expect(where(requests[0]).path).toBe(`${BASE}/tenants/t%201/requests`);
  });

  test('REQ-1 listRequests sends every given query key, open=false included', async () => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 200, data: { requests: [], next_cursor: null } }));

    await api.listRequests('T', { open: false, limit: 10, cursor: 'c' });

    const { path } = where(requests[0]);
    expect(path).toBe(`${BASE}/tenants/T/requests`);
    expect(queryOf(requests[0])).toEqual({ open: 'false', limit: '10', cursor: 'c' });
  });

  test('REQ-1 listRequests sends only the query keys whose value is not undefined', async () => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 200, data: { requests: [], next_cursor: null } }));

    await api.listRequests('T', { limit: 5, open: undefined, cursor: undefined });
    await api.listRequests('T', {});

    expect(queryOf(requests[0])).toEqual({ limit: '5' });
    expect(where(requests[1]).search).toBe('');
  });

  test('REQ-1 listRequests resolves with the page as answered, an empty page with a cursor included', async () => {
    const api = newApi();
    const page = { requests: [], next_cursor: 'more' };
    const requests = capture(api, () => ({ status: 200, data: page }));

    await expect(api.listRequests(T)).resolves.toEqual(page);
    expect(requests).toHaveLength(1);
  });

  test('REQ-2 getRequest sends GET on the request path, both ids URL-encoded', async () => {
    const api = newApi();
    const request = sampleRequest();
    const requests = capture(api, () => ({ status: 200, data: request }));

    await expect(api.getRequest('t 1', 'r/2')).resolves.toEqual(request);

    expect(where(requests[0])).toMatchObject({ method: 'GET', path: `${BASE}/tenants/t%201/requests/r%2F2` });
    expect(bodyOf(requests[0])).toBeUndefined();
  });

  test('REQ-2 getRequest answers a closed request with every nullable field filled in', async () => {
    const api = newApi();
    const closed = sampleClosedRequest();
    capture(api, () => ({ status: 200, data: closed }));

    const got: BankLockRequest = await api.getRequest(T, 'req-2');
    expect(got).toEqual(closed);
  });

  const postCalls: Array<[string, (api: BankLockAPI) => Promise<unknown>, string, unknown]> = [
    ['REQ-3 cancelRequest', (a) => a.cancelRequest(T, R), `${BASE}/tenants/${T}/requests/${R}/cancel`, {}],
    ['REQ-4 signStart', (a) => a.signStart(T, R), `${BASE}/tenants/${T}/requests/${R}/sign/start`, {}],
    [
      'REQ-5 signComplete',
      (a) => a.signComplete(T, R, assertionCredential() as never),
      `${BASE}/tenants/${T}/requests/${R}/sign/complete`,
      { response: assertionCredential() },
    ],
    ['REQ-6 veto', (a) => a.veto(T, R), `${BASE}/tenants/${T}/requests/${R}/veto`, {}],
    ['REQ-8 addKeyStart()', (a) => a.addKeyStart(), `${BASE}/keys/add/start`, {}],
    ['REQ-8 addKeyStart(name)', (a) => a.addKeyStart('Desk key'), `${BASE}/keys/add/start`, { name: 'Desk key' }],
    [
      'REQ-9 addKeyComplete(response)',
      (a) => a.addKeyComplete(attestationCredential() as never),
      `${BASE}/keys/add/complete`,
      { response: attestationCredential() },
    ],
    [
      'REQ-9 addKeyComplete(response, name)',
      (a) => a.addKeyComplete(attestationCredential() as never, 'Desk key'),
      `${BASE}/keys/add/complete`,
      { name: 'Desk key', response: attestationCredential() },
    ],
  ];

  test.each(postCalls)('%s sends POST with the documented path and body', async (_name, call, path, body) => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 200, data: {} }));

    await call(api);

    expect(requests).toHaveLength(1);
    expect(where(requests[0])).toMatchObject({ method: 'POST', path, search: '' });
    expect(bodyOf(requests[0])).toEqual(body);
  });

  test('REQ-3..6 request-level POSTs URL-encode the tenant and request ids', async () => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 200, data: sampleRequest() }));

    await api.cancelRequest('t 1', 'r/2');
    await api.signStart('t 1', 'r/2');
    await api.signComplete('t 1', 'r/2', assertionCredential() as never);
    await api.veto('t 1', 'r/2');

    expect(requests.map((c) => where(c).path)).toEqual([
      `${BASE}/tenants/t%201/requests/r%2F2/cancel`,
      `${BASE}/tenants/t%201/requests/r%2F2/sign/start`,
      `${BASE}/tenants/t%201/requests/r%2F2/sign/complete`,
      `${BASE}/tenants/t%201/requests/r%2F2/veto`,
    ]);
  });

  test('REQ-3 cancelRequest resolves with the answered request', async () => {
    const api = newApi();
    const cancelled = sampleClosedRequest();
    capture(api, () => ({ status: 200, data: cancelled }));
    await expect(api.cancelRequest(T, 'req-2')).resolves.toEqual(cancelled);
  });

  test('REQ-4 signStart resolves with public_key, nonce and payload_hash as answered', async () => {
    const api = newApi();
    const start = sampleSignStart();
    capture(api, () => ({ status: 200, data: start }));
    const got = await api.signStart(T, R);
    expect(got).toEqual(start);
    expect(got.payload_hash).toBe(sampleRequest().payload_hash);
  });

  test('REQ-5 signComplete resolves with the answered request', async () => {
    const api = newApi();
    const signed = { ...sampleRequest(), state: 'waiting' as const };
    capture(api, () => ({ status: 200, data: signed }));
    await expect(api.signComplete(T, R, assertionCredential() as never)).resolves.toEqual(signed);
  });

  test('REQ-6 veto resolves with the answered request', async () => {
    const api = newApi();
    const vetoed = {
      ...sampleRequest(),
      state: 'vetoed' as const,
      vetoes: [{ user_id: 'user-v', at: '2026-12-06T12:00:00Z' }],
    };
    capture(api, () => ({ status: 200, data: vetoed }));
    await expect(api.veto(T, R)).resolves.toEqual(vetoed);
  });

  test('REQ-7 listKeys sends GET /user/bank-lock/keys and resolves with { keys }', async () => {
    const api = newApi();
    const answer = {
      keys: [sampleKey(), { ...sampleKey(), id: 'key-2', usable: false, last_used_at: '2026-12-01T00:00:00Z' }],
    };
    const requests = capture(api, () => ({ status: 200, data: answer }));

    await expect(api.listKeys()).resolves.toEqual(answer);
    expect(where(requests[0])).toMatchObject({ method: 'GET', path: `${BASE}/keys`, search: '' });
  });

  test('REQ-8 addKeyStart resolves with the creation options as answered', async () => {
    const api = newApi();
    const start = sampleKeyStart();
    capture(api, () => ({ status: 200, data: start }));
    await expect(api.addKeyStart('Desk key')).resolves.toEqual(start);
  });

  test('REQ-9 addKeyComplete resolves with the 201 key', async () => {
    const api = newApi();
    const key = sampleKey();
    capture(api, () => ({ status: 201, data: key }));
    await expect(api.addKeyComplete(attestationCredential() as never, 'Desk key')).resolves.toEqual(key);
  });

  test('REQ-10 deleteKey sends DELETE on the URL-encoded key path and resolves undefined on 204', async () => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 204, data: '' }));

    await expect(api.deleteKey('k/1 x')).resolves.toBeUndefined();
    expect(where(requests[0])).toMatchObject({ method: 'DELETE', path: `${BASE}/keys/k%2F1%20x` });
  });

  test('REQ-10 deleteKey resolves undefined whatever the 204 body', async () => {
    const api = newApi();
    capture(api, () => ({ status: 204, data: { ignored: true } }));
    await expect(api.deleteKey('key-1')).resolves.toBeUndefined();
  });

  test('REQ-11 no call sets an Origin header', async () => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 200, data: {} }));

    await api.listRequests(T);
    await api.getRequest(T, R);
    await api.cancelRequest(T, R);
    await api.signStart(T, R);
    await api.signComplete(T, R, assertionCredential() as never);
    await api.veto(T, R);
    await api.listKeys();
    await api.addKeyStart('n');
    await api.addKeyComplete(attestationCredential() as never, 'n');
    await api.deleteKey('key-1');

    expect(requests).toHaveLength(10);
    for (const config of requests) {
      expect(headerOf(config, 'Origin')).toBeUndefined();
    }
  });
});

describe('error mapping', () => {
  type Call = (api: BankLockAPI) => Promise<unknown>;
  const calls: Record<string, Call> = {
    list: (a) => a.listRequests(T),
    get: (a) => a.getRequest(T, R),
    cancel: (a) => a.cancelRequest(T, R),
    signStart: (a) => a.signStart(T, R),
    signComplete: (a) => a.signComplete(T, R, assertionCredential() as never),
    veto: (a) => a.veto(T, R),
    keys: (a) => a.listKeys(),
    addStart: (a) => a.addKeyStart('Desk key'),
    addComplete: (a) => a.addKeyComplete(attestationCredential() as never, 'Desk key'),
    deleteKey: (a) => a.deleteKey('key-1'),
  };

  const plainErrors: Array<[number, string, keyof typeof calls]> = [
    [400, BANK_LOCK_ORIGIN_NOT_ALLOWED_ERROR_ID, 'signStart'],
    [400, BANK_LOCK_ORIGIN_NOT_ALLOWED_ERROR_ID, 'addStart'],
    [400, 'error.banklock.signature.invalid', 'signComplete'],
    [400, 'error.banklock.key.invalid', 'addComplete'],
    [400, 'error.banklock.key.not_attested', 'addComplete'],
    [400, 'error.banklock.key.not_certified', 'addComplete'],
    [400, 'error.banklock.key.not_hardware', 'addComplete'],
    [400, 'error.banklock.key.uv_required', 'addComplete'],
    [403, 'error.banklock.not_approver', 'signStart'],
    [403, 'error.banklock.no_key', 'signStart'],
    [403, 'error.banklock.cancel.not_allowed', 'cancel'],
    [403, 'error.banklock.veto.not_allowed', 'veto'],
    [403, 'error.banklock.key.not_certified', 'addComplete'],
    [404, 'error.banklock.request.not_found', 'get'],
    [404, 'error.banklock.key.not_found', 'deleteKey'],
    [409, 'error.banklock.request.closed', 'signStart'],
    [409, 'error.banklock.already_signed', 'signComplete'],
    [409, 'error.banklock.request.corrupt', 'signStart'],
    [409, 'error.banklock.request.changed', 'signComplete'],
    [409, 'error.banklock.veto.already', 'veto'],
    [409, 'error.banklock.key.limit', 'addStart'],
    [409, 'error.banklock.key.exists', 'addComplete'],
    [410, 'error.banklock.request.expired', 'signStart'],
    [501, BANK_LOCK_NOT_CONFIGURED_ERROR_ID, 'list'],
    [501, BANK_LOCK_NOT_CONFIGURED_ERROR_ID, 'keys'],
    [503, 'error.banklock.mds.unavailable', 'addComplete'],
  ];

  test('REQ-12 the exported error id constants have the documented values', () => {
    expect(BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID).toBe('error.banklock.key.step_up_required');
    expect(BANK_LOCK_ORIGIN_NOT_ALLOWED_ERROR_ID).toBe('error.banklock.origin.not_allowed');
    expect(BANK_LOCK_NOT_CONFIGURED_ERROR_ID).toBe('error.banklock.not_configured');
  });

  test.each(plainErrors)(
    'REQ-12 %i %s on %s rejects with a plain PassflowError carrying the server id and status',
    async (status, id, call) => {
      const api = newApi();
      const requests = capture(api, () => ({ status, data: errorBody(id, status) }));

      const error = await rejection(calls[call](api));

      expect(error).toBeInstanceOf(PassflowError);
      expect(error).not.toBeInstanceOf(PassflowBankLockStepUpRequiredError);
      expect(error).toMatchObject({ id, status });
      expect(requests.length).toBeGreaterThanOrEqual(1);
    },
  );

  test('REQ-13 veto 401 with empty body and the challenge header rejects with the step-up error read from the header', async () => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 401, data: '', headers: { 'www-authenticate': STEP_UP_HEADER_VETO } }));

    const error = await rejection(api.veto(T, R));

    expect(error).toBeInstanceOf(PassflowBankLockStepUpRequiredError);
    expect(error).toBeInstanceOf(PassflowError);
    const stepUp = error as PassflowBankLockStepUpRequiredError;
    expect(stepUp.name).toBe('PassflowBankLockStepUpRequiredError');
    expect(stepUp.id).toBe('error.http.401');
    expect(stepUp.status).toBe(401);
    expect(stepUp.challenge).toMatchObject({ acrValues: '2', requiredLevel: 2 });
    expect(requests).toHaveLength(1);
  });

  test('REQ-13 veto 401 with empty body and no header rejects with the step-up error and the default challenge', async () => {
    const api = newApi();
    const requests = capture(api, () => ({ status: 401, data: '' }));

    const error = await rejection(api.veto(T, R));

    expect(error).toBeInstanceOf(PassflowBankLockStepUpRequiredError);
    const stepUp = error as PassflowBankLockStepUpRequiredError;
    expect(stepUp.id).toBe('error.http.401');
    expect(stepUp.status).toBe(401);
    expect(stepUp.challenge).toEqual({ acrValues: '2', requiredLevel: 2, status: 401 });
    expect(requests).toHaveLength(1);
  });

  test('REQ-14 a 401 with a Passflow JSON token error on a bank-lock route stays a plain PassflowError', async () => {
    const api = newApi();
    capture(api, () => ({ status: 401, data: errorBody('error.token.expired', 401) }));

    const error = await rejection(api.veto(T, R));

    expect(error).toBeInstanceOf(PassflowError);
    expect(error).not.toBeInstanceOf(PassflowBankLockStepUpRequiredError);
    expect(error).toMatchObject({ id: 'error.token.expired', status: 401 });
  });

  test('REQ-14 a 401 with a Passflow JSON error on a GET bank-lock route stays a plain PassflowError', async () => {
    const api = newApi();
    capture(api, () => ({ status: 401, data: errorBody('error.token.invalid', 401) }));

    const error = await rejection(api.listKeys());

    expect(error).not.toBeInstanceOf(PassflowBankLockStepUpRequiredError);
    expect(error).toMatchObject({ id: 'error.token.invalid', status: 401 });
  });

  const keyStepUp: Array<[string, Record<string, string>, Record<string, unknown>, 'toMatchObject' | 'toEqual']> = [
    [
      'with the challenge header',
      { 'www-authenticate': STEP_UP_HEADER_KEY },
      { acrValues: '2', requiredLevel: 2, maxAge: 600 },
      'toMatchObject',
    ],
    ['without a header', {}, { acrValues: '2', requiredLevel: 2, maxAge: 600, status: 403 }, 'toEqual'],
  ];

  describe.each(keyStepUp)('REQ-15 key add 403 step_up_required %s', (_label, headers, challenge, matcher) => {
    test.each([
      ['addKeyStart', (a: BankLockAPI) => a.addKeyStart('Desk key')],
      ['addKeyComplete', (a: BankLockAPI) => a.addKeyComplete(attestationCredential() as never, 'Desk key')],
    ])('%s rejects with the step-up error, maxAge 600', async (_name, call) => {
      const api = newApi();
      capture(api, () => ({
        status: 403,
        data: errorBody(BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID, 403),
        headers,
      }));

      const error = await rejection(call(api));

      expect(error).toBeInstanceOf(PassflowBankLockStepUpRequiredError);
      expect(error).toBeInstanceOf(PassflowError);
      const stepUp = error as PassflowBankLockStepUpRequiredError;
      expect(stepUp.name).toBe('PassflowBankLockStepUpRequiredError');
      expect(stepUp.id).toBe(BANK_LOCK_KEY_STEP_UP_REQUIRED_ERROR_ID);
      expect(stepUp.status).toBe(403);
      if (matcher === 'toEqual') expect(stepUp.challenge).toEqual(challenge);
      else expect(stepUp.challenge).toMatchObject(challenge);
    });
  });
});

describe('REQ-16 empty or non-Passflow error bodies on other routes', () => {
  const cases: Array<[number, unknown, string]> = [
    [400, '', 'error.http.400'],
    [401, '', 'error.http.401'],
    [500, '', 'error.http.500'],
    [404, 'Not Found', 'error.http.404'],
    [500, null, 'error.http.500'],
  ];

  test.each(cases)('%i with body %j rejects with PassflowError %s, not a TypeError', async (status, data, id) => {
    const api = new TwoFactorApiClient(CONFIG, new StorageManager({ prefix: '' }));
    capture(api, () => ({ status, data }));

    const error = await rejection(api.getTrustedDevices());

    expect(error).not.toBeInstanceOf(TypeError);
    expect(error).toBeInstanceOf(PassflowError);
    expect(error).not.toBeInstanceOf(PassflowBankLockStepUpRequiredError);
    expect(error).toMatchObject({ id, status });
  });

  test('a 502 with an empty body stays error.service.unavailable', async () => {
    const api = new TwoFactorApiClient(CONFIG, new StorageManager({ prefix: '' }));
    capture(api, () => ({ status: 502, data: '' }));

    const error = await rejection(api.getTrustedDevices());

    expect(error).toBeInstanceOf(PassflowError);
    expect(error).toMatchObject({ id: 'error.service.unavailable' });
  });

  test('an empty-body 400 on a bank-lock route rejects with PassflowError error.http.400', async () => {
    const api = newApi();
    capture(api, () => ({ status: 400, data: '' }));

    const error = await rejection(api.signStart(T, R));

    expect(error).not.toBeInstanceOf(TypeError);
    expect(error).not.toBeInstanceOf(PassflowBankLockStepUpRequiredError);
    expect(error).toMatchObject({ id: 'error.http.400', status: 400 });
  });
});

describe('through a Passflow instance', () => {
  let issued = 0;
  const pairOf = (iat: number): Tokens => {
    issued += 1;
    return {
      access_token: jwt({ sub: 'user-1', sid: 's1', exp: 4_102_444_800, iat, acr: '1', jti: `a-${issued}`, type: 'access' }),
      refresh_token: jwt({ sub: 'user-1', sid: 's1', exp: 4_102_444_800, iat, jti: `r-${issued}`, type: 'refresh' }),
      scopes: TEST_CONFIG.scopes,
    };
  };

  let instance: Passflow | undefined;

  afterEach(() => {
    instance?.dispose();
    instance = undefined;
  });

  /** Every SDK axios instance answers through `answer`; bank-lock requests are recorded. */
  function boot(answer: (config: Captured) => Answer) {
    const all: Captured[] = [];
    const adapter = recordingAdapter(all, (config) => {
      if (config.url === '/app/settings') return { status: 200, data: { id: CONFIG.appId, pkce_enabled: false } };
      return answer(config);
    });
    const create = axios.create.bind(axios);
    vi.spyOn(axios, 'create').mockImplementation((config) => create({ ...config, adapter }));
    const passflow = new Passflow(CONFIG);
    instance = passflow;
    const bankLock = () => all.filter((c: InternalAxiosRequestConfig) => where(c).path.startsWith(BASE));
    const refreshes = () => all.filter((c: InternalAxiosRequestConfig) => where(c).path.includes('/auth/refresh'));
    return { passflow, bankLock, refreshes };
  }

  const okAnswer = (config: Captured): Answer => {
    const { method, path } = where(config);
    if (path.endsWith('/sign/start')) return { status: 200, data: sampleSignStart() };
    if (path.endsWith('/keys/add/start')) return { status: 200, data: sampleKeyStart() };
    if (path.endsWith('/keys/add/complete')) return { status: 201, data: sampleKey() };
    if (path === `${BASE}/keys` && method === 'GET') return { status: 200, data: { keys: [sampleKey()] } };
    if (method === 'DELETE') return { status: 204, data: '' };
    if (path.endsWith('/requests') && method === 'GET') return { status: 200, data: sampleList() };
    return { status: 200, data: sampleRequest() };
  };

  test('REQ-17 every bank-lock route goes with the stored access token as Bearer and no SDK-set Origin', async () => {
    const { passflow, bankLock } = boot(okAnswer);
    const tokens = pairOf(1_700_000_000);
    passflow.setTokens(tokens);

    await passflow.bankLock.listRequests(T);
    await passflow.bankLock.getRequest(T, R);
    await passflow.bankLock.cancelRequest(T, R);
    await passflow.bankLock.sign(T, R).catch(() => undefined);
    await passflow.bankLock.veto(T, R);
    await passflow.bankLock.listKeys();
    await passflow.bankLock.addKey('Desk key').catch(() => undefined);
    await passflow.bankLock.deleteKey('key-1');

    const sent = bankLock();
    expect(sent.length).toBeGreaterThanOrEqual(8);
    for (const config of sent) {
      expect(headerOf(config, 'Authorization')).toBe(`Bearer ${tokens.access_token}`);
      expect(headerOf(config, 'Origin')).toBeUndefined();
      expect(where(config).origin).toBe(CONFIG.url);
    }
  });

  test('REQ-18 passflow.bankLock exists and setAppId reaches its client', async () => {
    const { passflow, bankLock } = boot(okAnswer);
    passflow.setTokens(pairOf(1_700_000_000));
    expect(passflow.bankLock).toBeDefined();

    passflow.setAppId('app-bank-lock-qa');
    await passflow.bankLock.listKeys();

    const config = bankLock()[0];
    const json = (config.headers as unknown as { toJSON: () => Record<string, unknown> }).toJSON();
    expect(Object.values(json)).toContain('app-bank-lock-qa');
  });

  test('REQ-19 the veto 401 with a readable challenge is sent once, triggers no refresh, and surfaces the step-up error', async () => {
    const { passflow, bankLock, refreshes } = boot((config) => {
      if (where(config).path.endsWith('/veto')) {
        return { status: 401, data: '', headers: { 'www-authenticate': STEP_UP_HEADER_VETO } };
      }
      return okAnswer(config);
    });
    passflow.setTokens(pairOf(1_700_000_000));

    const error = await rejection(passflow.bankLock.veto(T, R));

    expect(error).toBeInstanceOf(PassflowBankLockStepUpRequiredError);
    expect((error as PassflowBankLockStepUpRequiredError).challenge).toMatchObject({ acrValues: '2', requiredLevel: 2 });
    expect(bankLock()).toHaveLength(1);
    expect(refreshes()).toHaveLength(0);
  });
});
