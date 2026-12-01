/**
 * Discovery of a user's second factors: the query sent to GET /v2/user/2fa/methods and the
 * fields each answer item keeps.
 * Real Axios interceptors run; no requests leave the test.
 */
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { APP_ID_HEADER_KEY } from '../../lib/constants';
import { Passflow, type RegisteredTwoFactorMethod, type RegisteredTwoFactorMethodsQuery } from '../../lib/index';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';

const CONFIG = {
  ...TEST_CONFIG,
  url: 'https://passflow.example.test',
  keyStoragePrefix: '',
  parseQueryParams: false,
  refreshCoordination: 'none' as const,
};
const STORED_BEARER = 'Bearer ' + VALID_TOKENS.access_token;
const METHODS = '/v2/user/2fa/methods';

type Answer = { status: number; data: unknown; headers?: Record<string, string> };
type Request = InternalAxiosRequestConfig;

const ok = (data: unknown): Answer => ({ status: 200, data });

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

function setup(answer: Answer) {
  const requests: Request[] = [];
  const adapter: AxiosAdapter = async (config) => {
    requests.push(config);
    let reply: Answer | undefined;
    const path = (config.url ?? '').split('?')[0];
    if (path === '/app/settings') reply = ok({ id: CONFIG.appId, pkce_enabled: false });
    else if (path === METHODS) reply = answer;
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

const onMethods = (requests: Request[]) => requests.filter((request) => (request.url ?? '').split('?')[0] === METHODS);

/** The full URL axios would send, split into path and sorted query pairs. */
function sentUrl(request: Request) {
  const url = new URL(axios.getUri(request));
  const query = [...url.searchParams.entries()].sort(([a], [b]) => a.localeCompare(b));
  return { origin: url.origin, path: url.pathname, query, search: url.search };
}

const ITEMS = [
  {
    id: 'email-1',
    method: 'email_otp',
    name: 'Email',
    user_id: 'user-123',
    app_id: 'test-app-id',
    is_passkey_for_1fa: false,
    created_at: '2026-11-01T00:00:00Z',
    updated_at: '2026-11-01T00:00:00Z',
    last_used_at: '2026-11-30T00:00:00Z',
    reaches_acr_max: '2',
    requires_prepare: true,
    code_sent_to_hint: 'j***@e***.com',
    recommended: true,
    preferred: true,
  },
  {
    id: 'totp-1',
    method: 'totp',
    reaches_acr_max: '2',
    requires_prepare: false,
    code_sent_to_hint: '',
    recommended: false,
    preferred: false,
  },
  {
    id: 'sms-1',
    method: 'sms_otp',
    reaches_acr_max: '',
    requires_prepare: true,
    code_sent_to_hint: '+1 ***-***-1234',
    recommended: false,
    preferred: false,
  },
];

describe('REQ-18 the discovery query', () => {
  test('TEST-31 no argument sends no query string', async () => {
    const { passflow, requests } = setup(ok({ registered_methods: ITEMS, total_count: ITEMS.length }));

    await passflow.twoFactor.getRegisteredMethods();

    const sent = onMethods(requests);
    expect(sent).toHaveLength(1);
    expect(sent[0].method).toBe('get');
    expect(axios.getUri(sent[0])).toBe(CONFIG.url + METHODS);
    expect(sentUrl(sent[0]).search).toBe('');
    expect(sent[0].headers.get(APP_ID_HEADER_KEY)).toBe(CONFIG.appId);
    expect(sent[0].headers.get('Authorization')).toBe(STORED_BEARER);
  });

  test('TEST-32 purpose upgrade and required_acr 2 send exactly those params', async () => {
    const { passflow, requests } = setup(ok({ registered_methods: ITEMS, total_count: ITEMS.length }));
    const query: RegisteredTwoFactorMethodsQuery = { purpose: 'upgrade', required_acr: '2' };

    await passflow.twoFactor.getRegisteredMethods(query);

    const sent = onMethods(requests);
    expect(sent).toHaveLength(1);
    expect(sent[0].method).toBe('get');
    const url = sentUrl(sent[0]);
    expect(url.origin + url.path).toBe(CONFIG.url + METHODS);
    expect(url.query).toEqual([
      ['purpose', 'upgrade'],
      ['required_acr', '2'],
    ]);
    expect(sent[0].headers.get('Authorization')).toBe(STORED_BEARER);
  });

  test('TEST-33 purpose two_factor with max_age sends both and no undefined keys', async () => {
    const { passflow, requests } = setup(ok({ registered_methods: ITEMS, total_count: ITEMS.length }));

    await passflow.twoFactor.getRegisteredMethods({ purpose: 'two_factor', max_age: 300, required_acr: undefined });

    const url = sentUrl(onMethods(requests)[0]);
    expect(url.query).toEqual([
      ['max_age', '300'],
      ['purpose', 'two_factor'],
    ]);
  });
});

describe('REQ-19 the discovery answer', () => {
  test('TEST-34 every item keeps its discovery fields, in server order', async () => {
    const { passflow } = setup(ok({ registered_methods: ITEMS, total_count: ITEMS.length }));

    const result: RegisteredTwoFactorMethod[] = await passflow.twoFactor.getRegisteredMethods({ purpose: 'two_factor' });

    expect(result).toEqual(ITEMS);
    expect(result.map((item) => item.method)).toEqual(['email_otp', 'totp', 'sms_otp']);
    const first = result[0];
    const hint: string | undefined = first.code_sent_to_hint;
    const reaches: '1' | '2' | '3' | '' | undefined = first.reaches_acr_max;
    expect(hint).toBe('j***@e***.com');
    expect(reaches).toBe('2');
    expect(first.requires_prepare).toBe(true);
    expect(first.recommended).toBe(true);
    expect(first.preferred).toBe(true);
    expect(result[1].code_sent_to_hint).toBe('');
    expect(result[1].requires_prepare).toBe(false);
    expect(result[2].reaches_acr_max).toBe('');
  });
});
