/**
 * `ssoCompanyLogin(email)`: whether an address belongs to a company, and `PassflowError.connection_id`.
 * A real Passflow over the stubbed transport. The email goes in the request body and nowhere else, so
 * the failures are searched deeply for it.
 */
import axios, { type AxiosAdapter, AxiosError } from 'axios';
import { describe, expect, onTestFinished, test, vi } from 'vitest';
import {
  COMPANY_LOGIN_REQUIRED_ERROR_ID,
  Passflow,
  type PassflowConfig,
  PassflowError,
  PassflowEvent,
  PassflowSendRefusedError,
} from '../../lib/index';
import {
  AGENT_TOOL,
  ANTI_BOT,
  apiError,
  BOT_FRIENDLY,
  fault,
  type Harness,
  HUMAN_BUILTIN,
  harness,
  header,
  outcome,
} from '../anti-bot/harness';
import { TEST_CONFIG } from '../helpers/fixtures';
import { COMPLETE, GOOGLE, GOOGLE_TOKEN, CHALLENGE as NATIVE_CHALLENGE, START as NATIVE_START } from '../helpers/google-native';

const COMPANY_LOGIN = '/auth/sso/company-login';
const MARKER = 'zq-marker';
const EMAIL = `Ann.${MARKER}+x@acme.example`;
const BODY_WITH_EMAIL = JSON.stringify({ email: EMAIL });

/** Every path under `value` whose key or string holds the marker, own hidden properties and maps included. */
function leaks(value: unknown, path = '$', seen = new Set<unknown>()): string[] {
  if (typeof value === 'string') return value.includes(MARKER) ? [path] : [];
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null || seen.has(value)) return [];
  seen.add(value);
  const inside =
    value instanceof Map || value instanceof Set ? [...value].flatMap((v, i) => leaks(v, `${path}<${i}>`, seen)) : [];
  return Reflect.ownKeys(value).reduce((found, key) => {
    const at = `${path}.${String(key)}`;
    const { value: child } = Object.getOwnPropertyDescriptor(value, key) ?? {};
    return [...found, ...(String(key).includes(MARKER) ? [at] : []), ...leaks(child, at, seen)];
  }, inside);
}

function watchConsole() {
  const written: unknown[][] = [];
  for (const method of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
    vi.spyOn(console, method).mockImplementation((...args) => written.push(args));
  }
  return written;
}

/** Runs a call that must fail: a `PassflowError`, one `Error` event, and the email in none of it. */
async function refused(answer: unknown): Promise<{ h: Harness; error: PassflowError }> {
  const written = watchConsole();
  const h = harness(BOT_FRIENDLY);
  h.reply(COMPANY_LOGIN, answer);
  const error = await outcome(h.sdk.ssoCompanyLogin(EMAIL));
  await new Promise((done) => setTimeout(done, 25));

  expect(error).toBeInstanceOf(PassflowError);
  expect(axios.isAxiosError(error)).toBe(false);
  const { id, message } = error as PassflowError;
  expect(h.of(PassflowEvent.Error)).toEqual([{ operation: 'sso.company-login', message, code: id, originalError: error }]);
  expect(h.wire(COMPANY_LOGIN)).toHaveLength(1);
  expect(leaks({ error, events: h.events, written })).toEqual([]);
  return { h, error: error as PassflowError };
}

test('the search finds an email in the body of a raw request error, below an error', () => {
  const raw = new AxiosError('Request failed', 'ERR_BAD_REQUEST', { data: BODY_WITH_EMAIL } as never);
  const hidden = new Error('hidden');
  Object.defineProperty(hidden, 'cause', { value: new Map([['raw', raw]]), enumerable: false });
  expect(leaks({ hidden })).toEqual(['$.hidden.cause<0>.1.config.data']);
});

describe('ssoCompanyLogin: the request', () => {
  test.each([
    ['human_only', HUMAN_BUILTIN],
    ['bot_friendly', BOT_FRIENDLY],
  ])('is one POST with { email } as given and no more, on a %s app', async (_name, settings) => {
    // The shared recorder keeps the path only, so this client sits on a transport that keeps the address.
    const h = harness(settings);
    h.reply(COMPANY_LOGIN, { company_login: 'none' });
    const inner = axios.defaults.adapter as AxiosAdapter;
    const addresses: string[] = [];
    axios.defaults.adapter = (request) => {
      addresses.push(axios.getUri(request));
      return inner(request);
    };
    const sdk = new Passflow({
      ...TEST_CONFIG,
      parseQueryParams: false,
      refreshCoordination: 'none',
      platform: h.platform,
    } as PassflowConfig);
    onTestFinished(() => sdk.dispose());
    const onAuthChange = vi.fn();
    sdk.subscribe({ onAuthChange });

    await sdk.ssoCompanyLogin(EMAIL);

    expect(h.wire(COMPANY_LOGIN)).toHaveLength(1);
    const [request] = h.wire(COMPANY_LOGIN);
    expect(request?.method).toBe('POST');
    expect(request?.data).toEqual({ email: EMAIL });
    expect(request?.withCredentials).toBeFalsy();
    expect(header(request, 'X-Passflow-ClientID')).toBe(TEST_CONFIG.appId);
    expect(header(request, ANTI_BOT)).toBeUndefined();
    expect(header(request, AGENT_TOOL)).toBeUndefined();
    expect(h.challenges()).toEqual([]);
    expect(addresses.filter((address) => new URL(address).pathname === COMPANY_LOGIN)).toEqual([
      TEST_CONFIG.url + COMPANY_LOGIN,
    ]);
    expect(leaks({ addresses, headers: h.requests.map((r) => r.headers) })).toEqual([]);
    expect(onAuthChange).not.toHaveBeenCalled();
    expect(h.navigations).toEqual([]);
  });
});

describe('ssoCompanyLogin: the answer', () => {
  const none = { company_login: 'none' };
  test.each([
    [{ company_login: 'none' }, none],
    [{ company_login: 'none', connection_id: 'c1' }, none],
    [
      { company_login: 'possible', connection_id: 'c1' },
      { company_login: 'possible', connection_id: 'c1' },
    ],
    [
      { company_login: 'required', connection_id: 'c1' },
      { company_login: 'required', connection_id: 'c1' },
    ],
    [
      { company_login: 'some-later-value', connection_id: 'c1' },
      { company_login: 'possible', connection_id: 'c1' },
    ],
    [{ connection_id: 'c1' }, { company_login: 'possible', connection_id: 'c1' }],
    [{ company_login: 'some-later-value' }, none],
    [{ company_login: 'possible' }, none],
    [{ company_login: 'required' }, none],
    [{ company_login: 'possible', connection_id: '' }, none],
    [{ company_login: 'possible', connection_id: 7 }, none],
  ])('%j reads as %j', async (answer, expected) => {
    const h = harness(BOT_FRIENDLY);
    h.reply(COMPANY_LOGIN, answer);
    await expect(h.sdk.ssoCompanyLogin(EMAIL)).resolves.toStrictEqual(expected);
    expect(h.of(PassflowEvent.Error)).toEqual([]);
  });
});

describe('ssoCompanyLogin: failures', () => {
  test('a wrong email rejects with the id and message of the server', async () => {
    const id = 'error.api.request.body.email.invalid';
    const { error } = await refused(fault(400, { error: { id, message: 'Enter a valid email.', status: 400, time: 't' } }));
    expect(error).toMatchObject({ id, message: 'Enter a valid email.', status: 400 });
  });

  test('a 429, which the client passes on raw, rejects with a plain error and is not sent again', async () => {
    const { error } = await refused(
      fault(429, { error: { id: 'error.api.rate_limited', message: 'slow down', status: 429 } }, { 'retry-after': '17' }),
    );
    expect(error).toMatchObject({ id: 'error.api.rate_limited', message: 'slow down', status: 429, retryAfter: 17 });
    expect('cause' in error).toBe(false);
  });

  test.each([
    [{}],
    [{ 'retry-after': 'soon' }],
    [{ 'retry-after': '-5' }],
    [{ 'retry-after': '1.5' }],
    [{ 'retry-after': '3, 4' }],
  ])('a 429 with the headers %j has no retryAfter', async (headers) => {
    const { error } = await refused(
      fault(429, { error: { id: 'error.api.rate_limited', message: 'slow down', status: 429 } }, headers),
    );
    expect('retryAfter' in error).toBe(false);
  });

  test('a network failure rejects with error.service.unavailable', async () => {
    const { error } = await refused(() => {
      throw new AxiosError('Network Error', AxiosError.ERR_NETWORK, { data: BODY_WITH_EMAIL } as never, {
        body: BODY_WITH_EMAIL,
      });
    });
    expect(error).toMatchObject({ id: 'error.service.unavailable', status: 0 });
  });

  test('a cancelled request rejects with the fallback id', async () => {
    const { error } = await refused(() => {
      throw new AxiosError('Request aborted', AxiosError.ECONNABORTED, { data: BODY_WITH_EMAIL } as never);
    });
    expect(error).toMatchObject({ id: 'error.sso.company_login', status: 0 });
    expect('cause' in error).toBe(false);
  });

  test('a 503 rejects with the id a page asks the user to try again later for', async () => {
    const id = 'error.rate_limit.unavailable';
    const { error } = await refused(fault(503, { error: { id, message: 'Try again later.', status: 503 } }));
    expect(error).toMatchObject({ id, message: 'Try again later.', status: 503 });
  });

  test('a server without the call answers 404: the fallback id, the status stays', async () => {
    const { error } = await refused(fault(404, '404 page not found'));
    expect(error).toMatchObject({ id: 'error.sso.company_login', status: 404 });
  });
});

describe('PassflowError.connection_id', () => {
  const refusal = (extra: object = {}, status = 403) =>
    fault(status, {
      error: { id: 'error.company.login_required', message: 'Log in through your company.', status, time: 't', ...extra },
    });

  const nativeHarness = () => {
    const h = harness(
      { ...BOT_FRIENDLY, google: GOOGLE },
      { platform: { identityCredentials: { get: async () => GOOGLE_TOKEN } } },
    );
    h.reply(NATIVE_START, NATIVE_CHALLENGE);
    return h;
  };
  const calls = [
    {
      name: 'signUp',
      path: '/auth/register',
      create: () => harness(BOT_FRIENDLY),
      run: (h: Harness) => h.sdk.signUp({ user: { email: EMAIL, password: 'Password123!' } } as never),
    },
    {
      name: "googleNativeSignIn's complete step",
      path: COMPLETE,
      create: nativeHarness,
      run: (h: Harness) => h.sdk.googleNativeSignIn({ mode: 'active' }),
    },
  ];

  test('the id of the refusal is a constant', () => {
    expect(COMPANY_LOGIN_REQUIRED_ERROR_ID).toBe('error.company.login_required');
  });

  test.each(calls)('$name keeps it, in the rejection and in the event', async ({ path, create, run }) => {
    const h = create();
    h.reply(path, refusal({ connection_id: 'c1' }));
    const error = await outcome(run(h));
    expect(error).toBeInstanceOf(PassflowError);
    expect(error).toMatchObject({ id: COMPANY_LOGIN_REQUIRED_ERROR_ID, status: 403, connection_id: 'c1' });
    expect(h.of(PassflowEvent.Error)).toEqual([
      expect.objectContaining({ code: COMPANY_LOGIN_REQUIRED_ERROR_ID, originalError: error }),
    ]);
  });

  test.each(calls.flatMap((call) => [{}, { connection_id: 7 }, { connection_id: null }].map((extra) => ({ ...call, extra }))))(
    '$name has none when the answer has $extra',
    async ({ path, create, run, extra }) => {
      const h = create();
      h.reply(path, refusal(extra));
      const error = await outcome(run(h));
      expect(error).toMatchObject({ id: COMPANY_LOGIN_REQUIRED_ERROR_ID });
      expect('connection_id' in (error as object)).toBe(false);
    },
  );

  test('a plain error made from a raw 429 keeps it too, and only as a string', async () => {
    const kept = await refused(refusal({ connection_id: 'c1' }, 429));
    expect(kept.error.connection_id).toBe('c1');
    const dropped = await refused(refusal({ connection_id: { id: 'c1' } }, 429));
    expect('connection_id' in dropped.error).toBe(false);
  });

  test('an error class of its own keeps it', () => {
    const answer = { id: 'x', message: 'x', status: 403, location: '/x', time: 't', connection_id: 'c1' };
    expect(new PassflowSendRefusedError(answer, { challenge_id: 'ch' }).connection_id).toBe('c1');
  });

  test('a refused BFF refresh keeps it', async () => {
    const h = harness(BOT_FRIENDLY, {
      config: {
        tokenExchange: {
          enabled: true,
          callbackUrl: 'https://bff.example/callback',
          refreshUrl: 'https://bff.example/refresh',
        },
      } as Partial<PassflowConfig>,
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Response.json({ error: { id: 'error.x', message: 'x', connection_id: 'c1' } }, { status: 400 })),
    );
    expect(await outcome(h.sdk.refreshToken())).toMatchObject({ id: 'error.x', connection_id: 'c1' });
  });

  test('an answer without the field is unchanged', async () => {
    const h = harness(BOT_FRIENDLY);
    h.reply('/auth/register', apiError('error.other', 400));
    const error = await outcome(h.sdk.signUp({ user: { email: EMAIL, password: 'Password123!' } } as never));
    expect('connection_id' in (error as object)).toBe(false);
  });
});
