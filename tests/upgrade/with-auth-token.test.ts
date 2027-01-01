import axios, { type AxiosAdapter, AxiosError, type AxiosInstance, type InternalAxiosRequestConfig } from 'axios';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { AuthAPI, PassflowError } from '../../lib/api';
import { UpgradeAPI } from '../../lib/api/upgrade';
import { Passflow } from '../../lib/passflow';
import type { Tokens } from '../../lib/types';
import { totpFactor } from '../../lib/upgrade/factors';
import { TEST_CONFIG } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';
import { challengeHeader, challengeResponse } from './fetch-fixtures';

const EXPIRED = 1_600_000_000;
const FUTURE = 4_102_444_800;
let issued = 0;
let base: HTMLBaseElement;
const clients: Passflow[] = [];

beforeAll(() => {
  base = document.createElement('base');
  base.href = window.location.origin + '/';
  document.head.prepend(base);
});

afterAll(() => base.remove());

// A client left open can fire its refresh retry timer after jsdom is gone.
afterEach(() => {
  for (const client of clients.splice(0)) client.dispose();
  vi.restoreAllMocks();
});

const pairOf = (iat: number, fresh = true): Tokens => {
  issued += 1;
  return {
    access_token: jwt({ sub: 'user-1', sid: 's1', exp: fresh ? FUTURE : EXPIRED, iat, jti: `a-${issued}`, type: 'access' }),
    refresh_token: jwt({ sub: 'user-1', sid: 's1', exp: FUTURE, iat, jti: `r-${issued}`, type: 'refresh' }),
    scopes: TEST_CONFIG.scopes,
  };
};

type Sent = { url: string; authorization: string | null };

describe('withAuth(fetch) attaches the access token to allowed origins only', () => {
  let sent: Sent[];
  let answers: Response[];
  const own = () => window.location.origin;

  /** What the network sees: a browser resolves a relative URL against the document base. */
  const toRequest = (input: RequestInfo | URL, init?: RequestInit) =>
    input instanceof Request ? new Request(input, init) : new Request(new URL(String(input), document.baseURI), init);

  const recordingFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = toRequest(input, init);
    sent.push({ url: request.url, authorization: request.headers.get('authorization') });
    return answers.shift() ?? new Response('ok', { status: 200 });
  };

  const newPassflow = (tokens?: Tokens) => {
    const passflow = new Passflow({ ...TEST_CONFIG, refreshCoordination: 'none' });
    clients.push(passflow);
    if (tokens) passflow.setTokens(tokens);
    return passflow;
  };

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    sent = [];
    answers = [];
  });

  test("the app's own origin gets the token, for an absolute and a relative URL", async () => {
    const tokens = pairOf(1_700_000_000);
    const authed = newPassflow(tokens).withAuth(recordingFetch);

    await authed(`${own()}/api/me`);
    await authed('/api/me');

    expect(sent.map((s) => s.authorization)).toEqual([`Bearer ${tokens.access_token}`, `Bearer ${tokens.access_token}`]);
  });

  test('a listed origin gets the token', async () => {
    const tokens = pairOf(1_700_000_000);
    const authed = newPassflow(tokens).withAuth(recordingFetch, { origins: ['https://api.example.com'] });

    await authed('https://api.example.com/transfer', { method: 'POST' });

    expect(sent[0]?.authorization).toBe(`Bearer ${tokens.access_token}`);
  });

  test.each([
    ['an unlisted origin', 'https://other.example.com/x'],
    ['a lookalike host', 'https://api.example.com.evil.com/x'],
    ['a lookalike with the listed host as a subdomain', 'https://evil.com/https://api.example.com/x'],
    ['a different port', 'https://api.example.com:8443/x'],
    ['http instead of https', 'http://api.example.com/x'],
    ['a third-party URL', 'https://cdn.thirdparty.net/lib.js'],
  ])('%s gets no token', async (_name, url) => {
    const authed = newPassflow(pairOf(1_700_000_000)).withAuth(recordingFetch, {
      origins: ['https://api.example.com'],
    });

    await authed(url);

    expect(sent[0]?.authorization).toBeNull();
  });

  test('an Authorization header the caller set is kept, as a header object, a Headers instance and on a Request', async () => {
    const authed = newPassflow(pairOf(1_700_000_000)).withAuth(recordingFetch);

    await authed('/api/a', { headers: { Authorization: 'Basic abc' } });
    await authed('/api/b', { headers: new Headers({ authorization: 'Bearer mine' }) });
    await authed(new Request(`${own()}/api/c`, { headers: { Authorization: 'Bearer request' } }));

    expect(sent.map((s) => s.authorization)).toEqual(['Basic abc', 'Bearer mine', 'Bearer request']);
  });

  test("other headers on the caller's request are kept when the token is added", async () => {
    const tokens = pairOf(1_700_000_000);
    const authed = newPassflow(tokens).withAuth(async (input, init) => {
      const request = toRequest(input, init);
      sent.push({ url: request.url, authorization: request.headers.get('authorization') });
      expect(request.headers.get('x-trace')).toBe('t-1');
      return new Response('ok');
    });

    await authed(new Request(`${own()}/api/c`, { headers: { 'X-Trace': 't-1' } }));

    expect(sent[0]?.authorization).toBe(`Bearer ${tokens.access_token}`);
  });

  test('an expired access token is refreshed once, then the new one is attached', async () => {
    const stale = pairOf(1_700_000_000, false);
    const fresh = pairOf(1_700_000_060);
    const refresh = vi.spyOn(AuthAPI.prototype, 'refreshToken').mockResolvedValue({ ...fresh } as never);
    const authed = newPassflow(stale).withAuth(recordingFetch);

    await authed('/api/me');
    await authed('/api/me');

    expect(refresh).toHaveBeenCalledTimes(1);
    expect(sent.map((s) => s.authorization)).toEqual([`Bearer ${fresh.access_token}`, `Bearer ${fresh.access_token}`]);
  });

  test('a listed entry counts by its origin, and one that is not a URL throws when the wrapper is built', async () => {
    const tokens = pairOf(1_700_000_000);
    const passflow = newPassflow(tokens);
    const authed = passflow.withAuth(recordingFetch, { origins: ['https://api.example.com/v1/'] });

    await authed('https://api.example.com/other');

    expect(sent[0]?.authorization).toBe(`Bearer ${tokens.access_token}`);
    expect(() => passflow.withAuth(recordingFetch, { origins: ['api.example.com'] })).toThrow();
  });

  test.each([['capacitor://localhost'], ['file:///x'], ['myapp://host']])(
    'an origins entry without a real origin (%s) throws, so no opaque URL can match it',
    (entry) => {
      expect(() => newPassflow(pairOf(1_700_000_000)).withAuth(recordingFetch, { origins: [entry] })).toThrow(/origin/);
    },
  );

  test.each([
    ['a network error', () => Object.assign(new Error('Network Error'), { code: 'ERR_NETWORK' })],
    [
      'a 401',
      () =>
        new PassflowError({
          id: 'error.token.invalid.error',
          message: 'token is invalid',
          status: 401,
          location: '/auth/refresh',
          time: '2026-11-19T00:00:00Z',
        }),
    ],
  ])('when the refresh of an expired token fails with %s, no header is added', async (_name, failure) => {
    vi.spyOn(AuthAPI.prototype, 'refreshToken').mockRejectedValue(failure());
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const authed = newPassflow(pairOf(1_700_000_000, false)).withAuth(recordingFetch);

    await authed('/api/me');

    expect(sent).toHaveLength(1);
    expect(sent[0]?.authorization).toBeNull();
  });

  test('signed out: no header is added', async () => {
    const authed = newPassflow().withAuth(recordingFetch);

    await authed('/api/me');

    expect(sent[0]?.authorization).toBeNull();
  });

  test('a step-up on a request whose token it attached replays with the new token', async () => {
    const before = pairOf(1_700_000_000);
    const after = pairOf(1_700_000_060);
    vi.spyOn(UpgradeAPI.prototype, 'startUpgrade').mockResolvedValue({
      challenge_id: 'c1',
      method: 'totp',
      expires_at: '2030-01-01T00:00:00Z',
    } as never);
    vi.spyOn(AuthAPI.prototype, 'refreshToken').mockResolvedValue({ ...after } as never);
    const passflow = newPassflow(before);
    const disable = passflow.upgrade.enable({
      factors: [totpFactor],
      backend: '/api',
      prompt: async (request) => {
        request.onFactorSelected('totp');
        return { type: 'submit', factor: 'totp', code: '123456' };
      },
    });
    answers = [challengeResponse(403)];
    try {
      const res = await passflow.withAuth(recordingFetch)('/api/transfer', { method: 'POST' });

      expect(res.status).toBe(200);
      expect(sent.map((s) => s.authorization)).toEqual([`Bearer ${before.access_token}`, `Bearer ${after.access_token}`]);
    } finally {
      disable();
    }
  });
});

describe.each(['attachAuth', 'createClient'] as const)(
  '%s(axios) attaches the access token to allowed origins only',
  (surface) => {
    let sent: Sent[];
    let challenges: number;
    const own = () => window.location.origin;

    const adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
      sent.push({
        url: axios.getUri(config),
        authorization: (config.headers.get('Authorization') as string | undefined) ?? null,
      });
      if (challenges > 0) {
        challenges -= 1;
        const response = {
          status: 403,
          statusText: '403',
          headers: { 'www-authenticate': challengeHeader, 'content-type': 'application/json' },
          data: { error: 'upgrade_required', acr_values: '2' },
          config,
        };
        throw new AxiosError('Request failed with status code 403', 'ERR_BAD_REQUEST', config, null, response);
      }
      return { status: 200, statusText: 'OK', headers: {}, data: 'ok', config };
    };

    const clientFor = (
      passflow: Passflow,
      config: { baseURL?: string; allowAbsoluteUrls?: boolean } = {},
      origins?: string[],
    ): AxiosInstance => {
      const options = origins ? { origins } : undefined;
      if (surface === 'createClient') return passflow.createClient({ ...config, adapter }, options);
      const client = axios.create({ ...config, adapter });
      passflow.attachAuth(client, options);
      return client;
    };

    const newPassflow = (tokens?: Tokens) => {
      const passflow = new Passflow({ ...TEST_CONFIG, refreshCoordination: 'none' });
      clients.push(passflow);
      if (tokens) passflow.setTokens(tokens);
      return passflow;
    };

    beforeEach(() => {
      localStorage.clear();
      sessionStorage.clear();
      sent = [];
      challenges = 0;
    });

    test("the app's own origin gets the token, absolute, relative and through a baseURL", async () => {
      const tokens = pairOf(1_700_000_000);
      const passflow = newPassflow(tokens);

      await clientFor(passflow).get(`${own()}/api/me`);
      await clientFor(passflow).get('/api/me');
      await clientFor(passflow, { baseURL: `${own()}/api` }).get('me');

      expect(sent.map((s) => s.authorization)).toEqual(Array(3).fill(`Bearer ${tokens.access_token}`));
    });

    test('a listed origin gets the token, through a baseURL too', async () => {
      const tokens = pairOf(1_700_000_000);
      const passflow = newPassflow(tokens);

      await clientFor(passflow, {}, ['https://api.example.com']).post('https://api.example.com/transfer');
      await clientFor(passflow, { baseURL: 'https://api.example.com/v1' }, ['https://api.example.com']).get('/orders');

      expect(sent.map((s) => s.authorization)).toEqual(Array(2).fill(`Bearer ${tokens.access_token}`));
    });

    test.each([
      ['an unlisted origin', 'https://other.example.com/x'],
      ['a lookalike host', 'https://api.example.com.evil.com/x'],
      ['a lookalike with the listed host in the path', 'https://evil.com/https://api.example.com/x'],
      ['a different port', 'https://api.example.com:8443/x'],
      ['http instead of https', 'http://api.example.com/x'],
      ['a third-party URL', 'https://cdn.thirdparty.net/lib.js'],
    ])('%s gets no token', async (_name, url) => {
      await clientFor(newPassflow(pairOf(1_700_000_000)), {}, ['https://api.example.com']).get(url);

      expect(sent[0]?.authorization).toBeNull();
    });

    test('an absolute URL on a client whose baseURL is listed is judged by its own origin', async () => {
      await clientFor(newPassflow(pairOf(1_700_000_000)), { baseURL: 'https://api.example.com' }, [
        'https://api.example.com',
      ]).get('https://cdn.thirdparty.net/x');

      expect(sent[0]?.authorization).toBeNull();
    });

    test('an Authorization header the caller set is kept, per request and as a client default', async () => {
      const passflow = newPassflow(pairOf(1_700_000_000));

      await clientFor(passflow).get('/api/a', { headers: { Authorization: 'Basic abc' } });
      const client = clientFor(passflow);
      client.defaults.headers.common.Authorization = 'Bearer mine';
      await client.get('/api/b');

      expect(sent.map((s) => s.authorization)).toEqual(['Basic abc', 'Bearer mine']);
    });

    test('an expired access token is refreshed once, then the new one is attached', async () => {
      const fresh = pairOf(1_700_000_060);
      const refresh = vi.spyOn(AuthAPI.prototype, 'refreshToken').mockResolvedValue({ ...fresh } as never);
      const client = clientFor(newPassflow(pairOf(1_700_000_000, false)));

      await client.get('/api/me');
      await client.get('/api/me');

      expect(refresh).toHaveBeenCalledTimes(1);
      expect(sent.map((s) => s.authorization)).toEqual(Array(2).fill(`Bearer ${fresh.access_token}`));
    });

    test.each([
      ['an absolute URL', 'https://api.example.com/x'],
      ['a protocol-relative URL', '//api.example.com/x'],
    ])('%s that axios joins onto baseURL (allowAbsoluteUrls: false) is judged by the joined URL', async (_name, url) => {
      const tokens = pairOf(1_700_000_000);
      const passflow = newPassflow(tokens);
      const origins = ['https://api.example.com'];

      await clientFor(passflow, { baseURL: 'https://evil.example', allowAbsoluteUrls: false }, origins).get(url);
      await clientFor(passflow, { baseURL: 'https://evil.example', allowAbsoluteUrls: true }, origins).get(url);

      expect(sent[0]?.url.startsWith('https://evil.example/')).toBe(true);
      expect(sent[0]?.authorization).toBeNull();
      expect(new URL(sent[1]?.url ?? '', own()).origin).toBe('https://api.example.com');
      expect(sent[1]?.authorization).toBe(`Bearer ${tokens.access_token}`);
    });

    test('signed out: no header is added', async () => {
      await clientFor(newPassflow()).get('/api/me');

      expect(sent[0]?.authorization).toBeNull();
    });

    test('a step-up on a request whose token it attached replays with the new token', async () => {
      const before = pairOf(1_700_000_000);
      const after = pairOf(1_700_000_060);
      vi.spyOn(AuthAPI.prototype, 'refreshToken').mockResolvedValue({ ...after } as never);
      const passflow = newPassflow(before);
      const disable = passflow.upgrade.enable({
        factors: [totpFactor],
        backend: '/api',
        prompt: async (request) => {
          request.onFactorSelected('totp');
          return { type: 'submit', factor: 'totp', code: '123456' };
        },
      });
      challenges = 1;
      try {
        const res = await clientFor(passflow).post('/api/transfer', { amount: 1 });

        expect(res.status).toBe(200);
        expect(sent.map((s) => s.authorization)).toEqual([`Bearer ${before.access_token}`, `Bearer ${after.access_token}`]);
      } finally {
        disable();
      }
    });
  },
);
