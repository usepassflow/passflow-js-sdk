import axios, { type AxiosAdapter, AxiosError } from 'axios';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { AuthAPI, PassflowError, PassflowEvent } from '../../lib/index';
import { createSdkWorld, endsOf, FUTURE, type SdkWorld } from '../refresh/sdk-tabs';
import { axiosError, BASE, errors, expectNoEnd, http, jwt, observe, pair, SECOND, successor, world } from './public-fixture';

const REFUSED = 'error.api.login_gate.refused';
const DENIED = 'error.api.hook.denied';
const TWO_MINUTES = 120_000;
const expired = (origin: 'this-tab' | 'other-tab') => ({ reason: 'refresh_failed', origin });

describe('login gate during refresh', () => {
  // REQ-1, REQ-2, REQ-3, REQ-4
  test('the first refusal clears both tabs and reports the server error only in the requesting tab', async () => {
    const message = 'Your account no longer meets the sign-in rules.';
    const failure = new PassflowError({
      id: REFUSED,
      status: 403,
      message,
      location: '/auth/refresh',
      time: new Date(BASE).toISOString(),
    });
    const w = world(() => ({ error: failure }));
    w.seed(pair());
    const a = w.open('a', { refreshStrikes: 10 });
    const b = w.open('b');
    await w.ready();

    const call = observe(a.sdk.refreshToken());
    await w.run();

    expect(call).toMatchObject({ status: 'rejected', error: { id: REFUSED, message, status: 403 } });
    expect(a.of(PassflowEvent.SessionExpired)).toEqual([expired('this-tab')]);
    expect(b.of(PassflowEvent.SessionExpired)).toEqual([expired('other-tab')]);
    for (const tab of [a, b]) expect(tab.sdk.getCachedTokens()).toBeUndefined();
    expect(await w.stored()).toBeUndefined();

    await w.run(TWO_MINUTES);

    expect(w.requests).toHaveLength(1);
    expect(a.of(PassflowEvent.SessionExpired)).toEqual([expired('this-tab')]);
    expect(b.of(PassflowEvent.SessionExpired)).toEqual([expired('other-tab')]);
    for (const tab of [a, b]) {
      expect(tab.of(PassflowEvent.SignOut)).toEqual([]);
      expect(tab.of(PassflowEvent.RefreshFailing)).toEqual([]);
    }
    expect(errors(a)).toEqual([
      expect.objectContaining({
        operation: 'refresh',
        refresh: expect.objectContaining({ classification: 'auth', willRetry: false }),
      }),
    ]);
    expect(errors(b)).toEqual([]);
  });

  // REQ-5
  test.each([
    { shape: 'PassflowError', status: 429, failure: () => http(REFUSED, 429) },
    { shape: 'Axios error', status: 503, failure: () => axiosError(503, REFUSED) },
  ])('the refusal ID ends the session even in a $shape with status $status', async ({ failure }) => {
    const w = world(() => ({ error: failure() }));
    w.seed(pair());
    const tab = w.open('a', { refreshStrikes: 10 });
    await w.ready();

    observe(tab.sdk.refreshToken());
    await w.run();

    expect(tab.of(PassflowEvent.SessionExpired)).toEqual([expired('this-tab')]);
    expect(errors(tab)[0]?.refresh).toMatchObject({ classification: 'auth', willRetry: false });
    await w.run(TWO_MINUTES);
    expect(w.requests).toHaveLength(1);
  });

  // REQ-6
  test('a gate outage keeps the session and retries only after Retry-After', async () => {
    const initial = pair();
    const next = successor(initial.refresh_token);
    const w = world((_request, index) => (index === 0 ? 'hold' : { tokens: next }));
    w.seed(initial);
    const tab = w.open('a');
    await w.ready();

    observe(tab.sdk.refreshToken());
    await w.run(700);
    expect(w.requests).toHaveLength(1);
    const deadline = w.now() + 5_000;
    w.requests[0]!.reject(axiosError(503, 'error.api.hook.unavailable', '5'));
    await w.run();

    const refresh = errors(tab)[0]?.refresh;
    expect(refresh).toMatchObject({ classification: 'transient', willRetry: true, strikes: 0 });
    expect(tab.sdk.getCachedTokens()).toEqual(initial);
    expect(await w.stored()).toEqual(initial);
    expectNoEnd(tab);

    const retryAt = Number(refresh?.nextRetryAt) - BASE;
    expect(Number.isFinite(retryAt)).toBe(true);
    expect(retryAt).toBeGreaterThanOrEqual(deadline);
    await w.run(4_999);
    expect(w.requests).toHaveLength(1);
    await w.run(retryAt - w.now());

    expect(w.requests).toHaveLength(2);
    expect(w.requests[1]).toMatchObject({ at: retryAt, token: initial.refresh_token });
    expect(tab.sdk.getCachedTokens()).toEqual(next);
    expect(await w.stored()).toEqual(next);
    expectNoEnd(tab);
  });

  // REQ-7
  test('an ordinary hook denial expires the session only on the third strike', async () => {
    const w = world(() => ({ error: http(DENIED, 403) }));
    w.seed(pair());
    const tab = w.open('a');
    await w.ready();

    observe(tab.sdk.refreshToken());
    await w.run();
    expect(w.requests.map((request) => request.at)).toEqual([0]);
    expectNoEnd(tab);
    await w.run(3_999);
    expect(w.requests.map((request) => request.at)).toEqual([0, 1_000]);
    expectNoEnd(tab);
    await w.run(1);

    expect(tab.of(PassflowEvent.SessionExpired)).toEqual([expired('this-tab')]);
    expect(errors(tab).map((error) => error.refresh)).toMatchObject([
      { classification: 'auth', strikes: 1, willRetry: true },
      { classification: 'auth', strikes: 2, willRetry: true },
      { classification: 'auth', strikes: 3, willRetry: false },
    ]);
    await w.run(TWO_MINUTES);
    expect(w.requests.map((request) => request.at)).toEqual([0, 1_000, 4_000]);
  });

  // REQ-8
  test('a late refusal leaves a newer sign-in in another tab intact', async () => {
    const w = world(() => 'hold');
    const old = pair();
    w.seed(old);
    const a = w.open('a');
    const b = w.open('b');
    await w.ready();

    observe(a.sdk.refreshToken());
    await w.run();
    expect(w.requests).toHaveLength(1);
    expect(w.requests[0]?.token).toBe(old.refresh_token);

    const newer = pair(SECOND, { sid: 'new-session', expired: false });
    b.sdk.setTokens(newer);
    await w.run();
    w.requests[0]!.reject(http(REFUSED, 403));
    await w.run(TWO_MINUTES);

    expect(w.requests).toHaveLength(1);
    expect(b.sdk.getCachedTokens()).toEqual(newer);
    expect(await w.stored()).toEqual(newer);
    expectNoEnd(a, b);
  });
});

const MODE_KEY = 'passflow_delivery_mode:test-app-id';
const ID_KEY = 'passflow_id_token:test-app-id';
const CSRF_KEY = 'passflow_csrf_token:test-app-id';
const idToken = (jti: string) => jwt({ sub: 'user-1', jti, exp: FUTURE });

async function openCookieTabs(w: SdkWorld) {
  // Keep the load-time session check from overwriting the seeded cookie session.
  vi.spyOn(AuthAPI.prototype, 'validateSession').mockReturnValue(new Promise(() => {}));
  w.shared.items.set(MODE_KEY, 'cookie');
  w.shared.items.set(ID_KEY, idToken('old'));
  w.shared.items.set(CSRF_KEY, 'csrf-old');
  const platform = { cookiesSupported: vi.fn(() => true) };
  const config = { url: 'https://passflow.invalid' };
  const a = w.open('a', { ...config, refreshStrikes: 10 }, platform);
  const b = w.open('b', config, platform);
  await w.ready();
  return { a, b };
}

describe('login gate during cookie refresh', () => {
  let sdkWorld: SdkWorld | undefined;
  let restoreAdapter: (() => void) | undefined;

  afterEach(() => {
    sdkWorld?.dispose();
    restoreAdapter?.();
    sdkWorld = undefined;
    restoreAdapter = undefined;
  });

  // REQ-1
  test('the first refusal expires a cookie session without retrying', async () => {
    const w = createSdkWorld(() => ({ error: http(REFUSED, 403) }));
    sdkWorld = w;
    const { a } = await openCookieTabs(w);

    w.track(a.passflow.refreshToken());
    await w.run();

    expect(a.of(PassflowEvent.SessionExpired)).toEqual([expired('this-tab')]);
    expect(w.shared.items.get(ID_KEY)).toBeUndefined();
    expect(w.shared.items.get(CSRF_KEY)).toBeUndefined();
    await w.run(TWO_MINUTES);
    expect(w.requests).toHaveLength(1);
  });

  // REQ-8
  test('a late cookie refusal preserves the new sign-in and retries with its cookie', async () => {
    const w = createSdkWorld(() => 'hold');
    sdkWorld = w;
    // Let the real cookie request reach Axios. The simulated browser attaches its current cookie
    // only to credentialed requests, and neither request can leave the test.
    vi.mocked(AuthAPI.prototype.refreshByCookie).mockRestore();
    const previousAdapter = axios.defaults.adapter;
    restoreAdapter = () => {
      axios.defaults.adapter = previousAdapter;
    };
    let browserCookie = 'cookie-old';
    let refuseOld: (() => void) | undefined;
    const requests: { method: string | undefined; url: string | undefined; cookie: string | undefined }[] = [];
    const adapter: AxiosAdapter = (config) =>
      new Promise((_resolve, reject) => {
        requests.push({
          method: config.method,
          url: config.url,
          cookie: config.withCredentials ? browserCookie : undefined,
        });
        if (requests.length === 1) {
          const response = {
            config,
            data: { error: { id: REFUSED, message: 'Sign-in refused' } },
            headers: {},
            status: 403,
            statusText: 'Forbidden',
          };
          refuseOld = () => reject(new AxiosError('HTTP 403', AxiosError.ERR_BAD_REQUEST, config, undefined, response));
        }
      });
    axios.defaults.adapter = adapter;
    const { a, b } = await openCookieTabs(w);
    const refreshRequest = (cookie: string) =>
      expect.objectContaining({ method: 'post', url: expect.stringMatching(/\/auth\/refresh(?:\?|$)/), cookie });

    w.track(a.passflow.refreshToken());
    await w.run();
    expect(requests).toEqual([refreshRequest('cookie-old')]);

    browserCookie = 'cookie-new';
    const newId = idToken('new');
    const otherTab = w.shared.view(b.id);
    otherTab.setItem(ID_KEY, newId);
    otherTab.setItem(CSRF_KEY, 'csrf-new');
    await w.run();
    refuseOld?.();
    await w.run(1_000);

    expect(requests).toEqual([refreshRequest('cookie-old'), refreshRequest('cookie-new')]);
    expect(w.shared.items.get(ID_KEY)).toBe(newId);
    expect(w.shared.items.get(CSRF_KEY)).toBe('csrf-new');
    expect(endsOf(a)).toEqual([]);
    expect(endsOf(b)).toEqual([]);
  });
});
