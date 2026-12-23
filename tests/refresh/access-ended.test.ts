/**
 * A refresh refused because an administrator ended the user's access. The refresh token can never
 * work again, so the first such answer ends the session in every tab, whatever `refreshStrikes`
 * says. A late refusal of an old request does not end a newer sign-in that another tab stored
 * meanwhile. Real `Passflow` instances as tabs (tests/refresh/sdk-tabs.ts).
 */
import { afterEach, describe, expect, test, vi } from 'vitest';
import { AuthAPI } from '../../lib/api';
import type { PassflowConfig, PassflowError } from '../../lib/api/model';
import { type ErrorPayload, PassflowEvent } from '../../lib/store';
import { jwt } from './jwt';
import { createSdkWorld, endsOf, FUTURE, httpError, pairOf, type SdkWorld, type Tab, type Tracked } from './sdk-tabs';

const ACCESS_ENDED = 'error.token.access_ended';
const MODE_KEY = 'passflow_delivery_mode:test-app-id';
const CSRF_KEY = 'passflow_csrf_token:test-app-id';
const ID_KEY = 'passflow_id_token:test-app-id';

let world: SdkWorld | undefined;
const start = (answer?: Parameters<typeof createSdkWorld>[0]): SdkWorld => {
  world = createSdkWorld(answer);
  return world;
};

afterEach(() => {
  world?.dispose();
  world = undefined;
  vi.restoreAllMocks();
});

const accessEnded = (): PassflowError => httpError(ACCESS_ENDED, 401);
const errorsOf = (tab: Tab): ErrorPayload[] => tab.of<ErrorPayload>(PassflowEvent.Error);
const idToken = (label: string): string => jwt({ sub: 'user-1', exp: FUTURE, jti: label });

const expectNoEnd = (...tabs: Tab[]): void => {
  for (const tab of tabs) expect(endsOf(tab).map((e) => e.event)).toEqual([]);
};

/** The session ended once in each tab: `a` got the refusal, `b` heard of it. */
const expectEndedOnce = (a: Tab, b: Tab): void => {
  expect(endsOf(a).map((e) => [e.event, e.payload])).toEqual([
    [PassflowEvent.SessionExpired, { reason: 'refresh_failed', origin: 'this-tab' }],
  ]);
  expect(endsOf(b).map((e) => [e.event, e.payload])).toEqual([
    [PassflowEvent.SessionExpired, { reason: 'refresh_failed', origin: 'other-tab' }],
  ]);
  expect(errorsOf(b)).toEqual([]);
  for (const tab of [a, b]) {
    expect(tab.passflow.getCachedTokens()).toBeUndefined();
    expect(tab.of(PassflowEvent.RefreshFailing)).toEqual([]);
  }
};

/** The first refusal was the only request, and it ended the session. */
const expectEndedByFirstRefusal = (w: SdkWorld, a: Tab, b: Tab, call: Tracked<unknown>): void => {
  expect(w.requests.map((r) => [r.tab, r.at])).toEqual([['a', 0]]);
  expect(call.status).toBe('rejected');
  expect((call.error as PassflowError).id).toBe(ACCESS_ENDED);
  expect(errorsOf(a)).toHaveLength(1);
  expect(errorsOf(a)[0]).toMatchObject({
    code: ACCESS_ENDED,
    operation: 'refresh',
    refresh: { classification: 'auth', willRetry: false },
  });
  expectEndedOnce(a, b);
};

describe('JSON mode', () => {
  test('the first refusal ends the session in both tabs and nothing is sent again', async () => {
    const w = start(() => ({ error: accessEnded() }));
    w.seed(pairOf());
    const a = w.open('a', { refreshStrikes: 10 });
    const b = w.open('b');
    await w.ready();

    const call = w.track(a.passflow.refreshToken());
    await w.run();
    await w.run(120_000);

    expectEndedByFirstRefusal(w, a, b, call);
    expect(w.stored()).toBeUndefined();
  });

  test('a late refusal keeps a newer sign-in of the same user', async () => {
    const w = start(() => 'hold');
    w.seed(pairOf());
    const a = w.open('a');
    const b = w.open('b');
    await w.ready();

    const call = w.track(a.passflow.refreshToken());
    await w.run();
    expect(w.requests).toHaveLength(1);

    const newer = pairOf('user-1', { fresh: true, sid: 's2' });
    w.seed(newer);
    await w.run();
    w.requests[0]?.reject(accessEnded());
    await w.run(120_000);

    expect(w.requests).toHaveLength(1);
    expect(call.status).toBe('resolved');
    expect(w.stored()?.refresh_token).toBe(newer.refresh_token);
    expectNoEnd(a, b);
  });
});

describe('cookie mode', () => {
  /** Two tabs of one cookie session: the browser holds the refresh cookie, storage the id token and the CSRF token. */
  const openCookieTabs = async (w: SdkWorld, config: Partial<PassflowConfig> = {}): Promise<{ a: Tab; b: Tab }> => {
    // A cookie-mode tab checks its session with the server on load. The check stays unanswered here:
    // its answer would write the session state into the shared storage.
    vi.spyOn(AuthAPI.prototype, 'validateSession').mockReturnValue(new Promise(() => {}));
    w.shared.items.set(MODE_KEY, 'cookie');
    w.shared.items.set(CSRF_KEY, 'csrf-old');
    w.shared.items.set(ID_KEY, idToken('old'));
    const platform = { cookiesSupported: vi.fn(() => true) };
    const a = w.open('a', config, platform);
    const b = w.open('b', {}, platform);
    await w.ready();
    return { a, b };
  };

  /**
   * `a` has a request in flight, another tab signs in again (new cookies, a new id token and a new
   * CSRF token), and only then the old request is refused.
   */
  const refuseAfterNewSignIn = async (w: SdkWorld, a: Tab) => {
    const call = w.track(a.passflow.refreshToken());
    await w.run();
    expect(w.requests).toHaveLength(1);

    const newId = idToken('new');
    const otherTab = w.shared.view('other');
    otherTab.setItem(ID_KEY, newId);
    otherTab.setItem(CSRF_KEY, 'csrf-new');
    await w.run();
    w.requests[0]?.reject(accessEnded());
    await w.run();
    return { call, newId };
  };

  test('the first refusal ends the session in both tabs and nothing is sent again', async () => {
    const w = start(() => ({ error: accessEnded() }));
    const { a, b } = await openCookieTabs(w, { refreshStrikes: 10 });

    const call = w.track(a.passflow.refreshToken());
    await w.run();
    await w.run(120_000);

    expectEndedByFirstRefusal(w, a, b, call);
    expect(w.shared.items.has(ID_KEY)).toBe(false);
    expect(w.shared.items.has(CSRF_KEY)).toBe(false);
  });

  test('a late refusal keeps a newer sign-in, and the retry goes out with its cookie', async () => {
    const answer = { id_token: idToken('refreshed'), csrf_token: 'csrf-refreshed', token_delivery: 'cookie' };
    const w = start(() => (w.requests.length === 1 ? 'hold' : { tokens: answer }));
    const { a, b } = await openCookieTabs(w);

    const { newId } = await refuseAfterNewSignIn(w, a);
    expectNoEnd(a, b);
    expect(w.shared.items.get(ID_KEY)).toBe(newId);
    expect(w.shared.items.get(CSRF_KEY)).toBe('csrf-new');

    await w.run(999);
    expect(w.requests).toHaveLength(1);
    await w.run(1);
    expect(w.requests.map((r) => [r.tab, r.at])).toEqual([
      ['a', 0],
      ['a', 1_000],
    ]);

    await w.run(120_000);
    expect(w.requests).toHaveLength(2);
    expect(a.of(PassflowEvent.Refresh)).toHaveLength(1);
    expect(w.shared.items.get(ID_KEY)).toBe(answer.id_token);
    expect(w.shared.items.get(CSRF_KEY)).toBe('csrf-refreshed');
    expectNoEnd(a, b);
  });

  test.each([3, 10])('a retry refused the same way ends the session (refreshStrikes: %i)', async (refreshStrikes) => {
    const w = start(() => (w.requests.length === 1 ? 'hold' : { error: accessEnded() }));
    const { a, b } = await openCookieTabs(w, { refreshStrikes });

    const { call } = await refuseAfterNewSignIn(w, a);
    expect(call.status).toBe('rejected');
    expectNoEnd(a, b);

    await w.run(1_000);
    await w.run(120_000);

    expect(w.requests.map((r) => [r.tab, r.at])).toEqual([
      ['a', 0],
      ['a', 1_000],
    ]);
    expect(errorsOf(a).map((e) => e.refresh?.willRetry)).toEqual([true, false]);
    expectEndedOnce(a, b);
    expect(w.shared.items.has(ID_KEY)).toBe(false);
    expect(w.shared.items.has(CSRF_KEY)).toBe(false);
  });
});
