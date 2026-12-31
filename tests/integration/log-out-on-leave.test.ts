// @vitest-environment jsdom
/**
 * `logOut()` when the page is left before it is done: the app navigates, reloads or closes the tab right
 * after the call. One `fetch` with `keepalive`, which outlives the page, then finishes the server logout.
 */
import { describe, expect, test, vi } from 'vitest';
import { type PassflowConfig, PassflowEvent } from '../../lib';
import { WebAdapter } from '../../lib/platform';
import {
  APP,
  LOGOUT as COOKIE_LOGOUT,
  deferred,
  expectCookie,
  fault,
  HOST,
  jwt,
  LOGIN,
  network,
  observe,
  ok,
  PASSWORD,
  pair,
  REFRESH,
  world,
} from '../cookie-delivery/wire';

const LOGOUT = '/user/logout';
const REVOKE = '/oidc/revoke';
const HOUR = 3_600_000;
const never = () => deferred<never>().promise;

type World = ReturnType<typeof world>;
type Tab = ReturnType<World['open']>;

/** Signs in with tokens in the answer's body. The access token ends after `lifetime` seconds. */
async function signIn(h: World, tab: Tab, lifetime = 900) {
  const tokens = {
    ...pair(),
    access_token: jwt({ type: 'access', exp: Math.floor(Date.now() / 1000) + lifetime }),
    refresh_token: jwt({ type: 'refresh', jti: 'first' }),
  };
  h.reply(LOGIN, ok(tokens));
  await tab.sdk.signIn(PASSWORD);
  expect(tab.sdk.isAuthenticated()).toBe(true);
  return tokens;
}

/** Time passes with no timer running, as on a computer that slept. */
const sleep = (ms: number) => vi.setSystemTime(Date.now() + ms);
const stored = (h: World) => [...h.storage.items.values()].join(' ');
const last = (h: World, path: string) => h.wire(path).filter((request) => request.keepalive);

describe('tokens in the browser', () => {
  test('leaving right after the call sends one logout that outlives the page, and leaves no token behind', async () => {
    const h = world();
    const t = h.open();
    const tokens = await signIn(h, t);
    h.reply(LOGOUT, never);

    observe(t.sdk.logOut());
    t.leave();

    // In the same task: the page may run nothing after it.
    expect(stored(h)).not.toContain(tokens.refresh_token);
    expect(stored(h)).not.toContain(tokens.access_token);
    await h.advance();
    expect(last(h, LOGOUT)).toHaveLength(1);
    const [request] = last(h, LOGOUT);
    expect(request?.url.origin).toBe(HOST);
    expect(request?.method).toBe('POST');
    expect(request?.headers.get('Authorization')).toBe(`Bearer ${tokens.access_token}`);
    expect(request?.headers.get('X-Passflow-Clientid')).toBe(APP);
    expect(request?.body).toMatchObject({ refresh_token: tokens.refresh_token });
    expect(h.wire(REVOKE)).toEqual([]);
  });

  test('leaving while the logout request is under way sends it once more and clears the browser', async () => {
    const h = world();
    const t = h.open();
    const tokens = await signIn(h, t);
    h.reply(LOGOUT, never);

    observe(t.sdk.logOut());
    await h.advance();
    expect(h.wire(LOGOUT)).toHaveLength(1);
    t.leave();
    await h.advance();

    expect(last(h, LOGOUT)).toHaveLength(1);
    expect(stored(h)).not.toContain(tokens.refresh_token);
  });

  test('leaving while a refresh is in flight does not wait for it', async () => {
    const h = world();
    const t = h.open();
    const tokens = await signIn(h, t);
    h.reply(REFRESH, never);
    h.reply(LOGOUT, never);
    t.sdk.refreshToken().catch(() => undefined);
    await h.advance();

    observe(t.sdk.logOut());
    t.leave();
    await h.advance();

    expect(last(h, LOGOUT)[0]?.body).toMatchObject({ refresh_token: tokens.refresh_token });
    expect(stored(h)).not.toContain(tokens.refresh_token);
  });

  test('leaving tells the other tabs', async () => {
    const h = world({ coordinated: true });
    const a = h.open();
    await signIn(h, a);
    const b = h.open();
    await h.advance(50);
    h.reply(LOGOUT, never);

    observe(a.sdk.logOut());
    a.leave();
    await h.advance(3000);

    expect(b.of(PassflowEvent.SignOut)).toEqual([expect.objectContaining({ origin: 'other-tab' })]);
    expect(b.sdk.isAuthenticated()).toBe(false);
  });

  test('a logout that is done sends nothing more when the page is left', async () => {
    const h = world();
    const t = h.open();
    await signIn(h, t);
    h.reply(LOGOUT, ok({ status: 'ok' }));

    await t.sdk.logOut();
    t.leave();
    await h.advance();

    expect(h.wire(LOGOUT)).toHaveLength(1);
    expect(last(h, LOGOUT)).toEqual([]);
    expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  });

  test('leaving without a logout sends nothing', async () => {
    const h = world();
    const t = h.open();
    const tokens = await signIn(h, t);
    t.leave();
    await h.advance();
    expect(h.wire(LOGOUT)).toEqual([]);
    expect(stored(h)).toContain(tokens.refresh_token);
  });
});

describe('the browser cancels the logout request before `pagehide`', () => {
  test('sends it once more in a way that outlives the page, with the tokens it had', async () => {
    const h = world();
    const t = h.open();
    const tokens = await signIn(h, t);
    h.reply(LOGOUT, network);

    const done = observe(t.sdk.logOut());
    await h.advance();
    t.leave();
    await h.advance();

    expect(h.wire(LOGOUT)).toHaveLength(2);
    const [again] = last(h, LOGOUT);
    expect(last(h, LOGOUT)).toHaveLength(1);
    expect(again?.headers.get('Authorization')).toBe(`Bearer ${tokens.access_token}`);
    expect(again?.body).toMatchObject({ refresh_token: tokens.refresh_token });
    expect(done.state).toBe('fulfilled');
    expect(stored(h)).not.toContain(tokens.refresh_token);
    expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  });

  test('an answer with an error status is not repeated', async () => {
    const h = world();
    const t = h.open();
    await signIn(h, t);
    h.reply(LOGOUT, fault(500));

    await t.sdk.logOut();
    t.leave();
    await h.advance();

    expect(h.wire(LOGOUT)).toHaveLength(1);
  });

  test.each([
    { name: 'no answer', answer: network, repeats: 1 },
    { name: 'an error status', answer: fault(500), repeats: 0 },
  ])('a cookie app, $name: $repeats repeats, and the local session stays', async ({ answer, repeats }) => {
    const h = world();
    const t = h.open();
    const id = await h.signIn(t);
    h.reply(COOKIE_LOGOUT, answer);

    const done = observe(t.sdk.logOut());
    await h.advance();
    t.leave();
    await h.advance();

    expect(done.state).toBe('rejected');
    expect(last(h, COOKIE_LOGOUT)).toHaveLength(repeats);
    expect(h.wire(COOKIE_LOGOUT)).toHaveLength(1 + repeats);
    expect(stored(h)).toContain(id);
  });
});

describe('no answer, after something else happened while the logout request was under way', () => {
  const other = () => ({
    ...pair(),
    access_token: jwt({ type: 'access', sub: 'other-user', sid: 'other-session' }),
    refresh_token: jwt({ type: 'refresh', sub: 'other-user', sid: 'other-session' }),
  });

  test("a cookie app sends no repeat when the cookies are another user's by now", async () => {
    const h = world({ coordinated: true });
    const a = h.open();
    await h.signIn(a);
    const b = h.open();
    const answer = deferred<typeof network>();
    h.reply(COOKIE_LOGOUT, () => answer.promise);

    const done = observe(a.sdk.logOut());
    await h.advance();
    expect(h.wire(COOKIE_LOGOUT)).toHaveLength(1);
    await h.signIn(b, jwt({ sub: 'other-user', sid: 'other-session' }));
    answer.resolve(network);
    await h.advance();

    expect(done.state).toBe('rejected');
    expect(h.wire(COOKIE_LOGOUT)).toHaveLength(1);
    expect(b.sdk.isAuthenticated()).toBe(true);
  });

  test("the repeat carries the tokens of the user who signed out, not another tab's new ones", async () => {
    const h = world({ coordinated: true });
    const a = h.open();
    const tokens = await signIn(h, a);
    const b = h.open();
    const answer = deferred<typeof network>();
    h.reply(LOGOUT, () => answer.promise);

    observe(a.sdk.logOut());
    await h.advance();
    expect(h.wire(LOGOUT)).toHaveLength(1);
    h.reply(LOGIN, ok(other()));
    await b.sdk.signIn(PASSWORD);
    answer.resolve(network);
    await h.advance();

    expect(last(h, LOGOUT)).toHaveLength(1);
    expect(last(h, LOGOUT)[0]?.headers.get('Authorization')).toBe(`Bearer ${tokens.access_token}`);
    expect(last(h, LOGOUT)[0]?.body).toMatchObject({ refresh_token: tokens.refresh_token });
  });

  test('a page that was left has sent its logout already: no second repeat', async () => {
    const h = world();
    const t = h.open();
    await signIn(h, t);
    const answer = deferred<typeof network>();
    h.reply(LOGOUT, () => answer.promise);

    observe(t.sdk.logOut());
    await h.advance();
    t.leave();
    answer.resolve(network);
    await h.advance();

    expect(last(h, LOGOUT)).toHaveLength(1);
  });
});

describe('an expired access token', () => {
  test('leaving revokes the refresh token, in a form with no header of its own', async () => {
    const h = world();
    const t = h.open();
    const tokens = await signIn(h, t);
    h.reply(REFRESH, never);
    h.reply(REVOKE, ok({}));
    sleep(HOUR);

    observe(t.sdk.logOut());
    t.leave();
    await h.advance();

    const [request] = last(h, REVOKE);
    expect(last(h, REVOKE)).toHaveLength(1);
    const form = new URLSearchParams(String(request?.body));
    expect(Object.fromEntries(form)).toEqual({
      client_id: APP,
      token: tokens.refresh_token,
      token_type_hint: 'refresh_token',
    });
    expect([...(request?.headers.keys() ?? [])]).toEqual(['content-type']);
    expect(request?.credentials).toBe('omit');
    expect(h.wire(LOGOUT)).toEqual([]);
    expect(stored(h)).not.toContain(tokens.refresh_token);
  });

  test('a page that stays refreshes first and logs out with the new tokens', async () => {
    const h = world();
    const t = h.open();
    await signIn(h, t);
    sleep(HOUR);
    const fresh = {
      ...pair(),
      access_token: jwt({ type: 'access', jti: 'fresh' }),
      refresh_token: jwt({ type: 'refresh', jti: 'second' }),
    };
    h.reply(REFRESH, ok(fresh));
    h.reply(LOGOUT, ok({ status: 'ok' }));

    const done = observe(t.sdk.logOut());
    await h.advance(100);

    expect(done.state).toBe('fulfilled');
    expect(h.wire(REFRESH)).toHaveLength(1);
    expect(h.wire(LOGOUT)).toHaveLength(1);
    expect(h.wire(LOGOUT)[0]?.headers.get('Authorization')).toBe(`Bearer ${fresh.access_token}`);
    expect(h.wire(LOGOUT)[0]?.body).toMatchObject({ refresh_token: fresh.refresh_token });
    expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
    expect(stored(h)).not.toContain(fresh.refresh_token);
  });

  test.each([
    { name: 'no network', answer: network },
    { name: 'a refused refresh', answer: fault(401) },
  ])('$name does not stop the sign-out', async ({ answer }) => {
    const h = world();
    const t = h.open();
    const tokens = await signIn(h, t);
    sleep(HOUR);
    h.reply(REFRESH, answer);
    h.reply(LOGOUT, fault(401));

    const done = observe(t.sdk.logOut());
    await h.advance(100);

    expect(done.state).toBe('fulfilled');
    expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
    expect(t.sdk.isAuthenticated()).toBe(false);
    expect(stored(h)).not.toContain(tokens.refresh_token);
  });

  test('a refresh that never answers holds the sign-out for 5 s at most', async () => {
    const h = world();
    const t = h.open();
    await signIn(h, t);
    sleep(HOUR);
    h.reply(REFRESH, never);
    h.reply(LOGOUT, fault(401));

    const done = observe(t.sdk.logOut());
    await h.advance(5100);

    expect(done.state).toBe('fulfilled');
    expect(t.sdk.isAuthenticated()).toBe(false);
  });
});

describe('a cookie app', () => {
  test('leaving sends the logout with the cookies; the local session stays, as no answer can be read', async () => {
    const h = world();
    const t = h.open();
    const id = await h.signIn(t);
    h.reply(COOKIE_LOGOUT, never);

    observe(t.sdk.logOut());
    t.leave();
    await h.advance();

    expect(last(h, COOKIE_LOGOUT)).toHaveLength(1);
    expectCookie(last(h, COOKIE_LOGOUT)[0]);
    expect(stored(h)).toContain(id);
    expect(t.of(PassflowEvent.SignOut)).toEqual([]);
  });

  test("leaving sends nothing when the cookies are another user's by now", async () => {
    const h = world({ coordinated: true });
    const a = h.open();
    await h.signIn(a);
    const b = h.open();
    await h.signIn(b, jwt({ sub: 'other-user', sid: 'other-session' }));

    observe(a.sdk.logOut());
    a.leave();
    await h.advance();

    expect(h.wire(COOKIE_LOGOUT)).toEqual([]);
    expect(b.sdk.isAuthenticated()).toBe(true);
  });
});

test('a BFF app: leaving calls its logoutUrl in a way that outlives the page', async () => {
  const h = world();
  const config: Partial<PassflowConfig> = {
    tokenExchange: { enabled: true, callbackUrl: '/bff/callback', logoutUrl: '/bff/logout', refreshUrl: '/bff/refresh' },
  };
  h.reply('/bff/callback', ok({ status: 'ok' }));
  h.reply('/bff/logout', never);
  const t = h.open(config);
  h.reply(LOGIN, ok(pair()));
  await t.sdk.signIn(PASSWORD);

  observe(t.sdk.logOut());
  t.leave();
  await h.advance();

  expect(last(h, '/bff/logout')).toHaveLength(1);
  expect(last(h, '/bff/logout')[0]).toMatchObject({ method: 'POST', credentials: 'include' });
});

test('WebAdapter.onPageHide listens to pagehide until it is unsubscribed', () => {
  const left = vi.fn();
  const stop = new WebAdapter().onPageHide(left);
  window.dispatchEvent(new Event('pagehide'));
  stop();
  window.dispatchEvent(new Event('pagehide'));
  expect(left).toHaveBeenCalledTimes(1);
});
