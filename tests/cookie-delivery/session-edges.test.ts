// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowEvent, totpFactor } from '../../lib';
import {
  cookie,
  deferred,
  empty,
  expectNoEnd,
  fault,
  INVALID,
  jwt,
  LOGOUT,
  ME,
  observe,
  ok,
  REFRESH,
  STATUS,
  USER,
  until,
  world,
} from './wire';

test('a tab whose page-load check failed is signed in again once another tab refreshes', async () => {
  const h = world({ coordinated: true });
  const a = h.open();
  await h.signIn(a);
  h.queue(ME, fault(503));
  const b = h.open();
  await h.advance(500);
  expect(b.sdk.isAuthenticated()).toBe(false);

  // Read inside the event: a listener that asks right away must get the new answer.
  const seen: boolean[] = [];
  b.sdk.subscribe({ onAuthChange: () => seen.push(b.sdk.isAuthenticated()) }, [PassflowEvent.Refresh]);
  h.reply(REFRESH, ok(cookie(jwt({ jti: 'successor' }))));
  const refresh = observe(a.sdk.refreshToken());
  await h.advance();
  await until(() => refresh.state === 'fulfilled' && b.of(PassflowEvent.Refresh).length > 0, 'the second tab adopts');

  expect(b.of(PassflowEvent.Refresh)).toMatchObject([{ source: 'adopted' }]);
  expect(seen).toEqual([true]);
  expect(b.sdk.isAuthenticated()).toBe(true);
  expect(h.wire(REFRESH)).toHaveLength(1);
});

test.each([
  { name: 'succeeds', answer: empty(), signedOut: true },
  { name: 'fails', answer: fault(500), signedOut: false },
])('no refresh starts while a sign-out that $name is under way', async ({ answer, signedOut }) => {
  const h = world({ coordinated: true });
  const t = h.open();
  await h.signIn(t);
  const response = deferred<typeof answer>();
  h.reply(LOGOUT, () => response.promise);
  h.reply(REFRESH, ok(cookie()));
  const logout = observe(t.sdk.logOut());
  await h.advance();
  await until(() => h.wire(LOGOUT).length === 1, 'the sign-out request is sent');

  const during = observe(t.sdk.refreshToken());
  await h.advance();
  await until(() => during.state !== 'pending', 'the refresh settles before the sign-out');
  expect(during).toMatchObject({ state: 'rejected', error: { id: 'error.refresh.signed_out' } });
  expect(h.wire(REFRESH)).toEqual([]);

  response.resolve(answer);
  await h.advance();
  await until(() => logout.state !== 'pending', 'the sign-out settles');
  expect(logout.state).toBe(signedOut ? 'fulfilled' : 'rejected');
  expect(t.sdk.isAuthenticated()).toBe(!signedOut);
  expect(t.of(PassflowEvent.SignOut)).toHaveLength(signedOut ? 1 : 0);

  // Only a sign-out that failed leaves a session to refresh.
  const after = observe(t.sdk.refreshToken());
  await h.advance();
  await until(() => after.state !== 'pending', 'the later refresh settles');
  expect(after.state).toBe(signedOut ? 'rejected' : 'fulfilled');
  expect(h.wire(REFRESH)).toHaveLength(signedOut ? 0 : 1);
});

test("another user's cookies are refused by every check, and the end is reported once", async () => {
  const h = world();
  const a = h.open();
  await h.signIn(a);
  a.close();
  h.reply(ME, ok({ ...USER, id: 'someone-else' }));
  const t = h.open();
  await until(() => t.of(PassflowEvent.SessionExpired).length === 1, 'the page-load check ends the session');

  await expect(t.sdk.restoreSession()).resolves.toBe(false);

  expect(h.wire(ME)).toHaveLength(1);
  expect(t.of(PassflowEvent.SessionExpired)).toHaveLength(1);
  expect(t.of(PassflowEvent.SessionRestored)).toEqual([]);
  expect(t.sdk.isAuthenticated()).toBe(false);

  // The ID token is gone from storage now, so the next page load has nobody to report.
  t.close();
  const next = h.open();
  await h.advance();
  expectNoEnd(next);
  expect(next.of(PassflowEvent.SessionRestored)).toEqual([]);
  expect(next.sdk.isAuthenticated()).toBe(false);
});

test('a signed-out tab that subscribes again does not take over the next user of another tab', async () => {
  const h = world({ coordinated: true });
  const a = h.open();
  await h.signIn(a);
  const b = h.open();
  const c = h.open();
  await h.advance(500);
  h.reply(LOGOUT, empty());
  const logout = observe(a.sdk.logOut());
  await h.advance();
  await until(() => logout.state === 'fulfilled' && b.of(PassflowEvent.SignOut).length === 1, 'every tab is signed out');
  await h.signIn(c, jwt({ sub: 'next-user' }));
  await h.advance();

  // One tab signed itself out, the other was told.
  for (const tab of [a, b]) {
    tab.sdk.subscribe({ onAuthChange: () => undefined });
    expect(tab.sdk.getCachedTokens()).toBeUndefined();
    expect(tab.sdk.isAuthenticated()).toBe(false);
  }
  expect(c.sdk.isAuthenticated()).toBe(true);
});

test('a refresh asked for while a sign-out waits for the lock does not block later ones when the sign-out fails', async () => {
  const h = world({ coordinated: true });
  const a = h.open();
  await h.signIn(a);
  const b = h.open();
  await h.advance(500);
  const outage = deferred<ReturnType<typeof fault>>();
  h.queue(REFRESH, () => outage.promise);
  observe(b.sdk.refreshToken());
  await h.advance();
  await until(() => h.wire(REFRESH).length === 1, 'the other tab holds the lock');

  h.reply(LOGOUT, fault(500));
  const logout = observe(a.sdk.logOut());
  await h.advance();
  const queued = observe(a.sdk.refreshToken());
  await h.advance();
  expect(h.wire(LOGOUT)).toEqual([]);
  outage.resolve(fault(503));
  await h.advance();
  await until(() => logout.state !== 'pending' && queued.state !== 'pending', 'the sign-out and the queued caller settle');
  expect([logout.state, queued.state]).toEqual(['rejected', 'rejected']);

  // Closed, so that only this tab's own refresh can answer.
  b.close();
  h.reply(REFRESH, ok(cookie()));
  h.queue(STATUS, fault(401, INVALID));
  const later = observe(a.sdk.getTwoFactorStatus());
  await h.advance();
  await until(() => later.state !== 'pending', 'the later call refreshes');
  expect(later.state).toBe('fulfilled');
  expect(h.wire(REFRESH)).toHaveLength(2);
});

test('a step-up that finishes while a sign-out is under way sends no refresh', async () => {
  const h = world({ coordinated: true });
  const t = h.open();
  await h.signIn(t);
  const response = deferred<ReturnType<typeof empty>>();
  h.reply(LOGOUT, () => response.promise);
  h.reply(REFRESH, ok(cookie(jwt({ acr: '2' }))));
  const code = deferred<{ type: 'submit'; factor: 'totp'; code: string }>();
  let prompted = false;
  const disable = t.sdk.upgrade.enable({
    factors: [totpFactor],
    prompt: (request) => {
      request.onFactorSelected('totp');
      prompted = true;
      return code.promise;
    },
  });
  try {
    const stepUp = observe(t.sdk.upgrade({ acrValues: '2' }));
    await until(() => prompted, 'the step-up asks for the code');
    const logout = observe(t.sdk.logOut());
    await h.advance();
    await until(() => h.wire(LOGOUT).length === 1, 'the sign-out request is sent');

    code.resolve({ type: 'submit', factor: 'totp', code: '123456' });
    for (let i = 0; i < 5; i++) await h.advance();
    expect(h.wire(REFRESH)).toEqual([]);

    response.resolve(empty());
    await h.advance();
    await until(() => logout.state === 'fulfilled' && stepUp.state !== 'pending', 'both settle');
    expect(h.wire(REFRESH)).toEqual([]);
    expect(t.of(PassflowEvent.SignOut)).toHaveLength(1);
  } finally {
    disable();
  }
});

test('a refresh made by the check cannot vouch for a tab that had no ID token', async () => {
  const h = world();
  const a = h.open();
  await h.signIn(a);
  a.close();
  for (const [key, value] of [...h.storage.items]) if (value.split('.').length === 3) h.storage.items.delete(key);
  h.queue(ME, fault(401, INVALID), fault(401, INVALID));
  h.reply(REFRESH, ok(cookie()));
  h.requests.length = 0;
  const t = h.open();
  await h.advance(500);
  await expect(t.sdk.restoreSession()).resolves.toBe(false);

  expect(h.requests).toEqual([]);
  expect(t.events).toEqual([]);
  expect(t.sdk.isAuthenticated()).toBe(false);
});

test("a page-load check that ends an old session keeps the ID token of another tab's new sign-in", async () => {
  const h = world({ coordinated: true });
  const first = h.open();
  await h.signIn(first);
  first.close();
  const check = deferred<ReturnType<typeof ok>>();
  h.queue(ME, () => check.promise);
  const a = h.open();
  await until(() => h.wire(ME).length === 1, 'the page-load check is under way');
  const b = h.open();
  const id = await h.signIn(b, jwt({ sub: 'user-two' }));
  await h.advance();

  check.resolve(ok({ ...USER, id: 'user-two' }));
  await h.advance();
  await until(() => a.of(PassflowEvent.SessionExpired).length > 0, 'the check ends the old session');

  expect(a.of(PassflowEvent.SessionExpired)).toHaveLength(1);
  expect(a.of(PassflowEvent.SessionRestored)).toEqual([]);
  expect(a.sdk.isAuthenticated()).toBe(false);
  expectNoEnd(b);
  expect(b.sdk.isAuthenticated()).toBe(true);
  expect(await b.sdk.getTokens()).toMatchObject({ id_token: id });
  expect([...h.storage.items.values()]).toContain(id);
});
