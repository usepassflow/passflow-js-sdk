// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowEvent } from '../../lib';
import { cookie, deferred, empty, expectNoEnd, fault, jwt, LOGOUT, ME, observe, ok, REFRESH, USER, until, world } from './wire';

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

  expect(h.wire(ME)).toHaveLength(2);
  expect(t.of(PassflowEvent.SessionExpired)).toHaveLength(1);
  expect(t.of(PassflowEvent.SessionRestored)).toEqual([]);
  expect(t.sdk.isAuthenticated()).toBe(false);

  // The ID token is gone from storage now, so the next page load has nobody to report.
  t.close();
  const next = h.open();
  await until(() => h.wire(ME).length === 3, 'the next page load checks the session');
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
