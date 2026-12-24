// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowEvent } from '../../lib';
import { APP, cookie, deferred, expectNoEnd, jwt, LOGOUT, observe, ok, REFRESH, USER, until, world } from './wire';

const OTHER = 'other-user';
const EXPIRED = [{ reason: 'identity_changed', origin: 'this-tab' }];

async function twoTabs(coordinated: boolean) {
  const h = world({ coordinated });
  const a = h.open();
  await h.signIn(a);
  const b = h.open();
  await h.advance(500);
  const signInOther = () => h.signIn(b, jwt({ sub: OTHER, sid: 'other-session' }));
  return { h, a, b, signInOther };
}

test('a tab ends its own state when another user signs in in another tab', async () => {
  const { h, a, b, signInOther } = await twoTabs(true);

  const id = await signInOther();
  await h.advance();

  expect(a.of(PassflowEvent.SessionExpired)).toEqual(EXPIRED);
  expect(a.of(PassflowEvent.SignIn)).toHaveLength(1);
  expect(a.sdk.isAuthenticated()).toBe(false);
  expect(await a.sdk.getTokens()).toBeUndefined();
  expect(a.sdk.getParsedTokens()?.id_token).toBeUndefined();
  expect(b.sdk.isAuthenticated()).toBe(true);
  expect(await b.sdk.getTokens()).toMatchObject({ id_token: id });
  expectNoEnd(b);
});

test('the same user signing in again in another tab ends nothing', async () => {
  const { h, a, b } = await twoTabs(true);

  await h.signIn(b, jwt({ sid: 'second-session' }));
  await h.advance();

  expect(a.sdk.isAuthenticated()).toBe(true);
  expectNoEnd(a);
});

test('a refresh under way in the tab that ends rejects, and its answer is not applied', async () => {
  const { h, a, b, signInOther } = await twoTabs(true);
  const answer = deferred<ReturnType<typeof ok>>();
  h.reply(REFRESH, () => answer.promise);
  const refresh = observe(a.sdk.refreshToken());
  await h.advance();
  await until(() => h.wire(REFRESH).length === 1, 'the refresh was sent');

  const id = await signInOther();
  await h.advance();
  answer.resolve(ok(cookie(jwt({ jti: 'late' }))));
  await h.advance();

  expect(refresh.state).toBe('rejected');
  expect(a.of(PassflowEvent.SessionExpired)).toEqual(EXPIRED);
  expect(a.sdk.isAuthenticated()).toBe(false);
  expect(await b.sdk.getTokens()).toMatchObject({ id_token: id });
  expectNoEnd(b);
});

// `false`: no storage event reaches the tab, so it learns of the other user only at the sign-out.
test.each([true, false])('logOut() leaves the other user signed in (tab told before: %s)', async (told) => {
  const { h, a, b, signInOther } = await twoTabs(told);
  const id = await signInOther();
  await h.advance();
  expect(a.sdk.isAuthenticated()).toBe(!told);
  const shared = new Map(h.storage.items);

  const out = observe(a.sdk.logOut());
  await h.advance();
  await until(() => out.state !== 'pending', 'the sign-out settles');

  expect(out).toMatchObject({ state: 'fulfilled', value: {} });
  expect(h.wire(LOGOUT)).toEqual([]);
  expect(h.jar.has('access')).toBe(true);
  expect(new Map(h.storage.items)).toEqual(shared);
  expect(a.of(PassflowEvent.SignOut)).toEqual([expect.objectContaining({ userId: USER.id, origin: 'this-tab' })]);
  expect(a.sdk.isAuthenticated()).toBe(false);
  expect(await a.sdk.getTokens()).toBeUndefined();
  expect(b.sdk.isAuthenticated()).toBe(true);
  expect(await b.sdk.getTokens()).toMatchObject({ id_token: id });
  expectNoEnd(b);
});

test('reset() leaves the other user signed in', async () => {
  const { h, a, b, signInOther } = await twoTabs(false);
  await signInOther();
  const shared = new Map(h.storage.items);

  a.sdk.reset();
  await h.advance();

  expect(new Map(h.storage.items)).toEqual(shared);
  expect(a.of(PassflowEvent.SignOut)).toHaveLength(1);
  expect(a.sdk.isAuthenticated()).toBe(false);
  expect(b.sdk.isAuthenticated()).toBe(true);
  expectNoEnd(b);
});

test('the ended tab can sign in again, which ends the other user in the other tab', async () => {
  const { h, a, b, signInOther } = await twoTabs(true);
  await signInOther();
  await h.advance();

  const id = await h.signIn(a, jwt({ sid: 'back-again', aud: [APP] }));
  await h.advance();

  expect(await a.sdk.getTokens()).toMatchObject({ id_token: id });
  expect(b.of(PassflowEvent.SessionExpired)).toEqual(EXPIRED);
  expect(b.sdk.isAuthenticated()).toBe(false);
});
