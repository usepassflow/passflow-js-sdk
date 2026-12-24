// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowError } from '../../lib';
import { fault, INVALID, jwt, LOGIN, LOGOUT, ok, REFRESH, STATUS, world } from './wire';

test('a tab that ended because another user signed in sends no signed-in call until it signs in again', async () => {
  const h = world({ coordinated: true });
  const a = h.open();
  await h.signIn(a);
  const b = h.open();
  await h.advance(500);
  await h.signIn(b, jwt({ sub: 'other-user', sid: 'other-session' }));
  await h.advance();
  const sent = h.requests.length;

  const refusal = a.sdk.getTwoFactorStatus();

  await expect(refusal).rejects.toBeInstanceOf(PassflowError);
  await expect(refusal).rejects.toMatchObject({ id: INVALID, status: 401 });
  expect(h.requests).toHaveLength(sent);
  await expect(b.sdk.getTwoFactorStatus()).resolves.toMatchObject({ enabled: false });

  await h.signIn(a);
  await expect(a.sdk.getTwoFactorStatus()).resolves.toMatchObject({ enabled: false });
  expect(h.wire(LOGIN)).toHaveLength(3);
});

test('a tab whose own session ended sends no signed-in call, and its logOut() still reaches the server', async () => {
  const h = world();
  const a = h.open();
  await h.signIn(a);
  h.reply(REFRESH, fault(401, INVALID));
  await expect(a.sdk.refreshToken()).rejects.toBeDefined();
  expect(a.sdk.isAuthenticated()).toBe(false);

  await expect(a.sdk.getTwoFactorStatus()).rejects.toMatchObject({ id: INVALID, status: 401 });
  expect(h.wire(STATUS)).toEqual([]);

  h.reply(LOGOUT, ok({}));
  await a.sdk.logOut();
  expect(h.wire(LOGOUT)).toHaveLength(1);
});
