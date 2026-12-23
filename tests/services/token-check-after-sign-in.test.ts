/**
 * The expiry check of an instance that subscribed while signed out: a later sign-in without a
 * refresh token is watched too, and its expiry fires `TokenCacheExpired` once.
 */
import { expect, test, vi } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import { harness } from '../helpers/pkce-harness';
import { jwt } from '../refresh/jwt';

const CREDENTIALS = { email: 'qa@example.com', password: 'fixture-password' };

/** Signs in with an access token that expires in 90 s, and no refresh token. */
const signInFor90s = async (h: ReturnType<typeof harness>) => {
  const now = Math.floor(Date.now() / 1000);
  h.reply('/auth/login', { access_token: jwt({ sub: 'user-123', iat: now, exp: now + 90, type: 'user' }) });
  await h.sdk.signIn(CREDENTIALS);
};
const expired = { isExpired: true };

test('a sign-in after subscribe is watched: its expiry fires once', async () => {
  const h = harness({ pkce: false });
  await signInFor90s(h);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(h.of(PassflowEvent.TokenCacheExpired)).toEqual([]);
  await vi.advanceTimersByTimeAsync(240_000);
  expect(h.of(PassflowEvent.TokenCacheExpired)).toEqual([expired]);
});

test('a second sign-in after an expiry is watched again', async () => {
  const h = harness({ pkce: false });
  await signInFor90s(h);
  await vi.advanceTimersByTimeAsync(180_000);
  await signInFor90s(h);
  await vi.advanceTimersByTimeAsync(180_000);
  expect(h.of(PassflowEvent.TokenCacheExpired)).toEqual([expired, expired]);
});

test('with no sign-in nothing expires', async () => {
  const h = harness({ pkce: false });
  await vi.advanceTimersByTimeAsync(180_000);
  expect(h.of(PassflowEvent.TokenCacheExpired)).toEqual([]);
});

test('no check starts after dispose', async () => {
  const h = harness({ pkce: false });
  h.sdk.dispose();
  await signInFor90s(h);
  await vi.advanceTimersByTimeAsync(180_000);
  expect(h.of(PassflowEvent.TokenCacheExpired)).toEqual([]);
});
