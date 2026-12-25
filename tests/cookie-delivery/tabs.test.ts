// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowEvent } from '../../lib';
import {
  BLOCKED,
  cookie,
  deferred,
  expectNoEnd,
  fault,
  INVALID,
  jwt,
  observe,
  ok,
  REFRESH,
  STATUS,
  until,
  world,
} from './wire';

async function tabs() {
  const h = world({ coordinated: true });
  const a = h.open();
  const id = await h.signIn(a);
  const b = h.open();
  await h.advance(500);
  expect(b.sdk.isAuthenticated()).toBe(true);
  return { h, a, b, id };
}

test('REQ-6 simultaneous API 401s in two tabs make one cookie refresh', async () => {
  const { h, a, b } = await tabs();
  const response = deferred<ReturnType<typeof ok>>();
  h.reply(REFRESH, () => response.promise);
  h.queue(STATUS, fault(401, INVALID), fault(401, INVALID));
  h.reply(STATUS, ok({ enabled: true }));

  const left = a.sdk.getTwoFactorStatus();
  const right = b.sdk.getTwoFactorStatus();
  const results = observe(Promise.all([left, right]));
  await h.advance();
  await until(() => h.wire(STATUS).length === 2 && h.wire(REFRESH).length === 1, 'both tabs wait for refresh');
  const successor = jwt({ jti: 'shared-refresh' });
  response.resolve(ok(cookie(successor)));
  await h.advance();
  await until(() => results.state !== 'pending', 'both API calls settle after refresh');
  expect(results.value).toEqual([{ enabled: true }, { enabled: true }]);

  expect(h.wire(REFRESH)).toHaveLength(1);
  expect(h.wire(STATUS)).toHaveLength(4);
  for (const tab of [a, b]) {
    expect(await tab.sdk.getTokens()).toMatchObject({ id_token: successor });
    expectNoEnd(tab);
  }
});

test('REQ-3 REQ-6 terminal refusal ends both tabs and an ended tab cannot read a later sign-in', async () => {
  const { h, a, b } = await tabs();
  h.reply(REFRESH, fault(401, INVALID));

  const refresh = observe(a.sdk.refreshToken());
  await h.advance();
  await until(() => refresh.state !== 'pending', 'terminal refresh settles');
  expect(refresh.state).toBe('rejected');
  await until(() => b.of(PassflowEvent.SessionExpired).length === 1, 'the second tab expires');

  expect(a.of(PassflowEvent.SessionExpired)).toHaveLength(1);
  expect(b.sdk.isAuthenticated()).toBe(false);
  await h.signIn(a, jwt({ sid: 'new-session' }));
  await h.advance();

  expect(b.sdk.isAuthenticated()).toBe(false);
  expect(await b.sdk.getTokens()).toBeUndefined();
  expect(b.of(PassflowEvent.SessionExpired)).toHaveLength(1);
});

test.each([
  [INVALID, 401],
  [BLOCKED, 400],
])('REQ-6 a refusal %s of a request sent before another sign-in causes a new refresh', async (id, status) => {
  const { h, a, b } = await tabs();
  const stale = deferred<ReturnType<typeof fault>>();
  h.queue(REFRESH, () => stale.promise);
  const refresh = observe(a.sdk.refreshToken());
  await h.advance();
  await until(() => h.wire(REFRESH).length === 1, 'the old refresh was sent');

  await h.signIn(b, jwt({ sid: 'replacement-session' }));
  const current = jwt({ sid: 'replacement-session', jti: 'replacement-refreshed' });
  h.reply(REFRESH, ok(cookie(current)));
  stale.resolve(fault(status, id));
  await h.advance(1_000);

  // Another tab signed in meanwhile, so the refusal is one ordinary strike.
  expect(a.of(PassflowEvent.Error)).toEqual([
    expect.objectContaining({
      refresh: expect.objectContaining({ classification: 'auth', strikes: 1, willRetry: true }),
    }),
  ]);
  // The waiting caller gets the refusal, as with every strike; the session goes on with the retry.
  expect(refresh).toMatchObject({ state: 'rejected', error: { id } });
  expect(a.sdk.isAuthenticated()).toBe(true);
  expect(h.wire(REFRESH)).toHaveLength(2);
  expectNoEnd(a);
  expectNoEnd(b);
  expect(await b.sdk.getTokens()).toMatchObject({ id_token: current });
});

test('REQ-6 a blocked refresh ends both tabs at the first answer, and a reload stays signed out', async () => {
  const { h, a, b, id } = await tabs();
  h.reply(REFRESH, fault(400, BLOCKED));
  const call = observe(a.sdk.refreshToken());
  await h.advance();
  await until(() => call.state !== 'pending', 'the refusal settles the caller');
  await h.advance(500);

  expect(call.state).toBe('rejected');
  expect(a.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'refresh_failed', origin: 'this-tab' }]);
  expect(b.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'refresh_failed', origin: 'other-tab' }]);
  for (const tab of [a, b]) expect(tab.sdk.isAuthenticated()).toBe(false);
  expect([...h.storage.items.values()].join(' ')).not.toContain(id);
  expect(h.wire(REFRESH)).toHaveLength(1);
});

test('without the refresh lock a blocked refresh ends this tab only and keeps the stored ID token', async () => {
  const h = world();
  const a = h.open();
  const id = await h.signIn(a);
  h.reply(REFRESH, fault(400, BLOCKED));
  const call = observe(a.sdk.refreshToken());
  // One retry after 1 s, then 20 s for a successor.
  await h.advance(1_000);
  await until(() => h.wire(REFRESH).length === 2, 'the one retry was sent');
  await h.advance(25_000);
  await until(() => call.state !== 'pending', 'the wait for a successor ends');

  expect(a.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'successor_timeout', origin: 'this-tab' }]);
  expect(a.sdk.isAuthenticated()).toBe(false);
  expect(h.wire(REFRESH)).toHaveLength(2);
  expect([...h.storage.items.values()].join(' ')).toContain(id);
});
