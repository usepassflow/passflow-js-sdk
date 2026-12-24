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

test('REQ-6 a token-invalid response sent before another sign-in causes a new refresh', async () => {
  const { h, a, b } = await tabs();
  const stale = deferred<ReturnType<typeof fault>>();
  h.queue(REFRESH, () => stale.promise);
  const refresh = observe(a.sdk.refreshToken());
  await h.advance();
  await until(() => h.wire(REFRESH).length === 1, 'the old refresh was sent');

  await h.signIn(b, jwt({ sid: 'replacement-session' }));
  const current = jwt({ sid: 'replacement-session', jti: 'replacement-refreshed' });
  h.reply(REFRESH, ok(cookie(current)));
  stale.resolve(fault(401, INVALID));
  await h.advance(1_000);

  // The waiting caller gets the refusal, as with every strike; the session goes on with the retry.
  expect(refresh).toMatchObject({ state: 'rejected', error: { id: INVALID } });
  expect(a.sdk.isAuthenticated()).toBe(true);
  expect(h.wire(REFRESH)).toHaveLength(2);
  expectNoEnd(a);
  expectNoEnd(b);
  expect(await b.sdk.getTokens()).toMatchObject({ id_token: current });
});

test('REQ-6 blocked refresh can use another tab’s completed refresh before 20 seconds', async () => {
  const { h, a, b } = await tabs();
  const replacement = jwt({ jti: 'blocked-successor' });
  h.queue(REFRESH, fault(400, BLOCKED));
  h.reply(REFRESH, ok(cookie(replacement)));
  const waiting = observe(a.sdk.refreshToken());
  await h.advance();
  await until(() => h.wire(REFRESH).length === 1, 'the first tab receives a blocked response');
  await h.advance(1000);
  expect(waiting.state).toBe('pending');

  const peer = observe(b.sdk.refreshToken());
  await h.advance();
  await until(() => [waiting, peer].every((entry) => entry.state !== 'pending'), 'both tabs obtain the successor');

  expect(h.wire(REFRESH)).toHaveLength(2);
  expect(waiting.state).toBe('fulfilled');
  expect(peer.state).toBe('fulfilled');
  expect(await a.sdk.getTokens()).toMatchObject({ id_token: replacement });
  expectNoEnd(a);
  expectNoEnd(b);
});

test('REQ-6 blocked timeout expires only the caller at 20 seconds and the next load can restore', async () => {
  const { h, a, b, id } = await tabs();
  h.reply(REFRESH, fault(400, BLOCKED));
  const waiting = observe(a.sdk.refreshToken());
  await h.advance();
  await until(() => h.wire(REFRESH).length === 1, 'the blocked refresh reached HTTP');
  await h.advance(19_999);

  expect(waiting.state).toBe('pending');
  expectNoEnd(a);
  await h.advance(1);

  expect(waiting.state).toBe('rejected');
  expect(a.of(PassflowEvent.SessionExpired)).toEqual([expect.objectContaining({ reason: 'successor_timeout' })]);
  expect(a.sdk.isAuthenticated()).toBe(false);
  expect(await a.sdk.getTokens()).toBeUndefined();
  expect(b.sdk.isAuthenticated()).toBe(true);
  expectNoEnd(b);
  expect([...h.storage.items.values()].join(' ')).toContain(id);
  expect(h.wire(REFRESH)).toHaveLength(1);
  a.close();
  const reload = h.open();

  await h.advance(500);

  expect(reload.sdk.isAuthenticated()).toBe(true);
  expect(await reload.sdk.getTokens()).toMatchObject({ id_token: id });
});
