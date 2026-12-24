// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowEvent } from '../../lib';
import { cookie, DENIED, expectCookie, expectNoEnd, fault, INVALID, jwt, ME, network, ok, REFRESH, USER, world } from './wire';

async function persisted() {
  const h = world();
  const original = h.open();
  const id = await h.signIn(original);
  original.close();
  h.requests.length = 0;
  return { h, id };
}

test('REQ-4 reload checks the server and restores the same user from the stored ID', async () => {
  const { h, id } = await persisted();
  const tab = h.open();

  await h.advance(500);

  expect(h.wire(ME)).not.toHaveLength(0);
  expectCookie(h.wire(ME)[0]);
  expect(tab.of(PassflowEvent.SessionRestored)).toHaveLength(1);
  expect(tab.sdk.isAuthenticated()).toBe(true);
  expect(await tab.sdk.getTokens()).toMatchObject({ id_token: id });
});

test('REQ-4 reload drops a stored ID for another user and expires once', async () => {
  const { h, id } = await persisted();
  h.reply(ME, ok({ id: 'different-user' }));
  const tab = h.open();

  await h.advance(500);
  expect(await tab.sdk.restoreSession()).toBe(false);

  expect(tab.of(PassflowEvent.SessionExpired)).toHaveLength(1);
  expect(tab.of(PassflowEvent.SessionRestored)).toEqual([]);
  expect(tab.sdk.isAuthenticated()).toBe(false);
  expect(await tab.sdk.getTokens()).toBeUndefined();
  expect([...h.storage.items.values()].join(' ')).not.toContain(id);
});

test.each([true, false])('REQ-4 a reload 401 starts one refresh (success: %s)', async (succeeds) => {
  const { h } = await persisted();
  const next = jwt({ jti: 'after-reload' });
  h.queue(ME, fault(401, INVALID));
  h.reply(REFRESH, succeeds ? ok(cookie(next)) : fault(401, INVALID));
  const tab = h.open();

  await h.advance(500);

  expect(h.wire(REFRESH)).toHaveLength(1);
  expect(tab.sdk.isAuthenticated()).toBe(succeeds);
  expect(tab.of(PassflowEvent.SessionExpired)).toHaveLength(succeeds ? 0 : 1);
  if (succeeds) expect(await tab.sdk.getTokens()).toMatchObject({ id_token: next });
  else expect(await tab.sdk.getTokens()).toBeUndefined();
});

test.each(['check', 'refresh'])('REQ-4 reload setup refusal from %s preserves the session', async (source) => {
  const { h, id } = await persisted();
  h.reply(ME, source === 'check' ? fault(403, DENIED) : fault(401, INVALID));
  h.reply(REFRESH, fault(403, DENIED));
  const tab = h.open();
  const before = tab.sdk.isAuthenticated();

  await h.advance(500);

  expect(h.wire(ME)).not.toHaveLength(0);
  expect(h.wire(REFRESH)).toHaveLength(source === 'check' ? 0 : 1);
  expect(tab.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ code: DENIED })]);
  expect(tab.of(PassflowEvent.SessionRestored)).toEqual([]);
  expectNoEnd(tab);
  expect(tab.sdk.isAuthenticated()).toBe(before);
  expect([...h.storage.items.values()].join(' ')).toContain(id);
});

test.each([network, fault(429), fault(503)])('REQ-4 load outage $status stays silent', async (answer) => {
  const { h } = await persisted();
  h.reply(ME, answer);
  const tab = h.open();

  await h.advance(30_000);

  expect(h.wire(ME)).not.toHaveLength(0);
  expect(tab.sdk.isAuthenticated()).toBe(false);
  expect(tab.events).toEqual([]);
  h.reply(ME, ok(USER));
  await expect(tab.sdk.restoreSession()).resolves.toBe(true);
  expect(tab.sdk.isAuthenticated()).toBe(true);
});
