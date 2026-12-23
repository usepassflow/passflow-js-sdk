import { expect, test } from 'vitest';
import { failure, hosted, INFO, REQUIRED } from './harness';

test('REQ-1 constructs without a request and exposes loading only when enabled', () => {
  const h = hosted();
  expect(h.session.state).toEqual({ status: 'loading' });
  const { sdk } = h.client({ hostedSession: undefined });
  expect(sdk.hostedSession).toBeUndefined();
  expect(sdk.upgrade).not.toBe(sdk.hostedUpgrade);
  expect(h.requests).toEqual([]);
});

test('REQ-4 reports authentication synchronously from the read state', async () => {
  const h = hosted();
  expect(h.sdk.isAuthenticated()).toBe(false);
  await h.session.refresh();
  expect(h.sdk.isAuthenticated()).toBe(true);
  h.reply(INFO, failure(401, REQUIRED));
  await h.session.refresh();
  expect(h.sdk.isAuthenticated()).toBe(false);
  h.reply(INFO, failure(500));
  await h.session.refresh();
  expect(h.sdk.isAuthenticated()).toBe(false);
});
