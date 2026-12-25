import { expect, test, vi } from 'vitest';
import { PassflowError, PassflowEvent } from '../../lib';
import { deferred, fault, until } from '../helpers/pkce-harness';
import { errorBody, expectHeaders, failure, hosted, INFO, INFO_BODY, INVALID, REQUIRED } from './harness';

test('REQ-2 maps a cookie read and publishes the updated state on every successful read', async () => {
  const h = hosted();
  const expected = {
    status: 'signed-in',
    session: {
      sub: INFO_BODY.sub,
      acr: INFO_BODY.acr,
      amr: INFO_BODY.amr,
      methods: INFO_BODY.methods,
      authTime: INFO_BODY.auth_time,
      expiresAt: INFO_BODY.expires_at,
      appId: INFO_BODY.app_id,
    },
  };
  await expect(h.session.refresh()).resolves.toEqual(expected);
  await expect(h.session.refresh()).resolves.toEqual(expected);
  expect(h.events.filter((e) => e.event === PassflowEvent.HostedSessionChanged)).toEqual(
    Array.from({ length: 2 }, () => ({
      event: PassflowEvent.HostedSessionChanged,
      payload: { state: expected },
      state: expected,
      authenticated: true,
    })),
  );
  for (const request of h.wire(INFO)) {
    expect(request.method).toBe('post');
    expect(request.data ?? '').toBe('');
    expect(request.withCredentials).toBe(true);
    expectHeaders(request.headers);
  }
  await vi.advanceTimersByTimeAsync(600_000);
  expect(h.paths()).toEqual([INFO, INFO]);
});

test('REQ-2 maps omitted app and method lists without inventing an app', async () => {
  const h = hosted();
  h.reply(INFO, { ...INFO_BODY, app_id: undefined, amr: undefined, methods: undefined });
  const state = await h.session.refresh();
  expect(state).toMatchObject({ status: 'signed-in', session: { amr: [], methods: [] } });
  if (state.status === 'signed-in') expect(state.session).not.toHaveProperty('appId');
});

test('passes the masked account name on, and leaves it out when the server sends none', async () => {
  const h = hosted();
  h.reply(INFO, { ...INFO_BODY, account_hint: 'q***@example.test' });
  await expect(h.session.refresh()).resolves.toMatchObject({
    status: 'signed-in',
    session: { accountHint: 'q***@example.test' },
  });
  h.reply(INFO, INFO_BODY);
  const state = await h.session.refresh();
  expect(state.status).toBe('signed-in');
  if (state.status === 'signed-in') expect(state.session).not.toHaveProperty('accountHint');
});

test('REQ-2 a missing cookie signs out once even when read twice', async () => {
  const h = hosted();
  h.reply(INFO, failure(401, REQUIRED));
  await expect(h.session.refresh()).resolves.toEqual({ status: 'signed-out' });
  await expect(h.session.refresh()).resolves.toEqual({ status: 'signed-out' });
  expect(h.events.filter((e) => e.event === PassflowEvent.HostedSessionChanged)).toHaveLength(1);
});

test.each([
  ['unrelated 401', failure(401, INVALID)],
  ['no default app', failure(403, 'error.api.hosted.no_default_app')],
  ['connection required', failure(403, 'error.auth.flow.connection.required')],
  ['rate limited', failure(429)],
  ['upstream failure', failure(500)],
  ['network failure', fault('network')],
  ['empty subject', { ...INFO_BODY, sub: '' }],
  ['non-string acr', { ...INFO_BODY, acr: 1 }],
  ['non-numeric auth time', { ...INFO_BODY, auth_time: '1' }],
  ['non-numeric expiry', { ...INFO_BODY, expires_at: null }],
])('REQ-2 %s resolves to error without retrying', async (_name, answer) => {
  const h = hosted();
  h.reply(INFO, answer);
  await expect(h.session.refresh()).resolves.toEqual({ status: 'error', error: expect.any(PassflowError) });
  await vi.advanceTimersByTimeAsync(60_000);
  expect(h.paths()).toEqual([INFO]);
});

test.each([true, false])('REQ-2 both callers get the newer result (older finishes first: %s)', async (olderFirst) => {
  const h = hosted();
  await h.session.refresh();
  const known = h.session.state;
  const first = deferred<unknown>();
  const second = deferred<unknown>();
  h.queue(
    INFO,
    () => first.promise,
    () => second.promise,
  );
  const a = h.session.refresh();
  await until(() => h.wire(INFO).length === 2);
  const b = h.session.refresh();
  await until(() => h.wire(INFO).length === 3);
  expect(h.session.state).toBe(known);
  if (olderFirst) {
    first.resolve(failure(401, REQUIRED));
    await vi.advanceTimersByTimeAsync(0);
    expect(h.session.state).toBe(known);
  }
  second.resolve({ ...INFO_BODY, sub: 'newer-person' });
  await expect(b).resolves.toMatchObject({ status: 'signed-in', session: { sub: 'newer-person' } });
  if (!olderFirst) first.resolve(failure(401, REQUIRED));
  expect(await a).toEqual(await b);
  expect(h.session.state).toEqual(await b);
  expect(h.events.filter((e) => e.event === PassflowEvent.HostedSessionChanged)).toHaveLength(2);
});

test('REQ-2 a read from error goes back to loading while a new answer is pending', async () => {
  const h = hosted();
  h.reply(INFO, failure(500));
  await h.session.refresh();
  const answer = deferred<unknown>();
  h.reply(INFO, () => answer.promise);
  const reading = h.session.refresh();
  await until(() => h.wire(INFO).length === 2);
  expect(h.session.state).toEqual({ status: 'loading' });
  expect(h.events.filter((e) => e.event === PassflowEvent.HostedSessionChanged).at(-1)?.payload).toEqual({
    state: { status: 'loading' },
  });
  answer.resolve(INFO_BODY);
  await expect(reading).resolves.toMatchObject({ status: 'signed-in' });
});

test('REQ-2 another instance stays loading until it makes its own read', async () => {
  const h = hosted();
  const { sdk, events } = h.client();
  await h.session.refresh();
  await vi.advanceTimersByTimeAsync(60_000);
  expect(sdk.hostedSession?.state).toEqual({ status: 'loading' });
  expect(events.filter((e) => e.event === PassflowEvent.HostedSessionChanged)).toEqual([]);
  expect(h.paths()).toEqual([INFO]);
});

test("REQ-2 the answer's own status decides, not the one its body names", async () => {
  const h = hosted();
  for (const status of [403, 429, 500]) {
    h.reply(INFO, fault('http', status, errorBody(REQUIRED, 401)));
    await expect(h.session.refresh()).resolves.toMatchObject({ status: 'error', error: { id: REQUIRED, status } });
  }
  h.reply(INFO, fault('http', 401, errorBody(REQUIRED, 500)));
  await expect(h.session.refresh()).resolves.toEqual({ status: 'signed-out' });
});
