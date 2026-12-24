// @vitest-environment jsdom
import { expect, test, vi } from 'vitest';
import { type Passflow, PassflowEvent, totpFactor } from '../../lib';
import {
  BLOCKED,
  cookie,
  DENIED,
  deferred,
  ENDED,
  expectCookie,
  expectNoEnd,
  fault,
  INVALID,
  jwt,
  network,
  observe,
  ok,
  REFRESH,
  STATUS,
  until,
  world,
} from './wire';

const PROOF = { type: 'totp', assertion: { code: '123456' } };
function enableTotp(sdk: Passflow) {
  let submitted = false;
  return sdk.upgrade.enable({
    factors: [totpFactor],
    maxAttempts: 1,
    prompt: async (request) => {
      if (submitted) return { type: 'cancel' };
      submitted = true;
      request.onFactorSelected('totp');
      return { type: 'submit', factor: 'totp', code: PROOF.assertion.code };
    },
  });
}

test('REQ-5 a successful explicit refresh posts {} and emits one Refresh with the new ID', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  const next = jwt({ jti: 'refreshed-id' });
  h.reply(REFRESH, ok(cookie(next)));

  await t.sdk.refreshToken();

  expect(h.wire(REFRESH)).toHaveLength(1);
  expect(h.wire(REFRESH)[0]).toMatchObject({ method: 'POST', body: {} });
  expectCookie(h.wire(REFRESH)[0]);
  expect(t.of(PassflowEvent.Refresh)).toHaveLength(1);
  expect(await t.sdk.getTokens()).toMatchObject({ id_token: next });
  expect(t.sdk.getToken('access_token')).toBeUndefined();
});

test('REQ-5 an API 401 refreshes and retries the original request once', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.queue(STATUS, fault(401, INVALID), ok({ enabled: true }));
  h.reply(REFRESH, ok(cookie(jwt({ jti: 'from-api-401' }))));
  h.requests.length = 0;

  await expect(t.sdk.getTwoFactorStatus()).resolves.toMatchObject({ enabled: true });

  expect(h.requests.map((request) => request.url.pathname)).toEqual([STATUS, REFRESH, STATUS]);
  expect(t.of(PassflowEvent.Refresh)).toHaveLength(1);
  h.queue(STATUS, fault(401, INVALID), fault(401, INVALID));
  h.requests.length = 0;

  await expect(t.sdk.getTwoFactorStatus()).rejects.toMatchObject({ status: 401 });

  expect(h.requests.map((request) => request.url.pathname)).toEqual([STATUS, REFRESH, STATUS]);
});

test.each([INVALID, ENDED])('REQ-5 refresh %s ends the session on the first refusal', async (id) => {
  const h = world();
  const t = h.open({ refreshStrikes: 5 });
  await h.signIn(t);
  h.reply(REFRESH, fault(401, id));

  await expect(t.sdk.refreshToken()).rejects.toBeDefined();
  await h.advance(30_000);

  expect(h.wire(REFRESH)).toHaveLength(1);
  expect(t.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ code: id })]);
  expect(t.of(PassflowEvent.SessionExpired)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(false);
  expect(await t.sdk.getTokens()).toBeUndefined();
});

test('REQ-5 joined refresh callers all get the setup 403 and neither API call is retried', async () => {
  const h = world();
  const t = h.open({ refreshStrikes: 1 });
  const id = await h.signIn(t);
  const refusal = deferred<ReturnType<typeof fault>>();
  h.reply(REFRESH, () => refusal.promise);
  h.reply(STATUS, fault(401, INVALID));

  const first = observe(t.sdk.getTwoFactorStatus());
  const second = observe(t.sdk.getTwoFactorStatus());
  const explicit = observe(t.sdk.refreshToken());
  await until(
    () => h.wire(REFRESH).length === 1 && h.wire(STATUS).length === 2,
    'both original requests and the shared refresh',
  );
  await h.advance();
  refusal.resolve(fault(403, DENIED));
  await until(() => [first, second, explicit].every((outcome) => outcome.state !== 'pending'), 'joined callers settle');
  await h.advance(120_000);

  for (const outcome of [first, second, explicit]) {
    expect(outcome).toMatchObject({ state: 'rejected', error: { status: 403, id: DENIED } });
  }
  expect(h.wire(REFRESH)).toHaveLength(1);
  expect(h.wire(STATUS)).toHaveLength(2);
  expect(t.of(PassflowEvent.Error)).toEqual([
    expect.objectContaining({
      code: DENIED,
      refresh: expect.objectContaining({ classification: 'setup', willRetry: false }),
    }),
  ]);
  expectNoEnd(t);
  expect(t.sdk.isAuthenticated()).toBe(true);
  expect(await t.sdk.getTokens()).toMatchObject({ id_token: id });
});

test.each([network, fault(429), fault(503)])('REQ-5 refresh outage $status keeps session', async (answer) => {
  vi.spyOn(Math, 'random').mockReturnValue(0);
  const h = world();
  const t = h.open();
  await h.signIn(t);
  const next = jwt({ jti: 'after-retry' });
  h.queue(REFRESH, answer, ok(cookie(next)));

  observe(t.sdk.refreshToken());
  await until(() => t.of(PassflowEvent.Error).length > 0, 'transient refresh is reported');
  await h.advance(999);
  expect(h.wire(REFRESH)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(true);
  expectNoEnd(t);
  await h.advance(1);
  await until(() => t.of(PassflowEvent.Refresh).length === 1, 'scheduled refresh succeeds');

  const [first, retry] = h.wire(REFRESH);
  expect(retry!.at - first!.at).toBe(1000);
  expect(await t.sdk.getTokens()).toMatchObject({ id_token: next });
  expectNoEnd(t);
});

test('REQ-5 REQ-11 a step-up posts its proof in refresh and takes acr from the new ID', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  const elevated = jwt({ acr: '2', jti: 'elevated' });
  h.reply(REFRESH, ok(cookie(elevated)));
  const disable = enableTotp(t.sdk);
  try {
    await expect(t.sdk.upgrade({ acrValues: '2' })).resolves.toMatchObject({ status: 'elevated' });

    expect(h.wire(REFRESH)).toHaveLength(1);
    expect(h.wire(REFRESH)[0]).toMatchObject({ body: { upgrade: PROOF } });
    expectCookie(h.wire(REFRESH)[0]);
    expect(t.sdk.getParsedTokens()?.id_token?.acr).toBe('2');
    expect(await t.sdk.getTokens()).toMatchObject({ id_token: elevated });
  } finally {
    disable();
  }
});

test.each([
  { status: 401, id: INVALID, terminal: true },
  { status: 401, id: ENDED, terminal: true },
  { status: 400, id: BLOCKED, terminal: false },
  { status: 503, id: 'error.qa.outage', terminal: false },
])('REQ-5 failed step-up commit $id does not retry or expire the session itself', async ({ status, id, terminal }) => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  h.reply(REFRESH, fault(status, id));
  const disable = enableTotp(t.sdk);
  try {
    await expect(t.sdk.upgrade()).rejects.toBeDefined();

    expectNoEnd(t);
    expect(t.sdk.isAuthenticated()).toBe(!terminal);
    await h.advance(60_000);
    expect(h.wire(REFRESH)).toHaveLength(1);
    expectNoEnd(t);
    if (terminal) {
      await t.sdk.refreshToken().catch(() => undefined);
      expect(t.of(PassflowEvent.SessionExpired)).toHaveLength(1);
    }
  } finally {
    disable();
  }
});
