// Covers opt-in enrollment confirmation, JSON/native and PKCE delivery, OIDC handoffs, and failure recovery.
import { expect, test, vi } from 'vitest';
import { AppAPI, PassflowEvent } from '../../lib';
import { TEST_CREDENTIALS, VALID_TOKENS } from '../helpers/fixtures';
import {
  body,
  CODE,
  deferred,
  fault,
  type Harness,
  harness,
  OTP,
  PATH,
  proves,
  serialiseAll,
  TFA,
  until,
} from '../helpers/pkce-harness';

const LOGIN = '/auth/login';
const CONFIRM = '/auth/2fa/setup/confirm';
const VERIFY = '/auth/2fa/verify';
const ACCOUNT_CONFIRM = '/user/2fa/setup/confirm';
const INVALID = 'error.api.request.2fa_code.invalid';
const NEXT_CODE = '438292';
const CODES = ['QAAB-CDEF-GHJK', 'QALM-NPQR-STUV'];
const LEGACY = { enabled: true, recovery_codes: CODES };
const FINISHED = { ...LEGACY, success: true, login_completed: true } as const;
const EVENTS = PassflowEvent;
const completion: PassflowEvent[] = [EVENTS.TwoFactorEnabled, EVENTS.TwoFactorVerified, EVENTS.SignIn];

function fixture(pkce = false, device: 'web' | 'ios' = 'web') {
  const h = harness({ pkce });
  // Route settings through the wire too; the supplied harness installs a settings stub by default.
  vi.mocked(AppAPI.prototype.getAppSettings).mockRestore();
  h.reply('/app/settings', { id: 'test-app-id', pkce_enabled: pkce, type: 'web', bot_mode: 'bot_friendly' });
  h.platform.getDeviceType.mockReturnValue(device);
  return { ...h, ...h.client() };
}

async function pending(h: Harness, scopes?: string[]) {
  h.reply(LOGIN, TFA);
  const credentials = scopes ? { ...TEST_CREDENTIALS, scopes } : TEST_CREDENTIALS;
  await h.sdk.signIn(credentials);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  h.clearEvents();
}

function wireConfirm(h: Harness) {
  expect(h.wire(CONFIRM)).toHaveLength(1);
  const sent = h.wire(CONFIRM)[0]!;
  expect(sent.method).toBe('post');
  expect(sent.headers.get('Authorization')).toBe(`Bearer ${TFA.tfa_token}`);
  return sent;
}

function phases(h: Harness) {
  return h.events.filter(({ event }) => completion.includes(event));
}

function noCommit(h: Harness) {
  expect(h.sdk.isAuthenticated()).toBe(false);
  for (const key of ['access_token', 'refresh_token', 'id_token'] as const) {
    expect(h.sdk.getCachedTokens()?.[key]).toBeUndefined();
    expect(serialiseAll(h.writes)).not.toContain(VALID_TOKENS[key]!);
  }
  expect(h.of(EVENTS.TwoFactorVerified)).toEqual([]);
  expect(h.of(EVENTS.SignIn)).toEqual([]);
}

function assertCodePrivacy(h: Harness) {
  const otherOutputs = [h.of(EVENTS.TwoFactorVerified), h.of(EVENTS.SignIn), h.sdk.getCachedTokens(), h.writes];
  for (const code of CODES) {
    expect(serialiseAll(otherOutputs)).not.toContain(code);
    for (let i = 0; i < sessionStorage.length; i++) {
      const key = sessionStorage.key(i);
      if (key !== null) expect(sessionStorage.getItem(key)).not.toContain(code);
    }
  }
}

function assertTokenCommit(h: Harness) {
  expect(phases(h).map(({ event }) => event)).toEqual(completion);
  const [enabled, verified, signIn] = phases(h);
  expect(enabled?.payload).toMatchObject({ recoveryCodes: CODES });
  expect((enabled?.cached as ReturnType<Harness['sdk']['getCachedTokens']>)?.access_token).toBeUndefined();
  for (const phase of [verified, signIn]) expect(phase?.cached).toMatchObject({ access_token: VALID_TOKENS.access_token });
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
  expect(h.sdk.isAuthenticated()).toBe(true);
  expect(h.sdk.getCachedTokens()).toMatchObject({
    access_token: VALID_TOKENS.access_token,
    refresh_token: VALID_TOKENS.refresh_token,
    id_token: VALID_TOKENS.id_token,
  });
  for (const token of [VALID_TOKENS.access_token, VALID_TOKENS.refresh_token, VALID_TOKENS.id_token]) {
    expect(serialiseAll(h.writes)).toContain(token!);
  }
  assertCodePrivacy(h);
}

test.each([
  { name: 'options omitted', options: undefined },
  { name: 'trustDevice alone', options: { trustDevice: true } },
  { name: 'explicit opt-out', options: { completeLogin: false } },
])('$name preserves the code-only confirmation', async ({ options }) => {
  const h = fixture();
  await pending(h);
  h.reply(CONFIRM, LEGACY);
  const calls: unknown[] = [];
  const result =
    options === undefined
      ? await h.sdk.confirmTwoFactorEnrollment(OTP)
      : await h.sdk.confirmTwoFactorEnrollment(OTP, {
          ...options,
          beforeSignIn: (answer) => {
            calls.push(answer);
          },
        });

  expect(result).toEqual(LEGACY);
  expect(body(wireConfirm(h))).toEqual({ code: OTP });
  expect(wireConfirm(h).withCredentials).not.toBe(true);
  expect(calls).toEqual([]);
  noCommit(h);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
});

test.each([
  { device: 'web', delivery: 'json_body', trustDevice: undefined, facade: false },
  { device: 'ios', delivery: 'mobile', trustDevice: true, facade: true },
  { device: 'ios', delivery: 'json_body', trustDevice: false, facade: false },
] as const)('finishes $device sign-in with $delivery tokens', async (row) => {
  const h = fixture(false, row.device);
  await pending(h);
  h.reply(CONFIRM, { ...FINISHED, ...VALID_TOKENS, token_delivery: row.delivery });
  const options = { completeLogin: true, trustDevice: row.trustDevice };

  const result = row.facade
    ? await h.sdk.twoFactor.confirmEnrollment(OTP, options)
    : await h.sdk.confirmTwoFactorEnrollment(OTP, options);

  expect(result).toMatchObject({ ...FINISHED, ...VALID_TOKENS });
  const sent = wireConfirm(h);
  expect(body(sent)).toEqual({ code: OTP, complete_login: true, ...(row.trustDevice ? { trust_device: true } : {}) });
  expect(sent.withCredentials).toBe(true);
  expect(sent.headers.get('X-Passflow-DeviceId')).toEqual(expect.any(String));
  expect(sent.headers.get('X-Passflow-DeviceId')).not.toBe('');
  const typeHeader = Object.entries(sent.headers.toJSON()).find(([key]) => /^x-passflow-device-?type$/i.test(key));
  expect(typeHeader?.[1]).toBe(row.device);
  expect(h.wire(VERIFY)).toEqual([]);
  assertTokenCommit(h);
});

test('exchanges a native PKCE code and returns tokens without the code', async () => {
  const h = fixture(true, 'ios');
  await pending(h);
  h.reply(CONFIRM, { ...FINISHED, code: CODE });
  h.reply(PATH.exchange, { ...VALID_TOKENS, token_delivery: 'mobile' });

  const result = await h.sdk.confirmTwoFactorEnrollment(OTP, { completeLogin: true });

  expect(h.wire(PATH.exchange)).toHaveLength(1);
  expect(h.wire(PATH.exchange)[0]?.method).toBe('post');
  await proves(h, body(h.wire(LOGIN)[0]!).code_challenge);
  expect(result).toMatchObject({ ...FINISHED, ...VALID_TOKENS });
  expect(result).not.toHaveProperty('code');
  assertTokenCommit(h);
});

test.each([
  { name: 'redirect_url', handoff: { redirect_url: 'https://rp.example/continue?state=qa' } },
  {
    name: 'form_post',
    handoff: { form_post: { action: 'https://rp.example/continue', fields: { state: 'qa', code: 'rp-code' } } },
  },
])('returns $name and codes without following it', async ({ handoff }) => {
  const h = fixture();
  await pending(h);
  h.reply(CONFIRM, { ...FINISHED, ...handoff });
  const submissions = vi.spyOn(HTMLFormElement.prototype, 'submit');
  const requested = vi.spyOn(HTMLFormElement.prototype, 'requestSubmit');
  const callbacks: unknown[] = [];
  const href = window.location.href;

  const result = await h.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: (answer) => {
      callbacks.push(answer);
    },
  });

  expect(result).toMatchObject({ ...FINISHED, ...handoff });
  expect(callbacks).toEqual([{ recovery_codes: CODES }]);
  expect(h.navigations).toEqual([]);
  expect(h.opened).toEqual([]);
  expect(h.replacements).toEqual([]);
  expect(window.location.href).toBe(href);
  expect(submissions).not.toHaveBeenCalled();
  expect(requested).not.toHaveBeenCalled();
  expect(h.sdk.getCachedTokens()?.id_token).toBeUndefined();
  expect(h.sdk.isAuthenticated()).toBe(false);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
  expect(phases(h).map(({ event }) => event)).toEqual(completion);
  assertCodePrivacy(h);
});

test.each([
  { lifetime: 900, seconds: 601, remaining: 299 },
  { lifetime: 300, seconds: 601, remaining: 0 },
])('defers commit and reduces $lifetime seconds to $remaining', async ({ lifetime, seconds, remaining }) => {
  const h = fixture(true, 'ios');
  const scopes = ['id', 'offline', 'qa:confirm'];
  await pending(h, scopes);
  expect(body(h.wire(LOGIN)[0]!).scopes).toEqual(scopes);
  h.reply(CONFIRM, { ...FINISHED, code: CODE, expires_in: lifetime });
  const { scopes: _fixtureScopes, ...tokens } = VALID_TOKENS;
  const trace: Array<PassflowEvent | string> = [];
  h.sdk.subscribe({
    onAuthChange: (event) => {
      if (completion.includes(event)) trace.push(event);
    },
  });
  h.reply(PATH.exchange, () => {
    trace.push('exchange');
    return { ...tokens, expires_in: lifetime };
  });
  const gate = deferred<void>();
  let callback: unknown;
  let settled = false;
  const call = h.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: (answer) => {
      callback = answer;
      trace.push('callback');
      return gate.promise;
    },
  });
  call.then(
    () => {
      settled = true;
      trace.push('resolved');
    },
    () => {
      settled = true;
    },
  );
  try {
    await until(() => callback !== undefined || settled);
    expect(callback).toEqual({ recovery_codes: CODES });
    expect(trace).toEqual([EVENTS.TwoFactorEnabled, 'exchange', 'callback']);
    await proves(h, body(h.wire(LOGIN)[0]!).code_challenge);
    await vi.advanceTimersByTimeAsync(seconds * 1000);
    expect(settled).toBe(false);
    noCommit(h);
  } finally {
    gate.resolve();
  }

  const result = await call;
  expect(result).toMatchObject({ ...FINISHED, ...tokens, scopes, expires_in: remaining });
  expect(result).not.toHaveProperty('code');
  expect(trace).toEqual([EVENTS.TwoFactorEnabled, 'exchange', 'callback', EVENTS.TwoFactorVerified, EVENTS.SignIn, 'resolved']);
  assertTokenCommit(h);
});

test('keeps the scopes the sign-in asked for when tokens come directly and the wait is long', async () => {
  const h = fixture(true);
  const scopes = ['id', 'offline', 'qa:confirm'];
  await pending(h, scopes);
  const { scopes: _fixtureScopes, ...tokens } = VALID_TOKENS;
  h.reply(CONFIRM, { ...FINISHED, ...tokens });

  await h.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: async () => {
      await vi.advanceTimersByTimeAsync(601_000);
    },
  });

  expect(h.sdk.getCachedTokens()?.scopes).toEqual(scopes);
});

test.each([
  { during: 'a sign-out', act: (h: Harness) => h.sdk.logOut() },
  { during: 'an app change', act: async (h: Harness) => h.sdk.setAppId('another-app') },
])('$during while beforeSignIn waits is not undone', async ({ act }) => {
  const h = fixture();
  h.reply(LOGIN, VALID_TOKENS);
  await h.sdk.signIn(TEST_CREDENTIALS);
  await pending(h);
  h.reply(CONFIRM, { ...FINISHED, ...VALID_TOKENS });

  await expect(h.sdk.confirmTwoFactorEnrollment(OTP, { completeLogin: true, beforeSignIn: () => act(h) })).rejects.toThrow();

  expect(h.sdk.isAuthenticated()).toBe(false);
  expect(h.sdk.getCachedTokens()?.access_token).toBeUndefined();
  expect(h.of(EVENTS.TwoFactorVerified)).toEqual([]);
  expect(h.of(EVENTS.SignIn)).toEqual([]);
});

test.each(['throws', 'rejects'] as const)('surfaces the same error when beforeSignIn %s', async (kind) => {
  const h = fixture();
  await pending(h);
  h.reply(CONFIRM, { ...FINISHED, ...VALID_TOKENS });
  const error = new Error('recovery code display was interrupted');

  await expect(
    h.sdk.confirmTwoFactorEnrollment(OTP, {
      completeLogin: true,
      beforeSignIn: () => {
        if (kind === 'throws') throw error;
        return Promise.reject(error);
      },
    }),
  ).rejects.toBe(error);

  expect(phases(h).map(({ event }) => event)).toEqual([EVENTS.TwoFactorEnabled]);
  expect(h.of(EVENTS.Error)).toEqual([
    expect.objectContaining({ operation: '2fa.setup.confirm', message: error.message, originalError: error }),
  ]);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  noCommit(h);
});

test('a subscriber that clears the recovery codes does not take them from beforeSignIn or the answer', async () => {
  const h = fixture();
  await pending(h);
  h.reply(CONFIRM, { ...FINISHED, ...VALID_TOKENS });
  h.sdk.subscribe({
    onAuthChange: (event, payload) => {
      if (event === EVENTS.TwoFactorEnabled) (payload as { clearRecoveryCodes: () => void }).clearRecoveryCodes();
    },
  });
  const callbacks: unknown[] = [];

  const result = await h.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: ({ recovery_codes }) => {
      callbacks.push([...recovery_codes]);
      expect(h.of(EVENTS.SignIn)).toEqual([]);
    },
  });

  expect(callbacks).toEqual([CODES]);
  expect(result.recovery_codes).toEqual(CODES);
  expect(h.of(EVENTS.SignIn)).toHaveLength(1);
});

test.each([
  { name: 'older server', codes: CODES, expected: CODES },
  { name: 'lost race', codes: null, expected: [] },
])('keeps sign-in pending after $name until verify', async ({ codes, expected }) => {
  const h = fixture();
  await pending(h);
  h.reply(CONFIRM, { enabled: true, recovery_codes: codes });
  h.reply(VERIFY, { success: true, ...VALID_TOKENS });
  const callbacks: unknown[] = [];

  const result = await h.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: (answer) => {
      callbacks.push(answer);
    },
  });

  expect(result).toMatchObject({ enabled: true, recovery_codes: expected });
  expect(result).not.toHaveProperty('login_completed');
  expect(callbacks).toEqual([]);
  noCommit(h);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  await h.sdk.verifyTwoFactor(NEXT_CODE);
  expect(h.wire(VERIFY)).toHaveLength(1);
  expect(body(h.wire(VERIFY)[0]!)).toMatchObject({ code: NEXT_CODE });
  expect(h.wire(VERIFY)[0]?.headers.get('Authorization')).toBe(`Bearer ${TFA.tfa_token}`);
  expect(h.sdk.getCachedTokens()).toMatchObject(VALID_TOKENS);
  expect(h.of(EVENTS.SignIn)).toHaveLength(1);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
});

test.each([
  { enabled: true, fields: {} },
  { enabled: false, fields: { recovery_codes: null } },
])('signs in without a callback (no codes, enabled=$enabled)', async ({ enabled, fields }) => {
  const h = fixture();
  await pending(h);
  h.reply(CONFIRM, { ...VALID_TOKENS, enabled, login_completed: true, success: true, ...fields });
  const callbacks: unknown[] = [];

  const result = await h.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: (answer) => {
      callbacks.push(answer);
    },
  });

  expect(result).toMatchObject({ enabled, login_completed: true });
  expect(callbacks).toEqual([]);
  if (!enabled) {
    expect(result.recovery_codes).toEqual([]);
    expect(h.of(EVENTS.TwoFactorEnabled)).toEqual([]);
  }
  expect(h.of(EVENTS.TwoFactorVerified)).toHaveLength(1);
  expect(h.of(EVENTS.SignIn)).toHaveLength(1);
  expect(h.sdk.isAuthenticated()).toBe(true);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
});

test('signed-in setup keeps its account route and session', async () => {
  const h = fixture();
  h.reply(LOGIN, VALID_TOKENS);
  await h.sdk.signIn(TEST_CREDENTIALS);
  h.clearEvents();
  h.reply(ACCOUNT_CONFIRM, LEGACY);

  await expect(h.sdk.confirmTwoFactorSetup(OTP)).resolves.toMatchObject(LEGACY);

  expect(h.wire(ACCOUNT_CONFIRM)).toHaveLength(1);
  const sent = h.wire(ACCOUNT_CONFIRM)[0]!;
  expect(sent.method).toBe('post');
  expect(body(sent)).toEqual({ code: OTP });
  expect(sent.headers.get('Authorization')).toBe(`Bearer ${VALID_TOKENS.access_token}`);
  expect(h.wire(CONFIRM)).toEqual([]);
  expect(h.of(EVENTS.SignIn)).toEqual([]);
  expect(h.sdk.getCachedTokens()).toMatchObject(VALID_TOKENS);
});

test.each([false, true])('lets the caller retry a 401 (stored session=%s)', async (stored) => {
  const h = fixture();
  if (stored) {
    h.reply(LOGIN, VALID_TOKENS);
    await h.sdk.signIn(TEST_CREDENTIALS);
  }
  await pending(h);
  if (stored) expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
  h.queue(CONFIRM, fault('http', 401, { error: { id: INVALID, status: 401, message: 'Wrong code' } }), {
    ...FINISHED,
    ...VALID_TOKENS,
  });

  await expect(h.sdk.confirmTwoFactorEnrollment(OTP, { completeLogin: true })).rejects.toMatchObject({ id: INVALID });

  wireConfirm(h);
  expect(h.of(EVENTS.Error)).toEqual([expect.objectContaining({ operation: '2fa.setup.confirm' })]);
  expect(h.of(EVENTS.SignIn)).toEqual([]);
  expect(h.of(EVENTS.SignOut)).toEqual([]);
  expect(h.of(EVENTS.SessionExpired)).toEqual([]);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  expect(h.sdk.getCachedTokens()?.access_token).toBe(stored ? VALID_TOKENS.access_token : undefined);

  await expect(h.sdk.confirmTwoFactorEnrollment(NEXT_CODE, { completeLogin: true })).resolves.toMatchObject(FINISHED);
  expect(h.wire(CONFIRM)).toHaveLength(2);
  expect(body(h.wire(CONFIRM)[1]!)).toEqual({ code: NEXT_CODE, complete_login: true });
  expect(h.of(EVENTS.SignIn)).toHaveLength(1);
});

test('rejects a malformed code without sending any HTTP request', async () => {
  const h = fixture();
  await pending(h);
  const count = h.requests.length;
  await expect(h.sdk.confirmTwoFactorEnrollment('12', { completeLogin: true })).rejects.toThrow();
  expect(h.requests).toHaveLength(count);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
});

test('reports PKCE failure after enablement without committing or replaying', async () => {
  const h = fixture(true, 'ios');
  await pending(h);
  h.reply(CONFIRM, { ...FINISHED, code: CODE });
  h.reply(PATH.exchange, fault('http', 400, { error: { id: 'error.fixture.exchange_failed', status: 400 } }));
  const callbacks: unknown[] = [];

  await expect(
    h.sdk.confirmTwoFactorEnrollment(OTP, {
      completeLogin: true,
      beforeSignIn: (answer) => {
        callbacks.push(answer);
      },
    }),
  ).rejects.toBeDefined();

  expect(h.wire(CONFIRM)).toHaveLength(1);
  expect(h.wire(PATH.exchange)).toHaveLength(1);
  expect(h.of(EVENTS.TwoFactorEnabled)).toEqual([expect.objectContaining({ recoveryCodes: CODES })]);
  expect(callbacks).toEqual([]);
  noCommit(h);
});
