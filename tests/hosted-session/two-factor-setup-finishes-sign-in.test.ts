// Covers hosted-session completion, passive OIDC handoffs, and the unchanged emailed setup-link credential.
import { expect, test, vi } from 'vitest';
import { AppAPI, PassflowEvent } from '../../lib';
import { body, deferred, OTP, TFA, until } from '../helpers/pkce-harness';
import { APP, CREDENTIALS, HOSTED, type HostedHarness, hosted, INFO, INFO_BODY, LOGIN, recordWrites } from './harness';

const CONFIRM = '/auth/2fa/setup/confirm';
const USER_CONFIRM = '/user/2fa/setup/confirm';
const CODES = ['HOST-ABCD-EFGH', 'HOST-JKMN-PQRS'];
const LEGACY = { enabled: true, recovery_codes: CODES };
const FINISHED = { ...LEGACY, success: true, login_completed: true } as const;
const E = PassflowEvent;
const phases: PassflowEvent[] = [E.TwoFactorEnabled, E.TwoFactorVerified, E.SignIn];

function fixture() {
  const h = hosted();
  // Use the real app settings request instead of the supplied harness's default settings stub.
  vi.mocked(AppAPI.prototype.getAppSettings).mockRestore();
  h.reply('/app/settings', { id: APP, pkce_enabled: false, type: 'web', bot_mode: 'bot_friendly' });
  return { ...h, ...h.client() };
}

async function pending(h: HostedHarness) {
  h.reply(LOGIN, TFA);
  await h.sdk.signIn(CREDENTIALS);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  h.events.length = 0;
}

function completionEvents(h: HostedHarness) {
  return h.events.filter(({ event }) => phases.includes(event));
}

function confirmOnWire(h: HostedHarness, expected: Record<string, unknown>) {
  expect(h.wire(CONFIRM)).toHaveLength(1);
  const sent = h.wire(CONFIRM)[0]!;
  expect(sent.method).toBe('post');
  expect(sent.withCredentials).toBe(true);
  expect(sent.headers.get('Authorization')).toBe(`Bearer ${TFA.tfa_token}`);
  expect(body(sent)).toEqual(expected);
}

test('hosted legacy confirmation sends credentials but leaves sign-in pending', async () => {
  const h = fixture();
  await pending(h);
  const reads = h.wire(INFO).length;
  h.reply(CONFIRM, LEGACY);

  await expect(h.sdk.confirmTwoFactorEnrollment(OTP)).resolves.toEqual(LEGACY);

  confirmOnWire(h, { code: OTP });
  expect(h.wire(INFO)).toHaveLength(reads);
  expect(completionEvents(h).map(({ event }) => event)).toEqual([E.TwoFactorEnabled]);
  expect(h.sdk.isAuthenticated()).toBe(false);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
});

test.each([false, true])('reads session info before SignIn (callback=%s)', async (callback) => {
  const h = fixture();
  const writes = recordWrites(h);
  await pending(h);
  const baselineWrites = writes();
  const reads = h.wire(INFO).length;
  h.reply(CONFIRM, { ...FINISHED, ...HOSTED });
  const trace: Array<PassflowEvent | string> = [];
  h.sdk.subscribe({
    onAuthChange: (event) => {
      if (phases.includes(event)) trace.push(event);
    },
  });
  h.reply(INFO, () => {
    trace.push('session info');
    const now = Math.floor(Date.now() / 1000);
    return { ...INFO_BODY, auth_time: now, expires_at: now + 1800 };
  });
  const waiting = deferred<void>();
  const callbackArgs: unknown[] = [];
  let settled = false;
  const result = h.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    ...(callback
      ? {
          beforeSignIn(answer: { recovery_codes: string[] }) {
            callbackArgs.push(answer);
            trace.push('callback');
            return waiting.promise;
          },
        }
      : {}),
  });
  result.then(
    () => {
      settled = true;
      trace.push('resolved');
    },
    () => {
      settled = true;
    },
  );
  if (callback) {
    try {
      await until(() => callbackArgs.length > 0 || settled);
      expect(callbackArgs).toEqual([{ recovery_codes: CODES }]);
      await vi.advanceTimersByTimeAsync(61_000);
      expect(settled).toBe(false);
      expect(trace).toEqual([E.TwoFactorEnabled, 'callback']);
      expect(h.wire(INFO)).toHaveLength(reads);
      expect(h.sdk.isAuthenticated()).toBe(false);
      expect(h.sdk.getCachedTokens()?.id_token).toBeUndefined();
      expect(writes()).toEqual(baselineWrites);
    } finally {
      waiting.resolve();
    }
  }

  await expect(result).resolves.toMatchObject({ ...FINISHED, ...HOSTED });

  expect(trace).toEqual([
    E.TwoFactorEnabled,
    ...(callback ? ['callback'] : []),
    'session info',
    E.TwoFactorVerified,
    E.SignIn,
    'resolved',
  ]);
  expect(h.wire(INFO)).toHaveLength(reads + 1);
  const info = h.wire(INFO).at(-1)!;
  expect(info.method).toBe('post');
  expect(info.withCredentials).toBe(true);
  expect(info.headers.get('Authorization') ?? undefined).toBeUndefined();
  const [enabled, verified, signIn] = completionEvents(h);
  expect(enabled?.payload).toMatchObject({ recoveryCodes: CODES });
  expect(enabled?.authenticated).toBe(false);
  expect(signIn?.authenticated).toBe(true);
  confirmOnWire(h, { code: OTP, complete_login: true });
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
  const nonRecovery = JSON.stringify([verified?.payload, signIn?.payload, writes(), h.sdk.getCachedTokens()]);
  for (const code of CODES) expect(nonRecovery).not.toContain(code);
});

test.each([
  { form: 'redirect_url', fields: { redirect_url: 'https://rp.example/finish?state=hosted' } },
  {
    form: 'form_post',
    fields: { form_post: { action: 'https://rp.example/finish', fields: { code: 'parent-response', state: 'hosted' } } },
  },
])('returns $form without following it or opening a hosted session', async ({ fields }) => {
  const h = fixture();
  const writes = recordWrites(h);
  await pending(h);
  const baselineWrites = writes();
  const reads = h.wire(INFO).length;
  const href = window.location.href;
  h.reply(CONFIRM, { ...FINISHED, ...fields });
  const submitted = vi.spyOn(HTMLFormElement.prototype, 'submit');
  const submitRequested = vi.spyOn(HTMLFormElement.prototype, 'requestSubmit');
  const calls: unknown[] = [];
  const gate = deferred<void>();
  let settled = false;
  const result = h.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: (answer) => {
      calls.push(answer);
      return gate.promise;
    },
  });
  result.then(
    () => {
      settled = true;
    },
    () => {
      settled = true;
    },
  );
  try {
    await until(() => calls.length > 0 || settled);
    expect(calls).toEqual([{ recovery_codes: CODES }]);
    expect(settled).toBe(false);
    expect(completionEvents(h).map(({ event }) => event)).toEqual([E.TwoFactorEnabled]);
    expect(h.wire(INFO)).toHaveLength(reads);
    expect(writes()).toEqual(baselineWrites);
  } finally {
    gate.resolve();
  }

  await expect(result).resolves.toMatchObject({ ...FINISHED, ...fields });

  expect(h.wire(INFO)).toHaveLength(reads);
  expect(completionEvents(h).map(({ event }) => event)).toEqual([E.TwoFactorEnabled, E.TwoFactorVerified]);
  expect(h.sdk.isAuthenticated()).toBe(false);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
  expect(h.sdk.getCachedTokens()?.id_token).toBeUndefined();
  expect(h.navigations).toEqual([]);
  expect(h.opened).toEqual([]);
  expect(h.replacements).toEqual([]);
  expect(window.location.href).toBe(href);
  expect(submitted).not.toHaveBeenCalled();
  expect(submitRequested).not.toHaveBeenCalled();
  const nonRecovery = JSON.stringify([completionEvents(h)[1]?.payload, writes(), h.sdk.getCachedTokens()]);
  for (const code of CODES) expect(nonRecovery).not.toContain(code);
});

test('confirms an emailed setup link with the link session, not sign-in completion', async () => {
  const h = fixture();
  const token = 'emailed.setup.session';
  const link = '/auth/2fa-setup/qa-setup-link';
  h.reply(link, { valid: true, user_id: 'qa-user', app_id: APP, session_token: token, expires_in: 900 });
  h.reply(USER_CONFIRM, LEGACY);
  await expect(h.sdk.validateTwoFactorSetupMagicLink('qa-setup-link')).resolves.toMatchObject({ success: true });
  const reads = h.wire(INFO).length;

  await expect(h.sdk.confirmTwoFactorSetup(OTP)).resolves.toMatchObject(LEGACY);

  expect(h.wire(link)[0]?.headers.get('Authorization') ?? undefined).toBeUndefined();
  expect(h.wire(USER_CONFIRM)).toHaveLength(1);
  const sent = h.wire(USER_CONFIRM)[0]!;
  expect(sent.method).toBe('post');
  expect(sent.headers.get('Authorization')).toBe(`Bearer ${token}`);
  expect(body(sent)).toEqual({ code: OTP });
  expect(h.wire(CONFIRM)).toEqual([]);
  expect(h.wire(INFO)).toHaveLength(reads);
  expect(h.events.filter(({ event }) => event === E.SignIn)).toEqual([]);
});
