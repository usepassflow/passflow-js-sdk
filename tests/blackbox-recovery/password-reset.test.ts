import { expect, test } from 'vitest';
import {
  isEmailVerificationStep,
  isPasswordChanged,
  PassflowError,
  PassflowEvent,
  PassflowRecoveryCodesStepUpRequiredError,
} from '../../lib';
import {
  arrangePendingSignIn,
  expectNoAuthEvents,
  hostedInfo,
  ok,
  password,
  path,
  pendingSignIn,
  refusal,
  rejected,
  tokens,
  USER,
  type World,
  world,
} from './fixture';

const link = 'fixture-reset-link-token';
const redirect = 'https://app.example/after-sign-in';
const reset = (h: World) => h.sdk.resetPassword(password, undefined, link);

test.each([
  { context: 'signed out', answer: { status: 'password_changed' }, pending: false },
  {
    context: 'awaiting an older sign-in factor',
    answer: { status: 'password_changed', redirect_url: redirect },
    pending: true,
  },
])(
  'returns password_changed as answered while $context, without signing in or checking a session',
  async ({ answer, pending }) => {
    const h = world();
    if (pending) await arrangePendingSignIn(h);
    h.reply(path.reset, ok(answer));
    const mark = h.requests.length;

    const result = await reset(h);

    expect(result).toEqual(answer);
    expect(isPasswordChanged(result)).toBe(true);
    expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
    expect(h.sdk.isAuthenticated()).toBe(false);
    expect(h.sdk.getCachedTokens()?.id_token).toBeUndefined();
    expect(h.navigations).toEqual([]);
    h.post(path.reset, expect.objectContaining({ login: false }), link);
    const called = h.requests
      .slice(mark)
      .map(({ url }) => url.pathname)
      .filter((uri) => uri !== path.settings);
    expect(called).toEqual([path.reset]);
    expectNoAuthEvents(h);
  },
);

test.each([
  { mode: 'JSON tokens', pkce: false },
  { mode: 'a PKCE code', pkce: true },
])('still signs in when an older server resets with $mode', async ({ pkce }) => {
  const h = world({ settings: { pkce_enabled: pkce } });
  const issued = tokens('from-reset');
  const code = 'older-server-authorization-code';
  h.reply(path.reset, ok(pkce ? { code, redirect_url: redirect } : { ...issued, redirect_url: redirect }));
  h.reply(path.exchange, ok(issued));
  h.reply(path.me, ok(USER));

  const result = await reset(h);

  expect(isPasswordChanged(result)).toBe(false);
  expect(result).toMatchObject({ ...issued, redirect_url: redirect });
  expect(result).not.toHaveProperty('code');
  expect(h.sdk.getCachedTokens()).toMatchObject(issued);
  expect(h.sdk.isAuthenticated()).toBe(true);
  expect(h.of(PassflowEvent.SignIn)).toHaveLength(1);
  expect(h.wire(path.exchange)).toHaveLength(Number(pkce));
  if (pkce) {
    h.post(path.reset, expect.objectContaining({ login: false, code_challenge: expect.any(String) }), link);
    h.post(path.exchange, expect.objectContaining({ authz_code: code, verifier: expect.any(String) }));
  }
});

test('still signs in when an older reset issues cookies and caches only its ID token', async () => {
  const h = world();
  const { id_token } = tokens('from-cookie-reset');
  h.reply(path.reset, ok({ token_delivery: 'cookie', cookies: ['access', 'refresh'], expires_in: 900, id_token }));
  h.reply(path.me, ok(USER));

  const result = await reset(h);

  expect(isPasswordChanged(result)).toBe(false);
  const request = h.post(path.reset, expect.objectContaining({ login: false }), link);
  expect(request.credentials).toBe(true);
  expect(h.sdk.getCachedTokens()).toMatchObject({ id_token });
  expect(h.sdk.getCachedTokens()?.access_token).toBeUndefined();
  expect(h.sdk.getCachedTokens()?.refresh_token).toBeUndefined();
  expect(h.sdk.isAuthenticated()).toBe(true);
  expect(h.of(PassflowEvent.SignIn)).toHaveLength(1);
});

test('still reads the session and signs in on an older hosted reset answer', async () => {
  const h = world({ hosted: true });
  const hosted = { hosted_session: true, sign_in_method: 'password' };
  h.reply(path.reset, ok(hosted));
  h.reply(path.info, ok(hostedInfo()));

  const result = await reset(h);

  expect(result).toMatchObject(hosted);
  expect(isPasswordChanged(result)).toBe(false);
  expect(h.sdk.hostedSession?.state).toMatchObject({ status: 'signed-in', session: { sub: USER.id } });
  expect(h.sdk.isAuthenticated()).toBe(true);
  expect(h.sdk.getCachedTokens()).toBeUndefined();
  expect(h.wire(path.info)).toHaveLength(1);
  expect(h.wire(path.info)[0]).toMatchObject({ method: 'POST', credentials: true });
  expect(h.of(PassflowEvent.SignIn)).toHaveLength(1);
});

const emailStep = { email_verification_required: true, challenge_id: 'reset-email-challenge', message: 'Check your email.' };

test.each(['second factor', 'email code'] as const)('still lets an older reset finish through its %s step', async (stage) => {
  const h = world();
  const issued = tokens('from-legacy-step');
  const step = stage === 'second factor' ? pendingSignIn : emailStep;
  h.reply(path.reset, ok(step));

  const result = await reset(h);

  expect(result).toMatchObject(step);
  expect(isPasswordChanged(result)).toBe(false);
  expect(h.of(PassflowEvent.SignIn)).toEqual([]);
  expect(h.sdk.getCachedTokens()?.id_token).toBeUndefined();
  if (stage === 'second factor') {
    expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
    expect(h.of(PassflowEvent.TwoFactorRequired)).toHaveLength(1);
    h.reply(path.loginFactor, ok({ ...issued, success: true }));
    await h.sdk.verifyTwoFactor('728402');
    expect(h.wire(path.loginFactor)[0]?.headers.get('authorization')).toBe(`Bearer ${pendingSignIn.tfa_token}`);
    expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
  } else {
    expect(isEmailVerificationStep(result)).toBe(true);
    expect(h.of(PassflowEvent.EmailVerificationRequired)).toHaveLength(1);
    const otp = { challenge_id: emailStep.challenge_id, otp: '728402' };
    h.reply(path.validate, ok({ ...issued, redirect_url: redirect }));
    await h.sdk.verifyEmailCode(otp);
    expect(h.wire(path.validate)[0]?.body).toMatchObject(otp);
  }
  expect(h.sdk.getCachedTokens()).toMatchObject(issued);
  expect(h.of(PassflowEvent.SignIn)).toHaveLength(1);
});

test('propagates the saved-password 403 and leaves an older pending sign-in alone', async () => {
  const h = world();
  await arrangePendingSignIn(h);
  const id = 'error.reset.password_saved.sign_in_again';
  h.reply(path.reset, refusal(403, id));

  const error = await rejected(reset(h));

  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ status: 403, id });
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  expectNoAuthEvents(h);
});

test('issues and returns recovery codes without a delivery method', async () => {
  const h = world();
  const initial = tokens();
  h.sdk.setTokens(initial);
  const answer = { confirmed: true, recovery_codes: ['FJMR-QHJK-NPBC', 'DFGH-JKMP-QRTW'] };
  h.reply(path.issue, ok(answer));

  await expect(h.sdk.twoFactor.issueRecoveryCodes()).resolves.toEqual(answer);

  h.post(path.issue, { method: 'recovery_codes' }, initial.access_token);
  expect(h.wire(path.issue)).toHaveLength(1);
});

test('a refused issuance asks for level two within ten minutes', async () => {
  const h = world();
  const initial = tokens();
  h.sdk.setTokens(initial);
  const id = 'error.2fa.recovery_codes.step_up_required';
  h.reply(path.issue, refusal(403, id));

  const error = await rejected(h.sdk.twoFactor.issueRecoveryCodes());

  expect(error).toBeInstanceOf(PassflowRecoveryCodesStepUpRequiredError);
  expect(error).toMatchObject({ id, status: 403, challenge: { acrValues: '2', requiredLevel: 2, maxAge: 600, status: 403 } });
  h.post(path.issue, { method: 'recovery_codes' }, initial.access_token);
  expect(h.wire(path.issue)).toHaveLength(1);
});
