/**
 * A passkey sign-up whose complete answers the email code step: the answer comes back as is, no
 * session starts, and the code finishes the sign-up. Real Passflow over a stubbed axios transport.
 */
import { describe, expect, test } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import { CHALLENGE_PATH, type Harness, HUMAN_BUILTIN, harness, NO_BOT_MODE } from '../anti-bot/harness';
import { VALID_TOKENS } from '../helpers/fixtures';

const CODE_STEP = { challenge_id: 'ch-1', message: 'We sent a code.', email_verification_required: true as const };
const FLOW_EVENTS = [
  PassflowEvent.RegisterStart,
  PassflowEvent.Register,
  PassflowEvent.SignIn,
  PassflowEvent.EmailVerificationRequired,
  PassflowEvent.Error,
];
const names = (h: Harness) => h.events.filter((e) => FLOW_EVENTS.includes(e.event)).map((e) => e.event);
const register = (h: Harness) =>
  h.sdk.passkeyRegister({
    passkey_username: 'a@example.com',
    relying_party_id: 'rp',
    redirect_url: 'https://app.example',
    scopes: ['id'],
  });

describe('passkeyRegister answered with the email code step', () => {
  test('returns the step as is, emits EmailVerificationRequired, stores nothing, no Register or SignIn', async () => {
    const h = harness(NO_BOT_MODE);
    h.reply('/auth/passkey/register/complete', CODE_STEP);

    const result = await register(h);

    expect(result).toEqual(CODE_STEP);
    expect(h.sdk.getCachedTokens()).toBeUndefined();
    expect(h.sdk.isAuthenticated()).toBe(false);
    expect(names(h)).toEqual([PassflowEvent.RegisterStart, PassflowEvent.EmailVerificationRequired]);
    expect(h.of(PassflowEvent.EmailVerificationRequired)).toEqual([
      expect.objectContaining({ operation: 'sign-up', challengeId: 'ch-1' }),
    ]);
  });

  test('sends the email unchanged to the start, and the code step finishes that sign-up', async () => {
    const h = harness(NO_BOT_MODE);
    h.reply('/auth/passkey/register/complete', CODE_STEP);

    const step = await h.sdk.passkeyRegister({
      email: 'Quinn+New@Example.test',
      relying_party_id: 'rp',
      redirect_url: 'https://app.example',
      scopes: ['id'],
    });

    const [start] = h.wire('/auth/passkey/register/start');
    expect(start.data).toMatchObject({ email: 'Quinn+New@Example.test' });
    expect(start.data).not.toHaveProperty('passkey_username');
    expect(step).toEqual(CODE_STEP);

    await h.sdk.verifyEmailCode({ challenge_id: 'ch-1', otp: '123456' });
    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
  });

  test('without an email the start has no email', async () => {
    const h = harness(NO_BOT_MODE);
    await register(h);
    expect(h.wire('/auth/passkey/register/start')[0].data).not.toHaveProperty('email');
  });

  test('on a human_only app the challenge is asked for the email, before the passkey username', async () => {
    const h = harness(HUMAN_BUILTIN);
    await h.sdk.passkeyRegister({
      email: 'quinn@example.test',
      passkey_username: 'Quinn',
      relying_party_id: 'rp',
      redirect_url: 'https://app.example',
      scopes: ['id'],
    });
    expect(h.wire(CHALLENGE_PATH)[0].data).toMatchObject({ identifier: 'quinn@example.test' });
  });

  test('verifyEmailCode finishes the sign-up: tokens stored, Register then SignIn', async () => {
    const h = harness(NO_BOT_MODE);
    h.reply('/auth/passkey/register/complete', CODE_STEP);
    await register(h);
    h.clear();

    const result = await h.sdk.verifyEmailCode({ challenge_id: 'ch-1', otp: '123456' });

    expect(h.wire('/auth/validate')).toHaveLength(1);
    expect(result.access_token).toBe(VALID_TOKENS.access_token);
    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
    expect(names(h)).toEqual([PassflowEvent.Register, PassflowEvent.SignIn]);
  });
});
