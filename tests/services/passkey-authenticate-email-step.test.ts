/**
 * A passkey sign-in on a PKCE app whose complete answers the email code step: the answer comes back
 * as is, and the code finishes the sign-in by redeeming the PKCE code with the start's verifier.
 * Real Passflow over a stubbed axios transport.
 */
import { createHash } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import { type Harness, harness, NO_BOT_MODE } from '../anti-bot/harness';
import { VALID_TOKENS } from '../helpers/fixtures';

const AUTH_START = '/auth/passkey/authenticate/start';
const AUTH_COMPLETE = '/auth/passkey/authenticate/complete';
const CODE_STEP = { challenge_id: 'ch-1', message: 'We sent a code.', email_verification_required: true as const };
const FLOW_EVENTS = [
  PassflowEvent.SignInStart,
  PassflowEvent.SignIn,
  PassflowEvent.EmailVerificationRequired,
  PassflowEvent.TwoFactorRequired,
  PassflowEvent.Error,
];
const names = (h: Harness) => h.events.filter((e) => FLOW_EVENTS.includes(e.event)).map((e) => e.event);
const s256 = (value: string) => createHash('sha256').update(value).digest('base64url');

describe('passkeyAuthenticate answered with the email code step on a PKCE app', () => {
  test('returns the step as is; verifyEmailCode redeems the code with the start verifier and signs in', async () => {
    const h = harness({ ...NO_BOT_MODE, pkce_enabled: true });
    h.reply(AUTH_COMPLETE, CODE_STEP);
    h.reply('/auth/validate', { code: 'authz-code' });

    const result = await h.sdk.passkeyAuthenticate({ relying_party_id: 'rp', scopes: ['id'] });

    expect(result).toEqual(CODE_STEP);
    expect(h.sdk.getCachedTokens()).toBeUndefined();
    expect(names(h)).toEqual([PassflowEvent.SignInStart, PassflowEvent.EmailVerificationRequired]);
    expect(h.of(PassflowEvent.EmailVerificationRequired)).toEqual([
      expect.objectContaining({ operation: 'sign-in', challengeId: 'ch-1' }),
    ]);

    const challenge = ((h.wire(AUTH_START)[0]?.data ?? {}) as { code_challenge?: string }).code_challenge;
    expect(typeof challenge).toBe('string');

    h.clear();
    const signedIn = await h.sdk.verifyEmailCode({ challenge_id: 'ch-1', otp: '123456' });

    const exchange = h.wire('/auth/pkce_exchange');
    expect(exchange).toHaveLength(1);
    const sent = Object.values(exchange[0]?.data as Record<string, unknown>);
    expect(sent).toContain('authz-code');
    expect(sent.some((v) => typeof v === 'string' && s256(v) === challenge)).toBe(true);
    expect(signedIn.access_token).toBe(VALID_TOKENS.access_token);
    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
    expect(names(h)).toEqual([PassflowEvent.SignIn]);
  });
});
