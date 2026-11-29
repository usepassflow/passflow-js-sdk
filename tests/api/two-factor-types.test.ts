/**
 * Type-level checks of the 2FA answers against the server's responses. `expectTypeOf` does
 * nothing at run time; these fail under `tsc` only.
 */
import { describe, expectTypeOf, test } from 'vitest';
import type {
  Passflow,
  RegisteredTwoFactorMethod,
  TwoFactorChallengeResponse,
  TwoFactorConfirmResponse,
  TwoFactorDisableResponse,
  TwoFactorEnrollmentResponse,
  TwoFactorMethod,
  TwoFactorPreferredMethodResponse,
  TwoFactorSetupMagicLinkValidationResponse,
  TwoFactorStatusResponse,
  TwoFactorVerifyResponse,
  TwoFactorVerifyResponseV2,
} from '../../lib/index';

// REGRESSION: 2FA types describe what the server sends
describe('2FA answer types', () => {
  test('status has no policy', () => {
    expectTypeOf<TwoFactorStatusResponse>().not.toHaveProperty('policy');
  });

  test('disable answers { disabled: true }', () => {
    expectTypeOf<TwoFactorDisableResponse>().toEqualTypeOf<{ disabled: true }>();
  });

  test('enrolment and challenge answers carry the TOTP digit count', () => {
    expectTypeOf<TwoFactorEnrollmentResponse>().toHaveProperty('totp_digits');
    expectTypeOf<TwoFactorChallengeResponse>().toHaveProperty('totp_digits');
  });

  test('a second factor under an OIDC parent answers with the redirect, or a form post', () => {
    expectTypeOf<TwoFactorVerifyResponseV2['redirect_url']>().toEqualTypeOf<string | undefined>();
    expectTypeOf<TwoFactorVerifyResponseV2['form_post']>().toEqualTypeOf<
      { action: string; fields: Record<string, string> } | undefined
    >();
    expectTypeOf<TwoFactorVerifyResponse['redirect_url']>().toEqualTypeOf<string | undefined>();
    expectTypeOf<TwoFactorVerifyResponse['form_post']>().toEqualTypeOf<
      { action: string; fields: Record<string, string> } | undefined
    >();
  });

  test('enrolment and challenge answers say whether this device can be trusted', () => {
    expectTypeOf<TwoFactorEnrollmentResponse['device_trust_available']>().toEqualTypeOf<boolean | undefined>();
    expectTypeOf<TwoFactorChallengeResponse['device_trust_available']>().toEqualTypeOf<boolean | undefined>();
  });

  test('confirm carries no recovery codes when the app does not use them', () => {
    expectTypeOf<TwoFactorConfirmResponse['recovery_codes']>().toEqualTypeOf<string[] | undefined>();
  });

  test('TEST-13 REQ-1: preference has a nullable wire answer and typed public methods', () => {
    expectTypeOf<TwoFactorPreferredMethodResponse>().toEqualTypeOf<{ preferred_method: TwoFactorMethod | null }>();
    expectTypeOf<Passflow['getPreferredTwoFactorMethod']>().toEqualTypeOf<() => Promise<TwoFactorMethod | null>>();
    expectTypeOf<Passflow['setPreferredTwoFactorMethod']>().toEqualTypeOf<
      (method: TwoFactorMethod) => Promise<TwoFactorMethod | null>
    >();
    expectTypeOf<Passflow['clearPreferredTwoFactorMethod']>().toEqualTypeOf<() => Promise<void>>();
  });

  test('TEST-14 REQ-2: challenge and enrolment fields are optional for older servers', () => {
    expectTypeOf<Pick<TwoFactorChallengeResponse, 'suggested_method' | 'account_hint'>>().toEqualTypeOf<{
      suggested_method?: TwoFactorMethod;
      account_hint?: string;
    }>();
    expectTypeOf<Pick<TwoFactorEnrollmentResponse, 'account_hint'>>().toEqualTypeOf<{ account_hint?: string }>();
  });

  test('TEST-15 REQ-3: registered methods can expose a boolean preference marker', () => {
    expectTypeOf<Pick<RegisteredTwoFactorMethod, 'preferred'>>().toEqualTypeOf<{ preferred?: boolean }>();
  });

  test('TEST-16 REQ-4: reset is optional on validation and boolean in the active session', () => {
    expectTypeOf<TwoFactorSetupMagicLinkValidationResponse['reset']>().toEqualTypeOf<boolean | undefined>();
    type ActiveSetupSession = NonNullable<ReturnType<Passflow['getMagicLinkSession']>>;
    expectTypeOf<Pick<ActiveSetupSession, 'reset'>>().toEqualTypeOf<{ reset: boolean }>();
  });
});
