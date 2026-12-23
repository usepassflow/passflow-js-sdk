/**
 * Type-level checks of the 2FA answers against the server's responses. `expectTypeOf` does
 * nothing at run time; `pnpm test` type-checks this file (vitest `typecheck`).
 */
import { describe, expectTypeOf, test } from 'vitest';
import type {
  DeviceProofUse,
  DevicePushProofUse,
  Passflow,
  PassflowOperation,
  RegisteredTwoFactorMethod,
  TwoFactorAlternativeRequest,
  TwoFactorChallengeRequest,
  TwoFactorChallengeResponse,
  TwoFactorConfirmResponse,
  TwoFactorDisableResponse,
  TwoFactorEnrollmentResponse,
  TwoFactorMethod,
  TwoFactorPreferredMethodResponse,
  TwoFactorPushStatusResponse,
  TwoFactorRecoveryCodesByCodeStartResponse,
  TwoFactorSetupMagicLinkValidationResponse,
  TwoFactorStatusResponse,
  TwoFactorTrustedDevice,
  TwoFactorVerifyRequestV2,
  TwoFactorVerifyResponse,
  TwoFactorVerifyResponseV2,
  UpgradeCodeSent,
} from '../../lib/index';

describe('2FA request types', () => {
  test('REQ-3 challenge requests accept an optional string relying party ID', () => {
    expectTypeOf<TwoFactorChallengeRequest['relying_party_id']>().toEqualTypeOf<string | undefined>();
    expectTypeOf({}).toMatchTypeOf<TwoFactorChallengeRequest>();
  });

  test('REQ-3 alternative requests accept an optional string relying party ID', () => {
    expectTypeOf<TwoFactorAlternativeRequest['relying_party_id']>().toEqualTypeOf<string | undefined>();
    expectTypeOf<{ challenge_id: string; method: 'passkey' }>().toMatchTypeOf<TwoFactorAlternativeRequest>();
  });
});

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

  test('answers to a sent code carry its optional digit count', () => {
    expectTypeOf<TwoFactorChallengeResponse['code_digits']>().toEqualTypeOf<number | undefined>();
    expectTypeOf<TwoFactorRecoveryCodesByCodeStartResponse['code_digits']>().toEqualTypeOf<number | undefined>();
    expectTypeOf<UpgradeCodeSent['codeDigits']>().toEqualTypeOf<number | undefined>();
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

  test('preference has a nullable wire answer and typed public methods', () => {
    expectTypeOf<TwoFactorPreferredMethodResponse>().toEqualTypeOf<{ preferred_method: TwoFactorMethod | null }>();
    expectTypeOf<Passflow['getPreferredTwoFactorMethod']>().toEqualTypeOf<() => Promise<TwoFactorMethod | null>>();
    expectTypeOf<Passflow['setPreferredTwoFactorMethod']>().toEqualTypeOf<
      (method: TwoFactorMethod) => Promise<TwoFactorMethod>
    >();
    expectTypeOf<Passflow['clearPreferredTwoFactorMethod']>().toEqualTypeOf<() => Promise<void>>();
  });

  test('challenge and enrolment fields are optional for older servers', () => {
    expectTypeOf<Pick<TwoFactorChallengeResponse, 'suggested_method' | 'account_hint'>>().toEqualTypeOf<{
      suggested_method?: TwoFactorMethod;
      account_hint?: string;
    }>();
    expectTypeOf<Pick<TwoFactorEnrollmentResponse, 'account_hint'>>().toEqualTypeOf<{ account_hint?: string }>();
  });

  test('registered methods can expose a boolean preference marker', () => {
    expectTypeOf<Pick<RegisteredTwoFactorMethod, 'preferred'>>().toEqualTypeOf<{ preferred?: boolean }>();
  });

  test('reset is optional on validation and boolean in the active session', () => {
    expectTypeOf<TwoFactorSetupMagicLinkValidationResponse['reset']>().toEqualTypeOf<boolean | undefined>();
    type ActiveSetupSession = NonNullable<ReturnType<Passflow['getMagicLinkSession']>>;
    expectTypeOf<Pick<ActiveSetupSession, 'reset'>>().toEqualTypeOf<{ reset: boolean }>();
  });
});

describe('push approval types', () => {
  test('REQ-7 REQ-8 REQ-9 exposes optional challenge metadata and exact status variants', () => {
    expectTypeOf<TwoFactorChallengeResponse['number_match']>().toEqualTypeOf<string | undefined>();
    expectTypeOf<TwoFactorChallengeResponse['expires_in_seconds']>().toEqualTypeOf<number | undefined>();
    expectTypeOf<TwoFactorPushStatusResponse>().toEqualTypeOf<
      { status: 'pending'; expires_in_seconds: number } | { status: 'approved' }
    >();
    expectTypeOf<Passflow['twoFactor']['pushStatus']>().toEqualTypeOf<
      (challengeId: string) => Promise<TwoFactorPushStatusResponse>
    >();
    expectTypeOf<'2fa.push.status'>().toMatchTypeOf<PassflowOperation>();
  });

  test('REQ-10 only push can omit a response, and a broad method still works with a response', () => {
    expectTypeOf({ challenge_id: 'c', method: 'push_webpush' as const }).toMatchTypeOf<TwoFactorVerifyRequestV2>();
    expectTypeOf<{
      challenge_id: string;
      method: TwoFactorMethod;
      response: string;
    }>().toMatchTypeOf<TwoFactorVerifyRequestV2>();
    expectTypeOf<{ challenge_id: string; method: 'totp' }>().not.toMatchTypeOf<TwoFactorVerifyRequestV2>();
  });

  test('REQ-1 REQ-2 REQ-4 REQ-5 exposes the exact proof uses and signing signatures', () => {
    type PushUse = 'push_enrol' | 'push_info' | 'push_approve' | 'push_deny';
    expectTypeOf<DevicePushProofUse>().toEqualTypeOf<PushUse>();
    expectTypeOf<DeviceProofUse>().toEqualTypeOf<'enrol' | 'sign_in' | 'refresh' | PushUse>();
    expectTypeOf<Parameters<Passflow['devicePushProof']>[0]>().toEqualTypeOf<DevicePushProofUse>();
    expectTypeOf<Passflow['devicePushProof']>().toEqualTypeOf<
      (use: DevicePushProofUse, jti: string) => Promise<string | undefined>
    >();
    expectTypeOf<typeof import('../../lib/index').pushChallengeOf>().toEqualTypeOf<
      (challengeId: string, number?: string) => Promise<string>
    >();
    expectTypeOf<Passflow['getDeviceId']>().toEqualTypeOf<() => string>();
  });
});

describe('trusted device types', () => {
  test('a trusted device carries every field of GET /v2/user/2fa/trusted-devices', () => {
    expectTypeOf<TwoFactorTrustedDevice>().toEqualTypeOf<{
      id: string;
      user_agent?: string;
      trusted: boolean;
      created_at: string;
      expires_at?: string;
      last_used_at?: string;
      device_key?: { key_storage: 'software' | 'hardware'; enrolled_at: string; last_proof_at?: string };
      push_approval?: { registered_at: string };
      current: boolean;
    }>();
  });
});
