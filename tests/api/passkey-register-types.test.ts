import { expectTypeOf, test } from 'vitest';
import type { PassflowPasskeyRegisterStartPayload, PassflowSecurityKeyRegisterStartPayload } from '../../lib/index';

test('a passkey sign-up takes an optional email', () => {
  expectTypeOf<PassflowPasskeyRegisterStartPayload['email']>().toEqualTypeOf<string | undefined>();
  expectTypeOf<{
    scopes: string[];
    relying_party_id: string;
    redirect_url: string;
  }>().toExtend<PassflowPasskeyRegisterStartPayload>();
});

test('a security-key sign-up still takes exactly one of email, phone and username', () => {
  type Base = { scopes: string[]; relying_party_id: string; redirect_url: string };
  expectTypeOf<Base & { phone: string }>().toExtend<PassflowSecurityKeyRegisterStartPayload>();
  expectTypeOf<Base>().not.toExtend<PassflowSecurityKeyRegisterStartPayload>();
  expectTypeOf<Base & { email: string; phone: string }>().not.toExtend<PassflowSecurityKeyRegisterStartPayload>();
});
