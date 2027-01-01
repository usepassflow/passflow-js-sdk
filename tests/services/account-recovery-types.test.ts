/**
 * The types of account recovery and of a reset that only changes the password. `expectTypeOf` checks
 * nothing at run time: `pnpm test` runs tsc over `*-types.test.ts` files.
 */
import { expect, expectTypeOf, test } from 'vitest';
import * as publicApi from '../../lib/index';
import {
  type AccountRecoveryIdentifier,
  type AccountRecoveryProof,
  type AccountRecoveryResult,
  type AccountRecoverySecondProof,
  type AccountRecoveryStep,
  type AntiBotOperation,
  type AppSettings,
  isPasswordChanged,
  type Passflow,
  type PassflowAuthorizationResponse,
  type PassflowOperation,
} from '../../lib/index';

type Recovery = Passflow['recovery'];

test('an identifier is exactly one of email, phone and username', () => {
  expectTypeOf<{ email: string }>().toExtend<AccountRecoveryIdentifier>();
  expectTypeOf<{ phone: string }>().toExtend<AccountRecoveryIdentifier>();
  expectTypeOf<{ username: string }>().toExtend<AccountRecoveryIdentifier>();
  expectTypeOf<{ email: string; phone: string }>().not.toExtend<AccountRecoveryIdentifier>();
  expectTypeOf<{ user_id: string }>().not.toExtend<AccountRecoveryIdentifier>();
});

test('only an admin token takes a user id, and only a sent code takes a challenge', () => {
  expectTypeOf<{ method: 'email_code'; recovery_id: string; code: string }>().toExtend<AccountRecoveryProof>();
  expectTypeOf<{ method: 'recovery_code'; email: string; code: string }>().toExtend<AccountRecoveryProof>();
  expectTypeOf<{ method: 'admin_token'; user_id: string; code: string }>().toExtend<AccountRecoveryProof>();
  expectTypeOf<{ method: 'recovery_code'; user_id: string; code: string }>().not.toExtend<AccountRecoveryProof>();
  expectTypeOf<{ method: 'email_code'; email: string; code: string }>().not.toExtend<AccountRecoveryProof>();
  expectTypeOf<{ method: 'totp'; code: string }>().toExtend<AccountRecoverySecondProof>();
  expectTypeOf<{ method: 'sms_otp'; code: string }>().not.toExtend<AccountRecoverySecondProof>();
});

test('a proof with two identifiers, or a user id without an admin token, is refused, also through a variable', () => {
  const code = 'ABCD';
  const codeWithUserId = { method: 'recovery_code' as const, code, email: 'a@example.test', user_id: '2usr' };
  const codeWithTwo = { method: 'recovery_code' as const, code, email: 'a@example.test', username: 'ann' };
  const tokenWithBoth = { method: 'admin_token' as const, code, email: 'a@example.test', user_id: '2usr' };
  const tokenWithTwo = { method: 'admin_token' as const, code, phone: '+61400000012', username: 'ann' };
  const emailWithUserId = { method: 'email_code' as const, code, recovery_id: '2abc', user_id: '2usr' };
  const emailWithEmail = { method: 'email_code' as const, code, recovery_id: '2abc', email: 'a@example.test' };
  expectTypeOf(codeWithUserId).not.toExtend<AccountRecoveryProof>();
  expectTypeOf(codeWithTwo).not.toExtend<AccountRecoveryProof>();
  expectTypeOf(tokenWithBoth).not.toExtend<AccountRecoveryProof>();
  expectTypeOf(tokenWithTwo).not.toExtend<AccountRecoveryProof>();
  expectTypeOf(emailWithUserId).not.toExtend<AccountRecoveryProof>();
  expectTypeOf(emailWithEmail).not.toExtend<AccountRecoveryProof>();
  expectTypeOf<{ method: 'admin_token'; code: string }>().not.toExtend<AccountRecoveryProof>();
});

test('the answers, by next, and without the session', () => {
  expectTypeOf<Recovery['verify']>().returns.resolves.toEqualTypeOf<AccountRecoveryStep>();
  expectTypeOf<Recovery['verifySecondFactor']>().returns.resolves.toEqualTypeOf<AccountRecoveryStep>();
  expectTypeOf<Recovery['setPassword']>().returns.resolves.toEqualTypeOf<AccountRecoveryResult>();
  expectTypeOf<Recovery['addPasskey']>().returns.resolves.toEqualTypeOf<AccountRecoveryResult>();
  expectTypeOf<Recovery['cancel']>().returns.toEqualTypeOf<void>();
  expectTypeOf<Extract<AccountRecoveryStep, { next: 'set_up' }>['set_up']>().toEqualTypeOf<('passkey' | 'password')[]>();
  expectTypeOf<Extract<AccountRecoveryStep, { next: 'admin' }>>().toEqualTypeOf<{ next: 'admin' }>();
  expectTypeOf<AccountRecoveryStep>().not.toHaveProperty('recovery_session');
});

test('the setting and the operations', () => {
  expectTypeOf<AppSettings['recovery']>().toEqualTypeOf<
    { methods: ('email_code' | 'recovery_code' | 'admin_request')[] } | undefined
  >();
  expectTypeOf<'recovery.start' | 'recovery.request-admin'>().toExtend<AntiBotOperation>();
  expectTypeOf<
    | 'recovery.start'
    | 'recovery.request-admin'
    | 'recovery.verify'
    | 'recovery.second-factor.send'
    | 'recovery.second-factor.verify'
    | 'recovery.passkey.add'
    | 'recovery.password.set'
    | '2fa.recovery-codes.issue'
  >().toExtend<PassflowOperation>();
});

test('isPasswordChanged narrows a reset answer, and the answer keeps its type', () => {
  expectTypeOf<Passflow['resetPassword']>().returns.resolves.toEqualTypeOf<PassflowAuthorizationResponse>();
  const answer = { status: 'password_changed', redirect_url: '/next' } as PassflowAuthorizationResponse;
  if (!isPasswordChanged(answer)) throw new Error('expected a changed password');
  expectTypeOf(answer.status).toEqualTypeOf<'password_changed'>();
  expectTypeOf(answer.redirect_url).toEqualTypeOf<string | undefined>();
});

test('the recovery API client is not public', () => {
  expect(publicApi).not.toHaveProperty('RecoveryAPI');
});
