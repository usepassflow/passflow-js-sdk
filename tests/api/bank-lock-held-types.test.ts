/**
 * Type-level checks of the held tenant writes. A write the bank lock can hold keeps every field of
 * its usual answer, so code written before held writes were typed still compiles; the guard
 * narrows to the held request. `pnpm test` and `tsc` type-check this file.
 */
import { describe, expectTypeOf, test } from 'vitest';
import {
  type BankLockHeld,
  type BankLockHoldable,
  type BankLockRequest,
  type InvitationDeleteResponse,
  type InviteLinkResponse,
  isBankLockHeld,
  type Passflow,
  type PassflowGroupResponse,
  type PassflowRoleResponse,
  type PassflowStatusResponse,
} from '../../lib/index';

type Tenant = Passflow['tenant'];
type Answer<K extends keyof Tenant> = Tenant[K] extends (...args: never[]) => Promise<infer R> ? R : never;

describe('held tenant writes', () => {
  test('the usual fields still read without narrowing', () => {
    expectTypeOf<Answer<'createGroup'>['id']>().toEqualTypeOf<string>();
    expectTypeOf<Answer<'updateRole'>['name']>().toEqualTypeOf<string>();
    expectTypeOf<Answer<'deleteTenant'>['status']>().toEqualTypeOf<string>();
    expectTypeOf<Awaited<ReturnType<Passflow['requestInviteLink']>>['link']>().toEqualTypeOf<string>();
  });

  test('each answer is still assignable to its usual type', () => {
    expectTypeOf<Answer<'createGroup'>>().toMatchTypeOf<PassflowGroupResponse>();
    expectTypeOf<Answer<'updateGroup'>>().toMatchTypeOf<PassflowGroupResponse>();
    expectTypeOf<Answer<'createRoleForTenant'>>().toMatchTypeOf<PassflowRoleResponse>();
    expectTypeOf<Answer<'updateTenant'>>().toMatchTypeOf<PassflowStatusResponse>();
    expectTypeOf<Answer<'invalidateInviteById'>>().toMatchTypeOf<PassflowStatusResponse>();
    expectTypeOf<Awaited<ReturnType<Passflow['requestInviteLink']>>>().toMatchTypeOf<InviteLinkResponse>();
    expectTypeOf<Awaited<ReturnType<Passflow['deleteInvitation']>>>().toMatchTypeOf<InvitationDeleteResponse>();
  });

  test("deleteInvitation reads the server's status and still compiles code that reads result", () => {
    type Deleted = Awaited<ReturnType<Passflow['deleteInvitation']>>;
    expectTypeOf<Deleted['status']>().toEqualTypeOf<'ok'>();
    expectTypeOf<Deleted['result']>().toEqualTypeOf<'ok' | undefined>();
  });

  test('the usual answer alone is assignable to the holdable one', () => {
    expectTypeOf<PassflowGroupResponse>().toMatchTypeOf<BankLockHoldable<PassflowGroupResponse>>();
    expectTypeOf<Answer<'deleteRole'>>().toEqualTypeOf<BankLockHoldable<PassflowStatusResponse>>();
  });

  test('isBankLockHeld narrows to the held request', () => {
    const answer = {} as Answer<'deleteUserFromTenant'>;
    if (isBankLockHeld(answer)) {
      expectTypeOf(answer.bank_lock_request).toEqualTypeOf<BankLockRequest>();
    }
    expectTypeOf(isBankLockHeld).guards.toEqualTypeOf<BankLockHeld>();
  });
});
