/**
 * Type-level checks of the invitation lists' `skip`: a number, or the `next_page_skip` text of the
 * page before. `pnpm test` and `tsc` type-check this file.
 */
import { describe, expectTypeOf, test } from 'vitest';
import type { PassflowInvitationsResponse, TenantAPI } from '../../lib/api/tenant';
import type { Passflow } from '../../lib/index';

type Tenant = Passflow['tenant'];

describe('skip of the invitation lists', () => {
  test('getGroupInvitations takes a number or a text', () => {
    expectTypeOf<Parameters<Tenant['getGroupInvitations']>[3]>().toEqualTypeOf<number | string>();
    expectTypeOf<Parameters<TenantAPI['getGroupInvitations']>[3]>().toEqualTypeOf<number | string>();
  });

  test('getTenantInvitations takes a number or a text', () => {
    expectTypeOf<Parameters<Tenant['getTenantInvitations']>[2]>().toEqualTypeOf<number | string>();
    expectTypeOf<Parameters<TenantAPI['getTenantInvitations']>[2]>().toEqualTypeOf<number | string>();
  });

  test("the answer's next_page_skip is accepted as skip", () => {
    expectTypeOf<PassflowInvitationsResponse['next_page_skip']>().toExtend<Parameters<Tenant['getGroupInvitations']>[3]>();
  });
});
