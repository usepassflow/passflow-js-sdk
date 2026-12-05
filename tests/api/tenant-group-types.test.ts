/**
 * Type-level checks of a tenant's groups against the server's JSON. The server leaves
 * `default` out of a group that is not the default one, so a group without it must still
 * be a `PassflowGroup`. `pnpm test` and `tsc` type-check this file.
 */
import { describe, expectTypeOf, test } from 'vitest';
import type { PassflowGroup, PassflowTenantResponse } from '../../lib/index';

describe('PassflowGroup', () => {
  test('a group the server sends without `default` is a PassflowGroup', () => {
    const fromServer = {
      id: 'g-eng',
      name: 'Engineering',
      updated_at: '2026-01-02T00:00:00Z',
      created_at: '2026-01-02T00:00:00Z',
    };
    const group: PassflowGroup = fromServer;
    const tenant: PassflowTenantResponse = { tenant_id: 'acme', tenant_name: 'Acme', groups: [fromServer] };

    expectTypeOf(group).toEqualTypeOf<PassflowGroup>();
    expectTypeOf(tenant.groups).toEqualTypeOf<PassflowGroup[] | undefined>();
  });

  test('`default` is optional', () => {
    expectTypeOf<PassflowGroup['default']>().toEqualTypeOf<boolean | undefined>();
  });
});
