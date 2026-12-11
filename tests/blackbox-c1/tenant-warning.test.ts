import { expect, test } from 'vitest';
import type { TenantAPI } from '../../lib/api';
import { TenantService } from '../../lib/services/tenant-service';
import { accessJwt } from './claims-fixture';

const details = { tenant_id: 'north', tenant_name: 'North', groups: [], roles: [], users_in_groups: [] };

function tenantService(readStoredAccessToken?: () => string | undefined) {
  const warnings: string[] = [];
  const logger = {
    warn: (message: string) => {
      warnings.push(message);
    },
    info: () => {},
    error: () => {},
    debug: () => {},
  };
  const api = {
    getTenantDetails: async () => details,
    getUserTenantMembership: async () => ({}),
  } as unknown as TenantAPI;

  // Configured scopes deliberately disagree with some token grants: only the stored token counts.
  return { service: new TenantService(api, ['email'], logger, readStoredAccessToken), warnings };
}

test.each([
  { name: 'missing openid', claims: { scope: 'offline tenant:all' } },
  { name: 'missing a tenant scope', claims: { scope: 'openid offline' } },
  { name: 'missing scope', claims: {} },
  { name: 'only the bare tenant scope', claims: { scope: 'openid tenant' } },
  { name: 'an empty tenant identifier', claims: { scope: 'openid tenant:' } },
])('REQ-7 (R7): warns once for an access token without tenants and with $name', async ({ claims }) => {
  const token = accessJwt(claims);
  const { service, warnings } = tenantService(() => token);

  expect(warnings).toEqual([]);
  await expect(service.getTenantDetails('north')).resolves.toEqual(details);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toMatch(/openid/i);
  expect(warnings[0]).toMatch(/tenant:all/i);
  expect(warnings[0]).toMatch(/sign in again/i);

  await service.getUserTenantMembership();
  await service.getTenantDetails('north');
  expect(warnings).toHaveLength(1);
});

test.each([
  { name: 'openid and tenant:all', claims: { scope: 'offline openid tenant:all' } },
  { name: 'openid and tenant:<id>', claims: { scope: 'openid tenant:north' } },
  {
    name: 'a populated tenants claim and insufficient scopes',
    claims: { tenants: [{ id: 'north', name: 'North', roles: [], groups: [] }], scope: 'offline' },
  },
  { name: 'an empty tenants claim and no scope', claims: { tenants: [] } },
  { name: 'no stored access token', claims: undefined },
])('REQ-7 (R7): stays silent with $name', async ({ claims }) => {
  const token = claims === undefined ? undefined : accessJwt(claims);
  const { service, warnings } = tenantService(() => token);

  await expect(service.getTenantDetails('north')).resolves.toEqual(details);
  await service.getUserTenantMembership();

  expect(warnings).toEqual([]);
});

test('REQ-7 (R7): stays silent without a stored-token reader', async () => {
  const { service, warnings } = tenantService();

  await expect(service.getTenantDetails('north')).resolves.toEqual(details);
  await service.getUserTenantMembership();

  expect(warnings).toEqual([]);
});
