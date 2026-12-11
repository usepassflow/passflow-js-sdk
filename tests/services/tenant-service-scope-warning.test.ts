import { afterEach, describe, expect, test, vi } from 'vitest';
import { TenantAPI } from '../../lib/api';
import { Passflow } from '../../lib/passflow';
import { TenantService } from '../../lib/services/tenant-service';
import { TEST_CONFIG, VALID_ACCESS_TOKEN, VALID_TOKENS } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const warning =
  "[passflow] The session was not granted tenant membership: the access token's scope has no 'openid' or no tenant scope. Add 'openid' and 'tenant:all' to your scopes (for example PassflowProvider `scopes`) and sign in again. A token refresh keeps the sign-in's scopes, so refreshing does not fix this.";

const details = { tenant_id: 'acme', tenant_name: 'Acme', groups: [], roles: [], users_in_groups: [] };
const created = { id: 'acme', name: 'Acme' };
const membership = { acme: { tenant_id: 'acme', tenant_name: 'Acme', groups: {}, group_names: {} } };
// VALID_ACCESS_TOKEN has no `scope` and no `tenants` claim: granted nothing.
const missingClaim = () => VALID_ACCESS_TOKEN;
const accessToken = (claims: Record<string, unknown>) => () =>
  jwt({ sub: 'user-123', exp: 4102444800, type: 'access', ...claims });

function fixture(reader?: () => string | undefined) {
  const warn = vi.fn();
  const logger = { warn, info: vi.fn(), error: vi.fn(), debug: vi.fn() };
  const api = {
    createTenant: vi.fn().mockResolvedValue(created),
    getTenantDetails: vi.fn().mockResolvedValue(details),
    getUserTenantMembership: vi.fn().mockResolvedValue(membership),
    joinInvitation: vi.fn().mockResolvedValue(VALID_TOKENS),
    createGroup: vi.fn().mockResolvedValue({ id: 'g1', name: 'Readers' }),
    getRolesForTenant: vi.fn().mockResolvedValue([]),
    getTenantInvitations: vi.fn().mockResolvedValue({ invites: [] }),
  };
  const tenantApi = api as unknown as TenantAPI;
  const service = new TenantService(tenantApi, ['email'], logger, reader);
  return { service, warn, api, tenantApi };
}

const tenantCalls = [
  { name: 'createTenant', call: (service: TenantService) => service.createTenant('Acme') },
  { name: 'getTenantDetails', call: (service: TenantService) => service.getTenantDetails('acme') },
  { name: 'getTenantUserMembership', call: (service: TenantService) => service.getTenantUserMembership('acme') },
  { name: 'getUserTenantMembership', call: (service: TenantService) => service.getUserTenantMembership() },
];

afterEach(() => {
  vi.restoreAllMocks();
});

describe('tenant scope warning', () => {
  test.each(tenantCalls)('REQ-1 REQ-2: $name warns on first use only, even across methods', async ({ call }) => {
    const { service, warn } = fixture(missingClaim);
    expect(warn).not.toHaveBeenCalled();

    await call(service);
    expect(warn.mock.calls).toEqual([[warning]]);

    await call(service);
    for (const other of tenantCalls) await other.call(service);
    expect(warn.mock.calls).toEqual([[warning]]);
  });

  test.each([
    { name: 'no openid, no tenant scope', scope: 'offline email' },
    { name: 'no tenant scope', scope: 'openid offline' },
    { name: 'no openid', scope: 'offline tenant:all' },
    { name: 'the bare tenant scope', scope: 'openid tenant' },
    { name: 'a bare tenant: prefix', scope: 'openid tenant:' },
    { name: 'no scope claim', scope: undefined },
  ])('warns once when the granted scope has $name', async ({ scope }) => {
    const { service, warn } = fixture(accessToken(scope === undefined ? {} : { scope }));
    await service.getTenantDetails('acme');
    await service.getUserTenantMembership();
    expect(warn.mock.calls).toEqual([[warning]]);
  });

  test.each([
    { name: 'openid and tenant:all, no tenants claim (a user with no tenant)', claims: { scope: 'openid offline tenant:all' } },
    { name: 'openid and tenant:<id>', claims: { scope: 'openid tenant:t1' } },
    {
      name: 'a tenants claim from an app claim list, no tenant scope',
      claims: { scope: 'offline', tenants: [{ id: 't1', name: 'T1', roles: [], groups: [] }] },
    },
    { name: 'an empty tenants claim and no scope', claims: { tenants: [] } },
  ])('never warns with $name', async ({ claims }) => {
    const { service, warn } = fixture(accessToken(claims));
    for (const { call } of tenantCalls) await call(service);
    expect(warn).not.toHaveBeenCalled();
  });

  test('REQ-4: non-tenant operations neither emit nor consume the warning', async () => {
    const { service, warn } = fixture(missingClaim);
    await service.joinInvitation('invite');
    await service.createGroup('acme', 'Readers');
    await service.getRolesForTenant('acme');
    await service.getTenantInvitations('acme', 10, 0);
    expect(warn).not.toHaveBeenCalled();

    await service.getUserTenantMembership();
    expect(warn.mock.calls).toEqual([[warning]]);
  });

  test('REQ-5 REQ-6: no reader returns tenant details silently', async () => {
    const { service, warn } = fixture();
    await expect(service.getTenantDetails('acme')).resolves.toEqual(details);
    expect(warn).not.toHaveBeenCalled();
  });

  test.each([undefined, '', 'not-a-token', 'eyJhbGciOiJub25lIn0.bm90LWpzb24.sig'])(
    'REQ-5: unusable token %j leaves the warning available for a later tenant call',
    async (initial) => {
      let token = initial;
      const { service, warn } = fixture(() => token);
      await service.getTenantDetails('acme');
      expect(warn).not.toHaveBeenCalled();

      token = VALID_ACCESS_TOKEN;
      await service.getTenantDetails('acme');
      expect(warn.mock.calls).toEqual([[warning]]);
    },
  );

  test('REQ-1 REQ-6: a failed tenant request warns and rejects with the original error', async () => {
    const { service, warn, api } = fixture(missingClaim);
    const failure = new Error('tenant unavailable');
    api.getTenantDetails.mockRejectedValueOnce(failure);
    await expect(service.getTenantDetails('acme')).rejects.toBe(failure);
    expect(warn.mock.calls).toEqual([[warning]]);
  });

  test('REQ-2 REQ-6: without a logger, creation warns on the console and returns the created tenant', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const service = new TenantService(fixture().tenantApi, ['email'], undefined, missingClaim);
    await expect(service.createTenant('Acme')).resolves.toEqual(created);
    expect(warn.mock.calls).toEqual([[warning]]);
  });

  test('REQ-1 REQ-2 REQ-7: Passflow.tenant warns once after a token granted no tenant scope enters storage', async () => {
    localStorage.clear();
    vi.spyOn(TenantAPI.prototype, 'getTenantDetails').mockResolvedValue(details);
    const passflow = new Passflow(TEST_CONFIG);
    try {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      await passflow.tenant.getTenantDetails('acme');
      expect(warn).not.toHaveBeenCalled();

      passflow.setTokens(VALID_TOKENS);
      expect(warn).not.toHaveBeenCalled();
      await passflow.tenant.getTenantDetails('acme');
      expect(warn.mock.calls).toEqual([[warning]]);
      await passflow.tenant.getTenantDetails('acme');
      expect(warn.mock.calls).toEqual([[warning]]);
    } finally {
      passflow.dispose();
      localStorage.clear();
    }
  });
});
