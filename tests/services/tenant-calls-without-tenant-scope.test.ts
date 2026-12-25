import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { TenantAPI } from '../../lib/api';
import { Passflow } from '../../lib/passflow';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';

const details = { tenant_id: 'acme', tenant_name: 'Acme', groups: [], roles: [], users_in_groups: [] };

beforeEach(() => localStorage.clear());
afterEach(() => {
  vi.restoreAllMocks();
  localStorage.clear();
});

// The server answers these from the user's stored memberships, whatever the token's scopes are.
test.each([
  { name: 'createTenant', call: (sdk: Passflow) => sdk.tenant.createTenant('Acme') },
  { name: 'getTenantDetails', call: (sdk: Passflow) => sdk.tenant.getTenantDetails('acme') },
  { name: 'getTenantUserMembership', call: (sdk: Passflow) => sdk.tenant.getTenantUserMembership('acme') },
  { name: 'getUserTenantMembership', call: (sdk: Passflow) => sdk.tenant.getUserTenantMembership() },
])('$name does not warn when the access token has no tenant scope', async ({ call }) => {
  vi.spyOn(TenantAPI.prototype, 'createTenant').mockResolvedValue({ id: 'acme', name: 'Acme' } as never);
  vi.spyOn(TenantAPI.prototype, 'getTenantDetails').mockResolvedValue(details as never);
  vi.spyOn(TenantAPI.prototype, 'getUserTenantMembership').mockResolvedValue({});
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  const sdk = new Passflow(TEST_CONFIG);
  try {
    // VALID_TOKENS' access token has neither a `scope` nor a `tenants` claim.
    sdk.setTokens(VALID_TOKENS);
    await call(sdk);
    expect(warn).not.toHaveBeenCalled();
  } finally {
    sdk.dispose();
  }
});
