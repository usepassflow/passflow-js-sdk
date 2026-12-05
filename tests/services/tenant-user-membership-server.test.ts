/**
 * TenantUserMembership fed the exact JSON the Passflow server returns from
 * GET /admin/tenants/:id (TenantDetails): `users_in_groups` is an object that maps a
 * group id to the members of that group, and each member's `roles` maps role id to
 * role name.
 */
import { describe, expect, test, vi } from 'vitest';
import type { TenantAPI } from '../../lib/api';
import type { PassflowTenantResponse } from '../../lib/api/model';
import { TenantService } from '../../lib/services/tenant-service';
import { TenantUserMembership } from '../../lib/services/tenant-user-membership';

const serverJson = `{
  "tenant_id": "acme",
  "tenant_name": "Acme",
  "users_in_groups": {
    "g-root": [
      {
        "id": "u-ann",
        "username": "ann",
        "email": "ann@acme.test",
        "given_name": "Ann",
        "family_name": "Lee",
        "phone": "",
        "phone_verified": false,
        "email_verified": true,
        "roles": { "r-owner": "owner" },
        "joined_via": "owner"
      },
      {
        "id": "u-bob",
        "phone": "+15550100",
        "phone_verified": true,
        "email_verified": false,
        "roles": { "r-user": "user" },
        "joined_via": "invite"
      }
    ],
    "g-eng": [
      {
        "id": "u-ann",
        "username": "ann",
        "email": "ann@acme.test",
        "given_name": "Ann",
        "family_name": "Lee",
        "phone": "",
        "phone_verified": false,
        "email_verified": true,
        "roles": { "r-admin": "admin", "r-user": "user" },
        "joined_via": "owner"
      }
    ]
  },
  "groups": [
    { "id": "g-root", "name": "default", "default": true, "updated_at": "2026-01-01T00:00:00Z", "created_at": "2026-01-01T00:00:00Z" },
    { "id": "g-eng", "name": "Engineering", "updated_at": "2026-01-02T00:00:00Z", "created_at": "2026-01-02T00:00:00Z" }
  ],
  "roles": [
    { "id": "r-owner", "tenant_id": "acme", "name": "owner" },
    { "id": "r-admin", "tenant_id": "acme", "name": "admin" },
    { "id": "r-user", "tenant_id": "acme", "name": "user" }
  ]
}`;

const noMembersJson = `{
  "tenant_id": "empty",
  "tenant_name": "Empty",
  "groups": [
    { "id": "g-root", "name": "default", "default": true, "updated_at": "2026-01-01T00:00:00Z", "created_at": "2026-01-01T00:00:00Z" }
  ],
  "roles": [{ "id": "r-user", "tenant_id": "empty", "name": "user" }]
}`;

const parse = (json: string) => JSON.parse(json) as PassflowTenantResponse;

describe('TenantUserMembership with the server response', () => {
  test('getTenantUserMembership resolves for a tenant with members', async () => {
    const api = { getTenantDetails: vi.fn().mockResolvedValue(parse(serverJson)) };
    const logger = { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() };
    const service = new TenantService(api as unknown as TenantAPI, ['email'], logger, () => undefined);

    const membership = await service.getTenantUserMembership('acme');

    expect(membership.getUsersInGroup('g-eng').map((u) => u.id)).toEqual(['u-ann']);
  });

  test('lists each user once, with their fields', () => {
    const data = new TenantUserMembership(parse(serverJson)).getData();

    expect(data.users).toEqual([
      { id: 'u-ann', name: 'Ann Lee', email: 'ann@acme.test', phone: null },
      { id: 'u-bob', name: null, email: null, phone: '+15550100' },
    ]);
    expect(data.usersById.get('u-bob')?.phone).toBe('+15550100');
  });

  test('records one membership per user per group, with the role ids from the roles map', () => {
    const data = new TenantUserMembership(parse(serverJson)).getData();

    expect(data.memberships).toEqual([
      { userId: 'u-ann', groupId: 'g-root', roleIds: ['r-owner'] },
      { userId: 'u-bob', groupId: 'g-root', roleIds: ['r-user'] },
      { userId: 'u-ann', groupId: 'g-eng', roleIds: ['r-admin', 'r-user'] },
    ]);
  });

  test('answers the lookups for a user in two groups', () => {
    const membership = new TenantUserMembership(parse(serverJson));

    expect(membership.getUsersInGroup('g-root').map((u) => u.id)).toEqual(['u-ann', 'u-bob']);
    expect(membership.getGroupsForUser('u-ann').map((g) => g.id)).toEqual(['g-root', 'g-eng']);
    expect(membership.getUserRolesInGroup('u-ann', 'g-eng').map((r) => r.name)).toEqual(['admin', 'user']);
    expect(membership.getUserRolesInGroup('u-ann', 'g-root').map((r) => r.name)).toEqual(['owner']);
    expect(membership.getUserRolesInGroup('u-bob', 'g-eng')).toEqual([]);
  });

  test('a tenant without users_in_groups has groups and roles but no users', () => {
    const data = new TenantUserMembership(parse(noMembersJson)).getData();

    expect(data.users).toEqual([]);
    expect(data.memberships).toEqual([]);
    expect(data.groups.map((g) => g.id)).toEqual(['g-root']);
    expect(data.roles.map((r) => r.id)).toEqual(['r-user']);
  });
});
