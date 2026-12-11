import type { Token } from './token';

/** The `tenants` claim, one entry per tenant, as the server writes it. */
export type TenantClaim = {
  id: string;
  name: string;
  /** The roles of the tenant's root group. */
  roles: string[];
  /** The user's groups in the tenant, the root group left out. */
  groups: { id: string; name: string; roles: string[] }[];
};

export type Tenant = { id: string; name: string };
export type Group = { id: string; name: string };
export type GroupMembership = { group: Group; roles: string[] };

export type TenantMembership = {
  tenant: Tenant;
  /** The roles of the tenant's root group. */
  roles: string[];
  /** The user's groups in the tenant, the root group left out. */
  groups: GroupMembership[];
};

export type UserMembership = {
  /** The `tenants` claim as read. */
  raw: TenantClaim[];
  tenants: TenantMembership[];
};

export const parseMembership = (raw: TenantClaim[]): UserMembership => ({
  raw,
  tenants: raw.map((t) => ({
    tenant: { id: t.id, name: t.name },
    roles: t.roles ?? [],
    groups: (t.groups ?? []).map((g) => ({ group: { id: g.id, name: g.name }, roles: g.roles ?? [] })),
  })),
});

/**
 * The session's tenant membership: the ID token's, else the access token's. The ID token carries
 * `tenants` with `openid` and `tenant:all` (or `tenant:<id>`); the access token only when an app or
 * resource claim list names it.
 */
export const sessionMembership = (tokens: { id_token?: Token; access_token?: Token } | undefined): UserMembership | undefined =>
  tokens?.id_token?.membership ?? tokens?.access_token?.membership;
