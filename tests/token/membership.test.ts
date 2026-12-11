import { describe, expect, test } from 'vitest';
import { parseMembership, sessionMembership, type TenantClaim, type Token } from '../../lib/token';

describe('token membership', () => {
  describe('parse user membership', () => {
    test('empty tenants claim', () => {
      const raw: TenantClaim[] = [];
      const membership = parseMembership(raw);
      expect(membership.tenants).toEqual([]);
      expect(membership.raw).toBe(raw);
    });

    test('one tenant with root roles and groups', () => {
      const raw: TenantClaim[] = [
        {
          id: 't1',
          name: 'Jack workspace',
          roles: ['owner'],
          groups: [
            { id: 'g1', name: 'Engineering', roles: ['editor'] },
            { id: 'g2', name: 'Support', roles: [] },
          ],
        },
      ];
      expect(parseMembership(raw).tenants).toEqual([
        {
          tenant: { id: 't1', name: 'Jack workspace' },
          roles: ['owner'],
          groups: [
            { group: { id: 'g1', name: 'Engineering' }, roles: ['editor'] },
            { group: { id: 'g2', name: 'Support' }, roles: [] },
          ],
        },
      ]);
    });

    test('a tenant with only the root group has no groups', () => {
      const membership = parseMembership([{ id: 't1', name: 'T1', roles: ['admin'], groups: [] }]);
      expect(membership.tenants[0]).toEqual({ tenant: { id: 't1', name: 'T1' }, roles: ['admin'], groups: [] });
    });

    test('several tenants keep the claim order', () => {
      const raw: TenantClaim[] = [
        { id: 'b', name: 'B', roles: ['member'], groups: [] },
        { id: 'a', name: 'A', roles: ['owner'], groups: [] },
        { id: 'c', name: 'C', roles: [], groups: [] },
      ];
      expect(parseMembership(raw).tenants.map((t) => t.tenant.id)).toEqual(['b', 'a', 'c']);
    });

    test('null or missing roles and groups read as empty lists', () => {
      const raw = [
        { id: 't1', name: 'T1', roles: null, groups: null },
        { id: 't2', name: 'T2', groups: [{ id: 'g', name: 'G', roles: null }] },
      ] as unknown as TenantClaim[];
      expect(parseMembership(raw).tenants).toEqual([
        { tenant: { id: 't1', name: 'T1' }, roles: [], groups: [] },
        { tenant: { id: 't2', name: 'T2' }, roles: [], groups: [{ group: { id: 'g', name: 'G' }, roles: [] }] },
      ]);
    });
  });

  describe('session membership', () => {
    const base = { aud: [], exp: 0, iat: 0, iss: '', sub: 'u' };
    const withTenants = (id: string): Token => ({
      ...base,
      membership: parseMembership([{ id, name: id, roles: [], groups: [] }]),
    });
    const without: Token = { ...base };

    test('the ID token wins over the access token', () => {
      const id_token = withTenants('from-id');
      expect(sessionMembership({ id_token, access_token: withTenants('from-access') })).toBe(id_token.membership);
    });

    test("the access token's when the ID token has none", () => {
      const access_token = withTenants('from-access');
      expect(sessionMembership({ id_token: without, access_token })).toBe(access_token.membership);
      expect(sessionMembership({ access_token })).toBe(access_token.membership);
    });

    test('undefined when neither token carries it, or without tokens', () => {
      expect(sessionMembership({ id_token: without, access_token: without })).toBeUndefined();
      expect(sessionMembership({})).toBeUndefined();
      expect(sessionMembership(undefined)).toBeUndefined();
    });
  });
});
