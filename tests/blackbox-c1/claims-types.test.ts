import { expectTypeOf, test } from 'vitest';
import type { M2MTokenClaims } from '../../lib/m2m';
import type { InvitationToken, Token } from '../../lib/token';
import type { GroupMembership, TenantClaim, TenantMembership, UserMembership } from '../../lib/token/membership';

test('REQ-3 (R3): Token exposes canonical claims and reserves passflow_tm for invitations', () => {
  type Canonical = {
    given_name?: string;
    family_name?: string;
    preferred_username?: string;
    email_verified?: boolean;
    phone_number?: string;
    phone_number_verified?: boolean;
    scope?: string;
    client_id?: string;
    acr?: string;
    amr?: string[];
    auth_time?: number;
    tenants?: TenantClaim[];
    pf_sso?: { connection_id: string; tenant_id?: string };
  };

  expectTypeOf<Pick<Token, keyof Canonical>>().toEqualTypeOf<Canonical>();
  expectTypeOf<Extract<keyof Token, 'phonenumber' | 'passflow_tm' | 'scopes'>>().toBeNever();
  expectTypeOf<InvitationToken['passflow_tm']>().toEqualTypeOf<
    | Record<
        string,
        {
          tenant_id: string;
          tenant_name: string;
          tenant_roles?: string[];
          root_group_id: string;
          groups: Record<string, string[]>;
          group_names: Record<string, string>;
        }
      >
    | undefined
  >();
});

test('REQ-4 (R4): the public membership types describe a flat claim and nested membership', () => {
  expectTypeOf<TenantClaim>().toEqualTypeOf<{
    id: string;
    name: string;
    roles: string[];
    groups: { id: string; name: string; roles: string[] }[];
  }>();
  expectTypeOf<UserMembership>().toEqualTypeOf<{ raw: TenantClaim[]; tenants: TenantMembership[] }>();
  expectTypeOf<TenantMembership>().toEqualTypeOf<{
    tenant: { id: string; name: string };
    roles: string[];
    groups: GroupMembership[];
  }>();
  expectTypeOf<GroupMembership>().toEqualTypeOf<{ group: { id: string; name: string }; roles: string[] }>();
});

test('REQ-9 (R9): M2M exposes optional singular scope and no legacy scope array', () => {
  expectTypeOf<Pick<M2MTokenClaims, 'scope'>>().toEqualTypeOf<{ scope?: string }>();
  expectTypeOf<Extract<keyof M2MTokenClaims, 'scopes' | 'token_type'>>().toBeNever();
});
