import type { TenantClaim, UserMembership } from './membership';

/** The claims the SDK reads from an ID, access or refresh token. */
export type Token = {
  aud: string[];
  exp: number;
  iat: number;
  iss: string;
  /** Access and refresh tokens; an ID token has none. */
  jti?: string;
  sub: string;
  /** Auth session the refresh lineage is anchored to; kept by every rotation of one sign-in. */
  sid?: string;
  /** `access`, `refresh`, `invite`, ...; an ID token has none. */
  type?: string;
  auth_time?: number;
  acr?: string;
  amr?: string[];
  /** The access token's granted scopes, space separated. */
  scope?: string;
  client_id?: string;
  email?: string;
  email_verified?: boolean;
  phone_number?: string;
  phone_number_verified?: boolean;
  given_name?: string;
  family_name?: string;
  preferred_username?: string;
  /** Tenant membership as the server writes it. */
  tenants?: TenantClaim[];
  /**
   * The SSO connection this login came through, in the ID and access token. Absent after any other login.
   * `tenant_id` is the connection's company: absent for a connection of the whole service, or in the
   * token of an OAuth client that was not granted that tenant.
   */
  pf_sso?: { connection_id: string; tenant_id?: string };
  payload?: unknown;
  /** `tenants`, parsed. Never set on an invitation token. */
  membership?: UserMembership;
};

/** An invitation token. It keeps the server's older keyed membership claim. */
export type InvitationToken = Token & {
  email: string;
  inviter_id: string;
  inviter_name: string;
  redirect_url: string;
  tenant_name: string;
  passflow_tm?: Record<
    string,
    {
      tenant_id: string;
      tenant_name: string;
      tenant_roles?: string[];
      root_group_id: string;
      groups: Record<string, string[]>;
      group_names: Record<string, string>;
    }
  >;
};

/**
 * Token types used in the Passflow SDK.
 *
 * Note: Some enum values intentionally differ from keys for API compatibility.
 * The values match what the Passflow API returns in token payloads.
 *
 * @example
 * // access_token key maps to 'access' value (API response format)
 * TokenType.access_token === 'access' // true
 */
export enum TokenType {
  /** ID token - contains user identity claims */
  id_token = 'id_token',
  /** Access token - for API authorization. Maps to 'access' in API responses */
  access_token = 'access',
  /** Refresh token - for obtaining new access tokens. Maps to 'refresh' in API responses */
  refresh_token = 'refresh',
  /** Invitation token - for accepting user invitations */
  invite_token = 'invite',
  /** Password reset token - for password reset flows */
  reset_token = 'reset',
  /** Web cookie token - for web-based session management */
  web_cookie = 'web-cookie',
  /** Management token - for administrative operations */
  management = 'management',
  /** Sign-in token - for authentication flows */
  signin = 'signin',
  /** Actor token - for impersonation and delegated access */
  actor = 'actor',
  /** Two-factor authentication challenge token - for 2FA flows */
  two_factor = '2fa',
}
