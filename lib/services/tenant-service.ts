import axios from 'axios';
import {
  type BankLockHoldable,
  PassflowAuthorizationResponse,
  PassflowGroupResponse,
  PassflowInvitationsResponse,
  PassflowRoleResponse,
  PassflowStatusResponse,
  PassflowTenantResponse,
  PassflowUserTenantMembershipResponse,
  TenantAPI,
} from '../api';
import { parseToken, Token } from '../token';
import { getDefaultLogger, Logger } from './logger';
import { TenantUserMembership } from './tenant-user-membership';

const TENANT_SCOPE_WARNING =
  "[passflow] The session was not granted tenant membership: the access token's scope has no 'openid' or no tenant scope. Add 'openid' and 'tenant:all' to your scopes (for example PassflowProvider `scopes`) and sign in again. A token refresh keeps the sign-in's scopes, so refreshing does not fix this.";

/** A scope that releases the `tenants` claim: `tenant:all` or `tenant:<id>`. */
const isTenantScope = (scope: string): boolean => scope.startsWith('tenant:') && scope.length > 'tenant:'.length;

/**
 * Service for managing tenants
 */
export class TenantService {
  private logger: Logger;
  // Set once the warning has fired, so each instance warns at most once.
  private tenantScopeWarned = false;

  /**
   * @param readStoredAccessToken Returns the stored access token. Without it the service never
   * warns about a session not granted tenant membership.
   */
  constructor(
    private tenantApi: TenantAPI,
    private scopes: string[],
    logger?: Logger,
    private readStoredAccessToken?: () => string | undefined,
  ) {
    this.logger = logger || getDefaultLogger();
  }

  /**
   * Warns once when the stored access token carries no `tenants` claim and its granted `scope`
   * lacks `openid` or every tenant scope, so no token can carry tenant membership. Never throws: a
   * missing or unparseable token is ignored. A user with no tenant and the right scopes is not
   * warned.
   */
  private warnIfNoTenantMembership(): void {
    if (this.tenantScopeWarned) return;
    const token = this.readStoredAccessToken?.();
    if (!token) return;
    let claims: Token;
    try {
      claims = parseToken(token);
    } catch {
      return;
    }
    // An app whose access-token claim list names `tenants` carries membership without any scope.
    if (claims.tenants !== undefined) return;
    const granted = typeof claims.scope === 'string' ? claims.scope.split(' ') : [];
    if (granted.includes('openid') && granted.some(isTenantScope)) return;
    this.tenantScopeWarned = true;
    this.logger.warn(TENANT_SCOPE_WARNING);
  }

  /**
   * Handle Passflow API errors
   * @param error The error object
   * @param context Context information for logging
   * @throws Formatted error with Passflow API error details
   */
  private handlePassflowError(error: unknown, context: string): never {
    // Check if it's an Axios error with a response
    if (axios.isAxiosError(error) && error.response?.data) {
      const responseData = error.response.data;

      // Check if it's a Passflow API error format
      if (
        typeof responseData === 'object' &&
        responseData !== null &&
        'error' in responseData &&
        typeof responseData.error === 'object' &&
        responseData.error !== null
      ) {
        const passflowError = responseData.error as {
          id: string;
          message: string;
          status: number;
          location: string;
          time: string;
        };

        // Log the formatted error
        this.logger.error(`${context}: ${passflowError.id} - ${passflowError.message} (Status: ${passflowError.status})`);

        // Throw a new error with the formatted message
        throw new Error(`Passflow API Error: ${passflowError.id} - ${passflowError.message} (Status: ${passflowError.status})`);
      }
    }

    // If it's not a Passflow API error, log and rethrow
    this.logger.error(`${context}:`, error);
    if (error instanceof Error) {
      throw error;
    }
    throw new Error(String(error));
  }

  /**
   * Join a tenant invitation
   * @param token The invitation token
   * @param scopes Optional scopes to request
   * @param codeChallenge PKCE code challenge, sent only when given
   * @returns Promise with invite response
   */
  async joinInvitation(token: string, scopes?: string[], codeChallenge?: string): Promise<PassflowAuthorizationResponse> {
    try {
      const sscopes = scopes ?? this.scopes;
      return codeChallenge
        ? await this.tenantApi.joinInvitation(token, sscopes, codeChallenge)
        : await this.tenantApi.joinInvitation(token, sscopes);
    } catch (error) {
      this.handlePassflowError(error, 'Join invitation failed');
    }
  }

  /**
   * Create a new tenant
   * @param name The name of the tenant
   * @returns Promise with tenant response
   */
  async createTenant(name: string): Promise<PassflowTenantResponse> {
    this.warnIfNoTenantMembership();
    try {
      return await this.tenantApi.createTenant(name);
    } catch (error) {
      this.handlePassflowError(error, 'Tenant creation failed');
    }
  }

  // 1. Tenant Management

  /**
   * Get tenant details
   * @param tenantId Tenant ID
   * @returns Promise with tenant response
   */
  /**
   * Get tenant details
   * @param tenantId Tenant ID
   * @returns Promise with tenant response
   */
  async getTenantDetails(tenantId: string): Promise<PassflowTenantResponse> {
    this.warnIfNoTenantMembership();
    try {
      const response = await this.tenantApi.getTenantDetails(tenantId);
      return response;
    } catch (error) {
      this.handlePassflowError(error, `Get tenant details failed for tenant ID ${tenantId}`);
    }
  }

  /**
   * Get tenant details and transform into TenantUserMembership
   * @param tenantId Tenant ID
   * @returns Promise with TenantUserMembership instance
   */
  async getTenantUserMembership(tenantId: string): Promise<TenantUserMembership> {
    this.warnIfNoTenantMembership();
    try {
      const response = await this.tenantApi.getTenantDetails(tenantId);
      return new TenantUserMembership(response);
    } catch (error) {
      this.handlePassflowError(error, `Get tenant user membership failed for tenant ID ${tenantId}`);
    }
  }

  /**
   * Update tenant name
   * @param tenantId Tenant ID
   * @param name New tenant name
   * @returns Promise with status response
   */
  async updateTenant(tenantId: string, name: string): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.updateTenant(tenantId, name);
    } catch (error) {
      this.handlePassflowError(error, `Update tenant failed for tenant ID ${tenantId}`);
    }
  }

  /**
   * Delete a tenant
   * @param tenantId Tenant ID
   * @returns Promise with status response
   */
  async deleteTenant(tenantId: string): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.deleteTenant(tenantId);
    } catch (error) {
      this.handlePassflowError(error, `Delete tenant failed for tenant ID ${tenantId}`);
    }
  }

  /**
   * Get user's tenant memberships
   * @returns Promise with user tenant membership response
   */
  async getUserTenantMembership(): Promise<PassflowUserTenantMembershipResponse> {
    this.warnIfNoTenantMembership();
    try {
      return await this.tenantApi.getUserTenantMembership();
    } catch (error) {
      this.handlePassflowError(error, 'Get user tenant memberships failed');
    }
  }

  // 2. Group Management

  /**
   * Create a group in a tenant
   * @param tenantId Tenant ID
   * @param name Group name
   * @returns Promise with group response
   */
  async createGroup(tenantId: string, name: string): Promise<BankLockHoldable<PassflowGroupResponse>> {
    try {
      return await this.tenantApi.createGroup(tenantId, name);
    } catch (error) {
      this.handlePassflowError(error, `Group creation failed for tenant ID ${tenantId}`);
    }
  }

  /**
   * Get group information
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @returns Promise with group response
   */
  async getGroupInfo(tenantId: string, groupId: string): Promise<PassflowGroupResponse> {
    try {
      return await this.tenantApi.getGroupInfo(tenantId, groupId);
    } catch (error) {
      this.handlePassflowError(error, `Get group info failed for tenant ID ${tenantId}, group ID ${groupId}`);
    }
  }

  /**
   * Update a group
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @param name New group name
   * @returns Promise with group response
   */
  async updateGroup(tenantId: string, groupId: string, name: string): Promise<BankLockHoldable<PassflowGroupResponse>> {
    try {
      return await this.tenantApi.updateGroup(tenantId, groupId, name);
    } catch (error) {
      this.handlePassflowError(error, `Update group failed for tenant ID ${tenantId}, group ID ${groupId}`);
    }
  }

  /**
   * Delete a group
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @returns Promise with status response
   */
  async deleteGroup(tenantId: string, groupId: string): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.deleteGroup(tenantId, groupId);
    } catch (error) {
      this.handlePassflowError(error, `Delete group failed for tenant ID ${tenantId}, group ID ${groupId}`);
    }
  }

  /**
   * Add a user to a group
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @param userId User ID
   * @param role Role to assign
   * @returns Promise with status response
   */
  async addUserToGroup(
    tenantId: string,
    groupId: string,
    userId: string,
    role: string,
  ): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.addUserToGroup(tenantId, groupId, userId, role);
    } catch (error) {
      this.handlePassflowError(
        error,
        `Add user to group failed for tenant ID ${tenantId}, group ID ${groupId}, user ID ${userId}`,
      );
    }
  }

  /**
   * Remove user roles from a group
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @param userId User ID
   * @param roles Roles to remove
   * @returns Promise with status response
   */
  async removeUserRolesFromGroup(
    tenantId: string,
    groupId: string,
    userId: string,
    roles: string[],
  ): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.removeUserRolesFromGroup(tenantId, groupId, userId, roles);
    } catch (error) {
      this.handlePassflowError(
        error,
        `Remove user roles from group failed for tenant ID ${tenantId}, group ID ${groupId}, user ID ${userId}`,
      );
    }
  }

  /**
   * Change user roles in a group
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @param userId User ID
   * @param roles New roles to assign
   * @returns Promise with status response
   */
  async changeUserRoles(
    tenantId: string,
    groupId: string,
    userId: string,
    roles: string[],
  ): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.changeUserRoles(tenantId, groupId, userId, roles);
    } catch (error) {
      this.handlePassflowError(
        error,
        `Change user roles failed for tenant ID ${tenantId}, group ID ${groupId}, user ID ${userId}`,
      );
    }
  }

  /**
   * Delete a user from a group
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @param userId User ID
   * @returns Promise with status response
   */
  async deleteUserFromGroup(
    tenantId: string,
    groupId: string,
    userId: string,
  ): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.deleteUserFromGroup(tenantId, groupId, userId);
    } catch (error) {
      this.handlePassflowError(
        error,
        `Delete user from group failed for tenant ID ${tenantId}, group ID ${groupId}, user ID ${userId}`,
      );
    }
  }

  // 3. Role Management

  /**
   * Get roles for a tenant
   * @param tenantId Tenant ID
   * @returns Promise with array of role responses
   */
  async getRolesForTenant(tenantId: string): Promise<PassflowRoleResponse[]> {
    try {
      return await this.tenantApi.getRolesForTenant(tenantId);
    } catch (error) {
      this.handlePassflowError(error, `Get roles for tenant failed for tenant ID ${tenantId}`);
    }
  }

  /**
   * Create a role for a tenant
   * @param tenantId Tenant ID
   * @param name Role name
   * @returns Promise with role response
   */
  async createRoleForTenant(tenantId: string, name: string): Promise<BankLockHoldable<PassflowRoleResponse>> {
    try {
      return await this.tenantApi.createRoleForTenant(tenantId, name);
    } catch (error) {
      this.handlePassflowError(error, `Create role for tenant failed for tenant ID ${tenantId}`);
    }
  }

  /**
   * Update a role
   * @param tenantId Tenant ID
   * @param roleId Role ID
   * @param name New role name
   * @returns Promise with role response
   */
  async updateRole(tenantId: string, roleId: string, name: string): Promise<BankLockHoldable<PassflowRoleResponse>> {
    try {
      return await this.tenantApi.updateRole(tenantId, roleId, name);
    } catch (error) {
      this.handlePassflowError(error, `Update role failed for tenant ID ${tenantId}, role ID ${roleId}`);
    }
  }

  /**
   * Delete a role
   * @param tenantId Tenant ID
   * @param roleId Role ID
   * @returns Promise with status response
   */
  async deleteRole(tenantId: string, roleId: string): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.deleteRole(tenantId, roleId);
    } catch (error) {
      this.handlePassflowError(error, `Delete role failed for tenant ID ${tenantId}, role ID ${roleId}`);
    }
  }

  // 4. User Management in Tenants

  /**
   * Delete a user from a tenant
   * @param tenantId Tenant ID
   * @param userId User ID
   * @returns Promise with status response
   */
  async deleteUserFromTenant(tenantId: string, userId: string): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.deleteUserFromTenant(tenantId, userId);
    } catch (error) {
      this.handlePassflowError(error, `Delete user from tenant failed for tenant ID ${tenantId}, user ID ${userId}`);
    }
  }

  // 5. Invitation Management

  /**
   * Get invitations to a group
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @param limit Maximum number of invitations to return
   * @param skip Number of invitations to skip
   * @returns Promise with invitations response
   */
  async getGroupInvitations(
    tenantId: string,
    groupId: string,
    limit: number,
    skip: number,
  ): Promise<PassflowInvitationsResponse> {
    try {
      return await this.tenantApi.getGroupInvitations(tenantId, groupId, limit, skip);
    } catch (error) {
      this.handlePassflowError(error, `Get group invitations failed for tenant ID ${tenantId}, group ID ${groupId}`);
    }
  }

  /**
   * Get invitations to a tenant
   * @param tenantId Tenant ID
   * @param limit Maximum number of invitations to return
   * @param skip Number of invitations to skip
   * @returns Promise with invitations response
   */
  async getTenantInvitations(tenantId: string, limit: number, skip: number): Promise<PassflowInvitationsResponse> {
    try {
      return await this.tenantApi.getTenantInvitations(tenantId, limit, skip);
    } catch (error) {
      this.handlePassflowError(error, `Get tenant invitations failed for tenant ID ${tenantId}`);
    }
  }

  /**
   * Invalidate an invitation by ID
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @param inviteId Invitation ID
   * @returns Promise with status response, or the held bank-lock request
   */
  async invalidateInviteById(
    tenantId: string,
    groupId: string,
    inviteId: string,
  ): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.invalidateInviteById(tenantId, groupId, inviteId);
    } catch (error) {
      this.handlePassflowError(
        error,
        `Invalidate invite by ID failed for tenant ID ${tenantId}, group ID ${groupId}, invite ID ${inviteId}`,
      );
    }
  }

  /**
   * Invalidate an invitation by email
   * @param tenantId Tenant ID
   * @param groupId Group ID
   * @param email Email address
   * @returns Promise with status response, or the held bank-lock request
   */
  async invalidateInviteByEmail(
    tenantId: string,
    groupId: string,
    email: string,
  ): Promise<BankLockHoldable<PassflowStatusResponse>> {
    try {
      return await this.tenantApi.invalidateInviteByEmail(tenantId, groupId, email);
    } catch (error) {
      this.handlePassflowError(
        error,
        `Invalidate invite by email failed for tenant ID ${tenantId}, group ID ${groupId}, email ${email}`,
      );
    }
  }
}
