// lib/services/tenant-user-membership.ts

import type { PassflowGroup, PassflowRole, PassflowTenantResponse, PassflowUserWithRoles } from '../api/model';

/**
 * Flat user representation
 */
export interface User {
  id: string;
  /** Display name: preferred username, else given and family name, else nickname, else username. */
  name: string | null;
  email: string | null;
  phone: string | null;
}

/**
 * Flat group representation
 */
export interface Group {
  id: string;
  name: string;
  default: boolean;
  updated_at: string;
  created_at: string;
}

/**
 * Flat role representation
 */
export interface Role {
  id: string;
  tenant_id: string;
  name: string;
}

/**
 * Maps a user to a group with specific roles
 */
export interface Membership {
  userId: string;
  groupId: string;
  roleIds: string[];
}

/**
 * Full tenant view with lookup maps
 */
export interface TenantData {
  tenant_id: string;
  tenant_name: string;
  users: User[];
  groups: Group[];
  roles: Role[];
  memberships: Membership[];
  usersById: Map<string, User>;
  groupsById: Map<string, Group>;
  rolesById: Map<string, Role>;
}

function toUser(member: PassflowUserWithRoles): User {
  return {
    id: member.id,
    name: displayName(member),
    email: member.email || null,
    phone: member.phone || null,
  };
}

function displayName(member: PassflowUserWithRoles): string | null {
  const fullName = [member.given_name, member.family_name].filter(Boolean).join(' ');
  return member.preferred_username || fullName || member.nickname || member.username || null;
}

/**
 * Utility for transforming raw PassflowTenantResponse
 * into a flattened TenantData model with quick lookup methods.
 */
export class TenantUserMembership {
  private data: TenantData;

  constructor(raw: PassflowTenantResponse) {
    this.data = this.normalize(raw);
  }

  private normalize(raw: PassflowTenantResponse): TenantData {
    const users = new Map<string, User>();
    const groups = new Map<string, Group>();
    const roles = new Map<string, Role>();
    const memberships: Membership[] = [];

    // process groups
    raw.groups?.forEach((g: PassflowGroup) => {
      groups.set(g.id, {
        id: g.id,
        name: g.name,
        default: g.default ?? false,
        updated_at: g.updated_at,
        created_at: g.created_at,
      });
    });

    // process roles
    raw.roles?.forEach((r: PassflowRole) => {
      roles.set(r.id, {
        id: r.id,
        tenant_id: r.tenant_id,
        name: r.name,
      });
    });

    // process users and memberships
    for (const [groupId, members] of Object.entries(raw.users_in_groups ?? {})) {
      for (const member of members ?? []) {
        if (!member?.id) {
          continue;
        }
        if (!users.has(member.id)) {
          users.set(member.id, toUser(member));
        }
        if (groups.has(groupId)) {
          memberships.push({
            userId: member.id,
            groupId,
            roleIds: Object.keys(member.roles ?? {}),
          });
        }
      }
    }

    return {
      tenant_id: raw.tenant_id,
      tenant_name: raw.tenant_name,
      users: Array.from(users.values()),
      groups: Array.from(groups.values()),
      roles: Array.from(roles.values()),
      memberships,
      usersById: users,
      groupsById: groups,
      rolesById: roles,
    };
  }

  /**
   * Returns all users in the specified group.
   */
  getUsersInGroup(groupId: string): User[] {
    return this.data.memberships
      .filter((m) => m.groupId === groupId)
      .map((m) => this.data.usersById.get(m.userId))
      .filter((u): u is User => u !== undefined);
  }

  /**
   * Returns all groups to which the specified user belongs.
   */
  getGroupsForUser(userId: string): Group[] {
    return this.data.memberships
      .filter((m) => m.userId === userId)
      .map((m) => this.data.groupsById.get(m.groupId))
      .filter((g): g is Group => g !== undefined);
  }

  /**
   * Returns all roles that the specified user has in the specified group.
   */
  getUserRolesInGroup(userId: string, groupId: string): Role[] {
    const membership = this.data.memberships.find((m) => m.userId === userId && m.groupId === groupId);
    if (!membership) {
      return [];
    }
    return membership.roleIds.map((roleId) => this.data.rolesById.get(roleId)).filter((r): r is Role => r !== undefined);
  }

  /**
   * Returns the full TenantData object.
   */
  getData(): TenantData {
    return this.data;
  }
}
