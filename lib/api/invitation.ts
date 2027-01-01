import { DeviceService } from '../device';
import { StorageManager } from '../storage';

import { AxiosClient } from './axios-client';
import type { BankLockHoldable } from './bank-lock';
import { type PassflowConfig, PassflowEndpointPaths, type PassflowSuccessResponse, pathWithParams } from './model';

export interface RequestInviteLinkPayload {
  /** Only an account with this email can join. */
  email?: string;
  /**
   * Where Passflow emails an open invitation: anyone who has the link can join, once. Not with `email`, which
   * invites one person. Needs Passflow server v0.215.0 or later.
   */
  destination_email?: string;
  tenant?: string;
  group?: string;
  role?: string;
  callback?: string;
  /** Default of `passflow.requestInviteLink`: true with an `email` or a `destination_email`, false without. */
  send_to_email?: boolean;
  data?: Record<string, unknown>;
}

/** The usual answer of an invitation delete: the server sends `{"status":"ok"}`. */
export type InvitationDeleteResponse = {
  status: 'ok';
  /** @deprecated The server never sends it; read `status`. */
  result?: 'ok';
};

export interface InviteLinkResponse {
  link: string;
  token?: string;
}

/** The answer of `requestInviteLink`. Every field can be missing. */
export interface RequestInviteLinkResponse {
  /** The invitation's id. Present from Passflow server v0.213.0. */
  id?: string;
  /** Present when Passflow does not send the email. When it does, use `getInvitationLink(id)`. */
  link?: string;
  /** Present when Passflow does not send the email. */
  token?: string;
}

export interface Invitation {
  id: string;
  archived?: boolean;
  app_id: string;
  inviter_id: string;
  inviter_name: string;
  token: string;
  email?: string;
  /** Where Passflow emailed an open invitation, "" when nowhere. Absent before Passflow server v0.215.0. */
  destination_email?: string;
  role?: string;
  tenant?: string;
  tenant_name?: string;
  group?: string;
  created_by?: string;
  created_at: string;
  expires_at: string;
  callback?: string;
  data?: Record<string, unknown>;
}

// Internal API response type
interface InvitationsAPIResponse {
  invites: Invitation[];
  next_page_skip?: string;
}

// Public interface for external use
export interface InvitationsPaginatedList {
  invites: Invitation[];
  nextPageSkip?: string;
}

export class InvitationAPI {
  protected axiosClient: AxiosClient;

  constructor(config: PassflowConfig, storageManager?: StorageManager, deviceService?: DeviceService) {
    this.axiosClient = new AxiosClient(config, storageManager, deviceService);
  }

  setAppId(appId: string): void {
    this.axiosClient.setAppId(appId);
  }

  /**
   * Requests an invitation link that can be used to invite users
   * @param payload Request invitation payload
   * @returns Promise with the invitation's id, if the server answers it, and its link and token when Passflow does not send the email
   */
  requestInviteLink(payload: RequestInviteLinkPayload): Promise<BankLockHoldable<RequestInviteLinkResponse>> {
    return this.axiosClient.post<RequestInviteLinkResponse, RequestInviteLinkPayload>(
      PassflowEndpointPaths.requestInvitation,
      payload,
    );
  }

  /**
   * Gets a list of active invitations
   * @param options Optional parameters for filtering and pagination
   * @returns Promise with paginated list of invitations
   */
  getInvitations(options: {
    tenantID: string;
    groupID?: string;
    skip?: number | string;
    limit?: number | string;
  }): Promise<InvitationsPaginatedList> {
    const params: Record<string, string> = {};

    if (options.groupID) params.group_id = options.groupID.toString();
    if (options.skip !== undefined) params.skip = options.skip.toString();
    if (options.limit !== undefined) params.limit = options.limit.toString();

    const path = pathWithParams(PassflowEndpointPaths.invitationsPath, {
      tenantID: options.tenantID,
    });

    return this.axiosClient.get<InvitationsAPIResponse>(path, { params }).then((response) => ({
      invites: response.invites,
      nextPageSkip: response.next_page_skip,
    }));
  }

  /**
   * Deletes an invitation by token
   * @param invitationID The invitation ID to delete
   * @returns Promise with success response
   */
  deleteInvitation(invitationID: string): Promise<BankLockHoldable<InvitationDeleteResponse>> {
    const path = pathWithParams(PassflowEndpointPaths.invitationDelete, {
      invitationID,
    });
    return this.axiosClient.delete<BankLockHoldable<InvitationDeleteResponse>>(path);
  }

  /**
   * Resend an invitation by token
   * @param invitationID The invitation ID to resend
   * @returns Promise with success response
   */
  resendInvitation(invitationID: string): Promise<PassflowSuccessResponse> {
    const path = pathWithParams(PassflowEndpointPaths.invitationResend, {
      invitationID,
    });
    return this.axiosClient.post<PassflowSuccessResponse, unknown>(path, {});
  }

  /**
   * Get a link to an invitation by id
   * @param invitationID The invitation ID to get link
   * @returns Promise with the link
   */
  getInvitationLink(invitationID: string): Promise<InviteLinkResponse> {
    const path = pathWithParams(PassflowEndpointPaths.invitationGetLink, {
      invitationID,
    });
    return this.axiosClient.get<InviteLinkResponse>(path);
  }
}
