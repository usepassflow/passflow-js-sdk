import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/browser';

import { DeviceService } from '../device';
import { StorageManager } from '../storage';

import { AxiosClient } from './axios-client';
import { PassflowConfig, PassflowEndpointPaths, pathWithParams } from './model';

/** Where a bank-lock request is in its life. */
export type BankLockState =
  | 'created'
  | 'signing'
  | 'waiting'
  | 'executing'
  | 'executed'
  | 'vetoed'
  | 'cancelled'
  | 'expired'
  | 'failed';

/** The surface a held command came in through. */
export type BankLockEntry = 'app' | 'management' | 'admin' | (string & {});

/** Who acted: a signed-in user, or one of the operator surfaces. */
export type BankLockActorKind = 'user' | 'admin_panel' | 'management' | 'emergency';

/** The held command's action id; kept open so an action a newer server adds still types. */
export type BankLockAction =
  | 'tenant.update'
  | 'tenant.delete'
  | 'tenant.member.remove'
  | 'role.create'
  | 'role.update'
  | 'role.delete'
  | 'group.create'
  | 'group.update'
  | 'group.delete'
  | 'group.member.add'
  | 'group.member.change_role'
  | 'group.member.remove_roles'
  | 'group.member.remove'
  | 'invite.archive'
  | 'bank_lock.settings'
  | 'approver.change'
  | (string & {});

/** A request's requester or canceller. `user_id` and `email` are present only for kind `'user'`. */
export type BankLockActor = {
  kind: BankLockActorKind;
  user_id?: string;
  email?: string;
};

/** What approvers sign, with keys as the server stores them. */
export type BankLockPayload = {
  /** The command's arguments as canonical JSON. Show them; never re-serialise them. */
  args: unknown;
  entry: string;
  kind: string;
  requested_by: {
    app_id: string;
    key_id: string;
    kind: BankLockActorKind;
    login_id: string;
    user_id: string;
  };
  tenant_id: string;
  version: number;
};

/** One approver's security-key signature of the request. */
export type BankLockSignature = {
  user_id: string;
  email: string;
  credential_id: string;
  aaguid: string;
  signed_at: string;
};

/** One email the request sent, and whether it went out. */
export type BankLockNotice = {
  user_id: string;
  as: 'veto' | 'approver' | 'requester' | 'emergency';
  sent: boolean;
  error: '' | 'no_verified_email' | 'send_failed';
};

/** One veto cast on the request. */
export type BankLockVeto = {
  user_id: string;
  at: string;
};

/** Who cancelled the request, when, and in which role. */
export type BankLockCancel = {
  by: BankLockActor;
  at: string;
  as: 'requester' | 'approver' | 'emergency';
};

/** Why a finished request ended the way it did; empty when there is nothing to add. */
export type BankLockResultReason =
  | ''
  | 'partial'
  | 'interrupted'
  | 'reclassified'
  | 'requester_gone'
  | 'approver_gone'
  | 'payload_mismatch'
  | 'unknown_command'
  | 'notices_failed'
  | 'veto_unreachable';

/** How the held command ran: its HTTP status, error id and reason. */
export type BankLockResult = {
  status: number;
  error: string;
  reason: BankLockResultReason;
};

/** What the signed-in user may do with the request. */
export type BankLockViewer = {
  can_sign: boolean;
  signed: boolean;
  can_cancel: boolean;
  can_veto: boolean;
  vetoed: boolean;
};

/** A held command waiting for approvers' signatures, its veto window, or already finished. Times are RFC 3339. */
export type BankLockRequest = {
  id: string;
  tenant_id: string;
  action: BankLockAction;
  kind: string;
  entry: BankLockEntry;
  state: BankLockState;
  requested_by: BankLockActor;
  created_at: string;
  expires_at: string | null;
  payload: BankLockPayload;
  /** Lowercase hex SHA-256 of the canonical payload. Show it; never recompute it. */
  payload_hash: string;
  signatures: BankLockSignature[];
  wait_seconds: number;
  execute_at: string | null;
  notices: BankLockNotice[];
  veto_user_ids: string[];
  veto_threshold: number;
  veto_eligible: number | null;
  vetoes: BankLockVeto[];
  cancelled: BankLockCancel | null;
  result: BankLockResult | null;
  finished_at: string | null;
  approval_url: string;
  /** What the signed-in user may do; present on every app route. */
  viewer?: BankLockViewer;
};

/** A tenant write the bank lock held (202): nothing changed yet; approvers sign the request. */
export type BankLockHeld = {
  bank_lock_request: BankLockRequest;
};

/**
 * What a lockable tenant write answers: its usual answer, or, on a tenant whose bank lock holds the
 * action, `bank_lock_request` and none of the usual fields. Check `isBankLockHeld(answer)` first.
 */
export type BankLockHoldable<T> = T & { bank_lock_request?: BankLockRequest };

/** Whether a tenant write's answer is a held bank-lock request rather than its usual answer. */
export function isBankLockHeld(answer: unknown): answer is BankLockHeld {
  if (typeof answer !== 'object' || answer === null) return false;
  const request = (answer as { bank_lock_request?: unknown }).bank_lock_request;
  return typeof request === 'object' && request !== null;
}

/** Filters of a request list. Only the keys given are sent; without `open` the server lists open requests. */
export type BankLockRequestListQuery = {
  open?: boolean;
  limit?: number;
  cursor?: string;
};

/** One page of requests. A page may be empty while `next_cursor` is not null. */
export type BankLockRequestList = {
  requests: BankLockRequest[];
  next_cursor: string | null;
};

/** The sign start's answer: `public_key` is the request options object itself, for the security key. */
export type BankLockSignStart = {
  public_key: PublicKeyCredentialRequestOptionsJSON;
  nonce: string;
  /** The hash the key signs, equal to the request's `payload_hash`. Show it before the key is touched. */
  payload_hash: string;
};

/** One of the user's own bank-lock security keys. */
export type BankLockKey = {
  id: string;
  name: string;
  aaguid: string;
  description: string;
  usable: boolean;
  created_at: string;
  last_used_at: string | null;
};

/** The answer of the key list. */
export type BankLockKeyList = {
  keys: BankLockKey[];
};

/** The key add start's answer: `public_key` is the creation options object itself. */
export type BankLockKeyStart = {
  public_key: PublicKeyCredentialCreationOptionsJSON;
};

const requestPath = (template: PassflowEndpointPaths, tenantId: string, requestId: string): string =>
  pathWithParams(template, {
    tenantID: encodeURIComponent(tenantId),
    requestID: encodeURIComponent(requestId),
  });

/** The app API's bank-lock routes, one method per route, authenticated with the user's access token. */
export class BankLockAPI {
  protected axiosClient: AxiosClient;

  constructor(config: PassflowConfig, storageManager?: StorageManager, deviceService?: DeviceService) {
    this.axiosClient = new AxiosClient(config, storageManager, deviceService);
  }

  setAppId(appId: string): void {
    this.axiosClient.setAppId(appId);
  }

  /** GET /user/bank-lock/tenants/{tenantId}/requests, with only the query keys given. */
  listRequests(tenantId: string, query?: BankLockRequestListQuery): Promise<BankLockRequestList> {
    const params = Object.fromEntries(Object.entries(query ?? {}).filter(([, value]) => value !== undefined));
    return this.axiosClient.get<BankLockRequestList>(
      pathWithParams(PassflowEndpointPaths.bankLockRequests, { tenantID: encodeURIComponent(tenantId) }),
      Object.keys(params).length > 0 ? { params } : undefined,
    );
  }

  /** GET /user/bank-lock/tenants/{tenantId}/requests/{requestId} */
  getRequest(tenantId: string, requestId: string): Promise<BankLockRequest> {
    return this.axiosClient.get<BankLockRequest>(requestPath(PassflowEndpointPaths.bankLockRequest, tenantId, requestId));
  }

  /** POST …/requests/{requestId}/cancel */
  cancelRequest(tenantId: string, requestId: string): Promise<BankLockRequest> {
    return this.axiosClient.post<BankLockRequest, Record<string, never>>(
      requestPath(PassflowEndpointPaths.bankLockRequestCancel, tenantId, requestId),
      {},
    );
  }

  /** POST …/requests/{requestId}/sign/start */
  signStart(tenantId: string, requestId: string): Promise<BankLockSignStart> {
    return this.axiosClient.post<BankLockSignStart, Record<string, never>>(
      requestPath(PassflowEndpointPaths.bankLockSignStart, tenantId, requestId),
      {},
    );
  }

  /** POST …/requests/{requestId}/sign/complete with the security key's assertion. */
  signComplete(tenantId: string, requestId: string, response: AuthenticationResponseJSON): Promise<BankLockRequest> {
    return this.axiosClient.post<BankLockRequest, { response: AuthenticationResponseJSON }>(
      requestPath(PassflowEndpointPaths.bankLockSignComplete, tenantId, requestId),
      { response },
    );
  }

  /** POST …/requests/{requestId}/veto. Needs a session at level 2. */
  veto(tenantId: string, requestId: string): Promise<BankLockRequest> {
    return this.axiosClient.post<BankLockRequest, Record<string, never>>(
      requestPath(PassflowEndpointPaths.bankLockVeto, tenantId, requestId),
      {},
    );
  }

  /** GET /user/bank-lock/keys */
  listKeys(): Promise<BankLockKeyList> {
    return this.axiosClient.get<BankLockKeyList>(PassflowEndpointPaths.bankLockKeys);
  }

  /** POST /user/bank-lock/keys/add/start, with `{ name }` when a name is given. */
  addKeyStart(name?: string): Promise<BankLockKeyStart> {
    return this.axiosClient.post<BankLockKeyStart, { name?: string }>(
      PassflowEndpointPaths.bankLockKeyAddStart,
      name === undefined ? {} : { name },
    );
  }

  /** POST /user/bank-lock/keys/add/complete with the security key's attestation. Answers 201 with the key. */
  addKeyComplete(response: RegistrationResponseJSON, name?: string): Promise<BankLockKey> {
    return this.axiosClient.post<BankLockKey, { name?: string; response: RegistrationResponseJSON }>(
      PassflowEndpointPaths.bankLockKeyAddComplete,
      name === undefined ? { response } : { name, response },
    );
  }

  /** DELETE /user/bank-lock/keys/{keyId}. Answers 204. */
  async deleteKey(keyId: string): Promise<void> {
    await this.axiosClient.delete<void>(
      pathWithParams(PassflowEndpointPaths.bankLockKey, { keyID: encodeURIComponent(keyId) }),
    );
  }
}
