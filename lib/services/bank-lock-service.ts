import type {
  BankLockAPI,
  BankLockKey,
  BankLockRequest,
  BankLockRequestList,
  BankLockRequestListQuery,
  BankLockSignStart,
} from '../api';
import type { PlatformAdapter } from '../platform';
import { webAdapter } from '../platform';

/**
 * A tenant's bank lock for the signed-in user: the held requests, their security-key signatures,
 * cancels and vetoes, and the user's own bank-lock keys.
 *
 * The security-key ceremonies pass the server's `public_key` options to the authenticator exactly as
 * received, and never recompute `payload_hash`: the server binds it into the challenge.
 */
export class BankLockService {
  constructor(
    private api: BankLockAPI,
    private platform: PlatformAdapter = webAdapter,
  ) {}

  /** One page of the tenant's requests. Follow `next_cursor` for the next page; a page may be empty. */
  listRequests(tenantId: string, query?: BankLockRequestListQuery): Promise<BankLockRequestList> {
    return this.api.listRequests(tenantId, query);
  }

  /** One request of the tenant. */
  getRequest(tenantId: string, requestId: string): Promise<BankLockRequest> {
    return this.api.getRequest(tenantId, requestId);
  }

  /** Cancels a request; answers the updated request. */
  cancelRequest(tenantId: string, requestId: string): Promise<BankLockRequest> {
    return this.api.cancelRequest(tenantId, requestId);
  }

  /** Starts a signature. Show the answer's `payload_hash` before the key is touched, then call `finishSign`. */
  startSign(tenantId: string, requestId: string): Promise<BankLockSignStart> {
    return this.api.signStart(tenantId, requestId);
  }

  /** Has the security key sign `start.public_key` as given, then sends the signature; answers the updated request. */
  async finishSign(tenantId: string, requestId: string, start: BankLockSignStart): Promise<BankLockRequest> {
    if (!this.platform.passkeys) throw new Error('Passkeys are not supported on this platform');
    const credential = await this.platform.passkeys.startAuthentication(start.public_key);
    if (!credential) throw new Error('Security key signature was not completed');
    return this.api.signComplete(tenantId, requestId, credential);
  }

  /** `startSign` then `finishSign`, for a page that already shows the request's `payload_hash`. */
  async sign(tenantId: string, requestId: string): Promise<BankLockRequest> {
    if (!this.platform.passkeys) throw new Error('Passkeys are not supported on this platform');
    const start = await this.startSign(tenantId, requestId);
    return this.finishSign(tenantId, requestId, start);
  }

  /**
   * Vetoes a request in its wait; answers the updated request. Below level 2 it rejects with
   * `PassflowBankLockStepUpRequiredError`.
   */
  veto(tenantId: string, requestId: string): Promise<BankLockRequest> {
    return this.api.veto(tenantId, requestId);
  }

  /** The user's own bank-lock keys. */
  async listKeys(): Promise<BankLockKey[]> {
    const response = await this.api.listKeys();
    return response.keys;
  }

  /**
   * Registers a new bank-lock security key with the server's `public_key` options as given; answers
   * the new key. Without a level-2 sign-in in the last 10 minutes it rejects with
   * `PassflowBankLockStepUpRequiredError`.
   */
  async addKey(name?: string): Promise<BankLockKey> {
    if (!this.platform.passkeys) throw new Error('Passkeys are not supported on this platform');
    const start = await this.api.addKeyStart(name);
    const credential = await this.platform.passkeys.startRegistration(start.public_key);
    if (!credential) throw new Error('Security key registration was not completed');
    return this.api.addKeyComplete(credential, name);
  }

  /** Deletes one of the user's bank-lock keys. */
  deleteKey(keyId: string): Promise<void> {
    return this.api.deleteKey(keyId);
  }
}
