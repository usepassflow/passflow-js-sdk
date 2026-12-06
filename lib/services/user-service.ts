import {
  AddressChangeProof,
  AddressChangeProofResponse,
  getOSFromDeviceType,
  PassflowProfileUpdate,
  PassflowRevokeOtherSessionsResponse,
  PassflowSessionUser,
  PassflowSuccessResponse,
  PassflowUserPasskey,
  PassflowUserSession,
  TwoFactorCodeMethod,
  UserAPI,
} from '../api';
import type { PlatformAdapter } from '../platform';
import { webAdapter } from '../platform';

/**
 * Service for managing user profile, passkeys, security keys and sessions
 */
export class UserService {
  constructor(
    private userAPI: UserAPI,
    private deviceService: DeviceService,
    private platform: PlatformAdapter = webAdapter,
  ) {}

  /**
   * Get user's registered passkeys
   * @returns Promise with passkeys array
   */
  getUserPasskeys() {
    return this.userAPI.getUserPasskeys();
  }

  /**
   * Rename a user passkey
   * @param name The new name for the passkey
   * @param passkeyId The ID of the passkey to rename
   * @returns Promise with success response
   */
  renameUserPasskey(name: string, passkeyId: string): Promise<PassflowSuccessResponse> {
    return this.userAPI.renameUserPasskey(name, passkeyId);
  }

  /**
   * Delete a user passkey
   * @param passkeyId The ID of the passkey to delete
   * @returns Promise with success response
   */
  deleteUserPasskey(passkeyId: string): Promise<PassflowSuccessResponse> {
    return this.userAPI.deleteUserPasskey(passkeyId);
  }

  /**
   * Add a new passkey for the current user
   * @param options Optional parameters for the passkey
   * @returns Promise that resolves when the passkey is added
   */
  async addUserPasskey({
    relyingPartyId,
    passkeyUsername,
    passkeyDisplayName,
  }: {
    relyingPartyId?: string;
    passkeyUsername?: string;
    passkeyDisplayName?: string;
  } = {}): Promise<void> {
    if (!this.platform.passkeys) throw new Error('Passkeys are not supported on this platform');
    const deviceId = this.deviceService.getDeviceId();
    const os = getOSFromDeviceType(this.platform.getDeviceType());
    const { challenge_id, publicKey } = await this.userAPI.addUserPasskeyStart({
      relyingPartyId: (relyingPartyId || this.platform.getCurrentUrl()?.hostname) ?? '',
      deviceId,
      os,
      passkeyDisplayName,
      passkeyUsername,
    });
    // user handle should be base64 encoded for simplewebauthn lib we are using
    publicKey.user.id = this.platform.btoa(publicKey.user.id);
    const webauthn = await this.platform.passkeys.startRegistration(publicKey);
    if (!webauthn) throw new Error('Passkey registration was not completed');
    return await this.userAPI.addUserPasskeyComplete(webauthn, deviceId, challenge_id);
  }

  /**
   * Get user's registered security keys
   * @returns Promise with security keys array
   */
  getUserSecurityKeys(): Promise<PassflowUserPasskey[]> {
    return this.userAPI.getUserSecurityKeys();
  }

  /**
   * Rename a user security key
   * @param name The new name for the security key
   * @param securityKeyId The ID of the security key to rename
   * @returns Promise with success response
   */
  renameUserSecurityKey(name: string, securityKeyId: string): Promise<PassflowSuccessResponse> {
    return this.userAPI.renameUserSecurityKey(name, securityKeyId);
  }

  /**
   * Delete a user security key
   * @param securityKeyId The ID of the security key to delete
   * @returns Promise with success response
   */
  deleteUserSecurityKey(securityKeyId: string): Promise<PassflowSuccessResponse> {
    return this.userAPI.deleteUserSecurityKey(securityKeyId);
  }

  /**
   * Add a new security key for the current user
   * @param options Optional parameters for the security key
   * @returns Promise that resolves when the security key is added
   */
  async addUserSecurityKey({
    relyingPartyId,
    passkeyUsername,
    passkeyDisplayName,
  }: {
    relyingPartyId?: string;
    passkeyUsername?: string;
    passkeyDisplayName?: string;
  } = {}): Promise<void> {
    if (!this.platform.passkeys) throw new Error('Security keys are not supported on this platform');
    const deviceId = this.deviceService.getDeviceId();
    const os = getOSFromDeviceType(this.platform.getDeviceType());
    const { challenge_id, publicKey } = await this.userAPI.addUserSecurityKeyStart({
      relyingPartyId: (relyingPartyId || this.platform.getCurrentUrl()?.hostname) ?? '',
      deviceId,
      os,
      passkeyDisplayName,
      passkeyUsername,
    });
    // user handle should be base64 encoded for simplewebauthn lib we are using
    publicKey.user.id = this.platform.btoa(publicKey.user.id);
    const webauthn = await this.platform.passkeys.startRegistration(publicKey);
    if (!webauthn) throw new Error('Security key registration was not completed');
    return await this.userAPI.addUserSecurityKeyComplete(webauthn, deviceId, challenge_id);
  }

  /**
   * List the user's signed-in sessions
   * @returns Promise with sessions array
   */
  async listSessions(): Promise<PassflowUserSession[]> {
    const response = await this.userAPI.getUserSessions();
    return response.sessions;
  }

  /**
   * End one of the user's sessions
   * @param sessionId The ID of the session to end
   * @returns Promise that resolves when the session is ended
   */
  revokeSession(sessionId: string): Promise<void> {
    return this.userAPI.revokeUserSession(sessionId);
  }

  /**
   * End every session of the user except the one making the request
   * @returns Promise with the number of sessions ended
   */
  signOutOtherSessions(): Promise<PassflowRevokeOtherSessionsResponse> {
    return this.userAPI.revokeOtherUserSessions();
  }

  /**
   * Send a code to the user's current email or phone, to prove an address change with
   * @param method Where the code goes
   * @returns Promise with the challenge id and the masked address
   */
  requestAddressChangeProof(method: TwoFactorCodeMethod): Promise<AddressChangeProofResponse> {
    return this.userAPI.requestAddressChangeProof(method);
  }

  /**
   * Write the given profile fields
   * @param patch The fields to write
   * @param proof Needed when the patch changes email or phone_number
   * @returns Promise with the saved user
   */
  updateProfile(patch: PassflowProfileUpdate, proof?: AddressChangeProof): Promise<PassflowSessionUser> {
    return this.userAPI.updateProfile(patch, proof);
  }
}

// We need to import DeviceService after the class definition to avoid circular dependency
import { DeviceService } from '../device';
