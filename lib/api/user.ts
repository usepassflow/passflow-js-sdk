import type { RegistrationResponseJSON } from '@simplewebauthn/browser';

import { APP_ID_HEADER_KEY } from '../constants';
import { DeviceService } from '../device';
import { StorageManager } from '../storage';

import { AxiosClient, withSendRefusals } from './axios-client';
import {
  AddressChangeProof,
  AddressChangeProofResponse,
  OS,
  PassflowConfig,
  PassflowEndpointPaths,
  PassflowPasskeyRegisterPayload,
  PassflowPasskeyStart,
  PassflowProfileUpdate,
  PassflowRevokeOtherSessionsResponse,
  PassflowSecurityKeyRegisterPayload,
  PassflowSessionUser,
  PassflowSuccessResponse,
  PassflowUserPasskey,
  PassflowUserSessionList,
  TwoFactorCodeMethod,
} from './model';

export class UserAPI {
  protected axiosClient: AxiosClient;

  constructor(config: PassflowConfig, storageManager?: StorageManager, deviceService?: DeviceService) {
    this.axiosClient = new AxiosClient(config, storageManager, deviceService);
  }

  setAppId(appId: string): void {
    this.axiosClient.setAppId(appId);
  }

  /**
   * Enrols this browser's device key for the signed-in session: `proof` is a `use: "enrol"` device
   * proof. Answers 200 (the current key) or 201 (a new key replaced the device's old one). `appId`
   * names the app the proof's challenge was asked for, when it is not this instance's.
   */
  enrolDeviceKey(body: { proof: string; key_storage: 'software' }, appId?: string): Promise<unknown> {
    return this.axiosClient.post<unknown, typeof body>(
      PassflowEndpointPaths.userDeviceKey,
      body,
      appId ? { headers: { [APP_ID_HEADER_KEY]: appId } } : undefined,
    );
  }

  getUserPasskeys() {
    return this.axiosClient.get<PassflowUserPasskey[]>(PassflowEndpointPaths.userPasskey);
  }

  renameUserPasskey(name: string, passkeyId: string): Promise<PassflowSuccessResponse> {
    return this.axiosClient.patch<PassflowSuccessResponse, { name: string }>(
      `${PassflowEndpointPaths.userPasskey}/${passkeyId}`,
      {
        name,
      },
    );
  }

  deleteUserPasskey(passkeyId: string): Promise<PassflowSuccessResponse> {
    return this.axiosClient.delete<PassflowSuccessResponse>(`${PassflowEndpointPaths.userPasskey}/${passkeyId}`);
  }

  addUserPasskeyStart({
    relyingPartyId,
    deviceId,
    os,
    passkeyDisplayName,
    passkeyUsername,
  }: {
    relyingPartyId: string;
    deviceId: string;
    os: OS;
    passkeyDisplayName?: string;
    passkeyUsername?: string;
  }): Promise<PassflowPasskeyStart> {
    const payload = {
      passkey_display_name: passkeyDisplayName,
      passkey_username: passkeyUsername,
      relying_party_id: relyingPartyId,
      device: deviceId,
      os,
    };

    return this.axiosClient.post<PassflowPasskeyStart, typeof payload>(PassflowEndpointPaths.addUserPasskey, payload);
  }

  addUserPasskeyComplete(passkeyData: RegistrationResponseJSON, deviceId: string, challengeId: string): Promise<void> {
    return this.axiosClient.post<void, PassflowPasskeyRegisterPayload>(PassflowEndpointPaths.completeAddUserPasskey, {
      challenge_id: challengeId,
      device: deviceId,
      passkey_data: passkeyData,
    });
  }

  getUserSecurityKeys(): Promise<PassflowUserPasskey[]> {
    return this.axiosClient.get<PassflowUserPasskey[]>(PassflowEndpointPaths.userSecurityKey);
  }

  renameUserSecurityKey(name: string, securityKeyId: string): Promise<PassflowSuccessResponse> {
    return this.axiosClient.put<PassflowSuccessResponse, { name: string }>(
      `${PassflowEndpointPaths.userSecurityKey}/${encodeURIComponent(securityKeyId)}`,
      {
        name,
      },
    );
  }

  deleteUserSecurityKey(securityKeyId: string): Promise<PassflowSuccessResponse> {
    return this.axiosClient.delete<PassflowSuccessResponse>(
      `${PassflowEndpointPaths.userSecurityKey}/${encodeURIComponent(securityKeyId)}`,
    );
  }

  addUserSecurityKeyStart({
    relyingPartyId,
    deviceId,
    os,
    passkeyDisplayName,
    passkeyUsername,
  }: {
    relyingPartyId: string;
    deviceId: string;
    os: OS;
    passkeyDisplayName?: string;
    passkeyUsername?: string;
  }): Promise<PassflowPasskeyStart> {
    const payload = {
      passkey_display_name: passkeyDisplayName,
      passkey_username: passkeyUsername,
      relying_party_id: relyingPartyId,
      device: deviceId,
      os,
    };

    return this.axiosClient.post<PassflowPasskeyStart, typeof payload>(PassflowEndpointPaths.addUserSecurityKey, payload);
  }

  addUserSecurityKeyComplete(webauthnData: RegistrationResponseJSON, deviceId: string, challengeId: string): Promise<void> {
    return this.axiosClient.post<void, PassflowSecurityKeyRegisterPayload>(PassflowEndpointPaths.completeAddUserSecurityKey, {
      challenge_id: challengeId,
      device: deviceId,
      webauthn_data: webauthnData,
    });
  }

  getUserSessions(): Promise<PassflowUserSessionList> {
    return this.axiosClient.get<PassflowUserSessionList>(PassflowEndpointPaths.userSessions);
  }

  revokeUserSession(sessionId: string): Promise<void> {
    return this.axiosClient.delete<void>(`${PassflowEndpointPaths.userSessions}/${encodeURIComponent(sessionId)}`);
  }

  revokeOtherUserSessions(): Promise<PassflowRevokeOtherSessionsResponse> {
    return this.axiosClient.post<PassflowRevokeOtherSessionsResponse, undefined>(
      PassflowEndpointPaths.userSessionsRevokeOthers,
    );
  }

  /**
   * Send a code to the user's current verified email or phone, to prove an address change with
   * POST /v2/user/address-change/proof
   */
  requestAddressChangeProof(method: TwoFactorCodeMethod): Promise<AddressChangeProofResponse> {
    return this.axiosClient.post<AddressChangeProofResponse, { method: TwoFactorCodeMethod }>(
      PassflowEndpointPaths.AddressChangeProof,
      { method },
      withSendRefusals(),
    );
  }

  /**
   * Write the given profile fields; `proof` goes along only when given
   * PATCH /user/profile
   */
  updateProfile(patch: PassflowProfileUpdate, proof?: AddressChangeProof): Promise<PassflowSessionUser> {
    return this.axiosClient.patch<PassflowSessionUser, PassflowProfileUpdate & { proof?: AddressChangeProof }>(
      PassflowEndpointPaths.userProfile,
      { ...patch, ...(proof ? { proof } : {}) },
      withSendRefusals(),
    );
  }
}
