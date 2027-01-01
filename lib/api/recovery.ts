import type { RegistrationResponseJSON } from '@simplewebauthn/browser';
import type { AxiosRequestConfig } from 'axios';
import { withAntiBot } from '../anti-bot/markers';
import type { AntiBotOperation } from '../anti-bot/types';
import { AGENT_TOOL_HEADER_KEY } from '../constants';
import { type AxiosClient, toPlainError, withOwnBearer, withoutStoredSession, withSendRefusals } from './axios-client';
import {
  type AccountRecoveryCodeSent,
  type AccountRecoveryIdentifier,
  type AccountRecoveryProof,
  type AccountRecoveryResult,
  type AccountRecoverySecondProof,
  type AccountRecoveryStart,
  type AccountRecoveryStep,
  type PassflowAuthOptions,
  PassflowEndpointPaths,
  type PassflowPasskeyStart,
  type PassflowSuccessResponse,
} from './model';

/** A step as the server answers it. The session is for `RecoveryService` only. */
export type AccountRecoveryStepAnswer = AccountRecoveryStep & { recovery_session?: string };

/** The config of a call the anti-bot check covers, sent before there is a recovery session. */
const coveredCall = (
  operation: AntiBotOperation,
  who: AccountRecoveryIdentifier,
  options?: PassflowAuthOptions,
): AxiosRequestConfig => ({
  ...withoutStoredSession(),
  ...withAntiBot(operation, who.email ?? who.phone ?? who.username),
  ...(options?.agentTool ? { headers: { [AGENT_TOOL_HEADER_KEY]: '1' } } : {}),
});

/**
 * The account-recovery routes, one method each. Every call keeps the stored session out of it and
 * rejects only with a `PassflowError`, because the bodies hold codes and passwords.
 *
 * It runs on the auth client, which has the anti-bot handler and the app id. Internal: use
 * `passflow.recovery`.
 */
export class RecoveryAPI {
  constructor(private axiosClient: AxiosClient) {}

  start(who: AccountRecoveryIdentifier, options?: PassflowAuthOptions): Promise<AccountRecoveryStart> {
    return this.post(PassflowEndpointPaths.recoveryStart, who, coveredCall('recovery.start', who, options));
  }

  requestAdmin(who: AccountRecoveryIdentifier, options?: PassflowAuthOptions): Promise<PassflowSuccessResponse> {
    return this.post(PassflowEndpointPaths.recoveryAdminRequest, who, coveredCall('recovery.request-admin', who, options));
  }

  verify(proof: AccountRecoveryProof): Promise<AccountRecoveryStepAnswer> {
    return this.post(PassflowEndpointPaths.recoveryVerify, proof, withoutStoredSession());
  }

  sendSecondFactor(session: string, method: 'sms_otp' | 'email_otp'): Promise<AccountRecoveryCodeSent> {
    return this.post(PassflowEndpointPaths.recoverySecondFactorSend, { method }, withSendRefusals(withOwnBearer(session)));
  }

  verifySecondFactor(session: string, proof: AccountRecoverySecondProof): Promise<AccountRecoveryStepAnswer> {
    return this.post(PassflowEndpointPaths.recoverySecondFactorVerify, proof, withOwnBearer(session));
  }

  passkeyStart(session: string, relyingPartyId?: string): Promise<PassflowPasskeyStart> {
    const body = relyingPartyId ? { relying_party_id: relyingPartyId } : {};
    return this.post(PassflowEndpointPaths.recoveryPasskeyStart, body, withOwnBearer(session));
  }

  passkeyComplete(session: string, challengeId: string, passkey: RegistrationResponseJSON): Promise<AccountRecoveryResult> {
    const body = { challenge_id: challengeId, passkey_data: passkey };
    return this.post(PassflowEndpointPaths.recoveryPasskeyComplete, body, withOwnBearer(session));
  }

  setPassword(session: string, password: string): Promise<AccountRecoveryResult> {
    return this.post(PassflowEndpointPaths.recoveryPassword, { password }, withOwnBearer(session));
  }

  private async post<T>(path: PassflowEndpointPaths, body: object, config: AxiosRequestConfig): Promise<T> {
    try {
      return await this.axiosClient.post<T, object>(path, body, config);
    } catch (error) {
      throw toPlainError(error, path, 'error.recovery.failed', 'Something went wrong. Try again later.');
    }
  }
}
