/**
 * Device-key proofs (`PassflowConfig.deviceKey`). See `docs/device-key.md`.
 *
 * @module device-key
 */

export { DEVICE_PROOF_HEADER_KEY } from '../constants';
export type { DeviceProofUse, DevicePushProofUse } from './proof';
export { pushChallengeOf } from './proof';
export { createDeviceKeyService, type DeviceKeyService, deviceKeyDbName } from './service';

/** Every device-key error id starts with this. At `/auth/refresh` any of them ends the session at once. */
export const DEVICE_ERROR_ID_PREFIX = 'error.device.';

/** Error ids an app sees around device keys. */
export const DeviceKeyErrorId = {
  /** The key was used with a counter that did not rise, or it was retired: the device was reset, sign in again. */
  keyReused: 'error.device.key.reused',
  /** A key-bound session refreshed without a valid proof. */
  proofRequired: 'error.device.proof.required',
  /** Enrolment needs a second factor in the last 10 minutes. */
  stepUpRequired: 'error.device.key.step_up_required',
  /** The SDK could not read the key or sign with it for a refresh; the key is deleted, sign in again. */
  proofUnavailable: 'error.device.proof.unavailable',
} as const;

export type DeviceKeyErrorId = (typeof DeviceKeyErrorId)[keyof typeof DeviceKeyErrorId];

/** Whether `id` is a device-key error id. */
export const isDeviceErrorId = (id: unknown): boolean => typeof id === 'string' && id.startsWith(DEVICE_ERROR_ID_PREFIX);
