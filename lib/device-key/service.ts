/**
 * What `AuthService` asks of the device key: proofs, enrolment state and deletion. Combines the
 * IndexedDB store, the proof builder, the device id and the clock. No network.
 *
 * @module device-key/service
 */

import { buildDeviceProof, type DeviceProofUse, type DevicePublicJwk } from './proof';
import { createDeviceKeyStore, type GeneratedDeviceKey } from './store';

export interface DeviceKeyService {
  /** IndexedDB and `crypto.subtle` exist. False: proofs are undefined, enrolment rejects, the rest does nothing. */
  readonly supported: boolean;
  /** Whether a key is stored and enrolled. */
  isEnrolled(): Promise<boolean>;
  /**
   * A proof by the enrolled key over `jti`, with the next counter value, or undefined when no key
   * is stored or it is not enrolled. Each call takes a new counter value, so a retry signs anew.
   */
  proof(use: Exclude<DeviceProofUse, 'enrol'>, jti: string): Promise<string | undefined>;
  /** Creates the key when there is none, then a `use: "enrol"` proof over `jti`. */
  enrolProof(jti: string): Promise<string>;
  markEnrolled(): Promise<void>;
  clear(): Promise<void>;
}

export const DEVICE_KEY_UNSUPPORTED_MESSAGE = 'Device keys need IndexedDB and WebCrypto';

const ECDSA_P256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;

/** The IndexedDB database of the device key: per storage prefix, like the device id it signs for. */
export function deviceKeyDbName(keyStoragePrefix?: string): string {
  return `${keyStoragePrefix ? `${keyStoragePrefix}_` : ''}passflow_device_key`;
}

function runtimeSupported(): boolean {
  return typeof indexedDB !== 'undefined' && typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined';
}

async function generateDeviceKey(): Promise<GeneratedDeviceKey> {
  const keyPair = await crypto.subtle.generateKey(ECDSA_P256, false, ['sign', 'verify']);
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  if (kty !== 'EC' || crv !== 'P-256' || !x || !y) throw new Error('The device key could not be exported');
  const jwk: DevicePublicJwk = { kty, crv, x, y };
  return { keyPair, jwk };
}

export function createDeviceKeyService(deps: {
  dbName: string;
  deviceId: () => string;
  /** Milliseconds since the epoch. Default `Date.now`. */
  now?: () => number;
}): DeviceKeyService {
  const now = deps.now ?? Date.now;
  const supported = runtimeSupported();
  const store = supported ? createDeviceKeyStore(deps.dbName) : undefined;

  const sign = (
    record: { keyPair: CryptoKeyPair; jwk: DevicePublicJwk },
    ctr: number,
    use: DeviceProofUse,
    jti: string,
  ): Promise<string> =>
    buildDeviceProof({
      privateKey: record.keyPair.privateKey,
      jwk: record.jwk,
      jti,
      ctr,
      did: deps.deviceId(),
      use,
      iat: Math.floor(now() / 1000),
    });

  return {
    supported,

    async isEnrolled() {
      if (!store) return false;
      return (await store.read())?.enrolled === true;
    },

    async proof(use, jti) {
      if (!store) return undefined;
      // The counter is taken and stored before signing: a value spent on a proof never sent is harmless.
      const next = await store.next();
      if (!next?.record.enrolled) return undefined;
      return await sign(next.record, next.ctr, use, jti);
    },

    async enrolProof(jti) {
      if (!store) throw new Error(DEVICE_KEY_UNSUPPORTED_MESSAGE);
      await store.ensure(generateDeviceKey);
      const next = await store.next();
      if (!next) throw new Error('The device key was deleted while enrolling');
      return await sign(next.record, next.ctr, 'enrol', jti);
    },

    async markEnrolled() {
      await store?.markEnrolled();
    },

    async clear() {
      await store?.clear();
    },
  };
}
