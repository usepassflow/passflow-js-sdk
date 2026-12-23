import type { Storage } from '../storage';

const DEVICE_ID_KEY = 'passflowDeviceId';

/**
 * `storage` with only the device id in it. Every other key reads as absent and is never written or
 * removed, so tokens already stored are neither used nor deleted. Both forms of the key are let
 * through because `StorageManager` moves an unprefixed device id under the prefix.
 */
export const deviceIdOnlyStorage = (storage: Storage, prefix: string): Storage => {
  const allowed = (key: string): boolean => key === DEVICE_ID_KEY || (prefix !== '' && key === `${prefix}_${DEVICE_ID_KEY}`);
  return {
    getItem: (key) => (allowed(key) ? storage.getItem(key) : null),
    setItem: (key, value) => {
      if (allowed(key)) storage.setItem(key, value);
    },
    removeItem: (key) => {
      if (allowed(key)) storage.removeItem(key);
    },
  };
};
