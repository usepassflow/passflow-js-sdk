/**
 * The device key in IndexedDB: one record under `'current'` in object store `key`.
 *
 * Every operation is one IndexedDB transaction. Overlapping readwrite transactions on the same
 * store run one after another, in every tab of the origin, which is what makes `next()` an atomic
 * counter across tabs.
 *
 * @module device-key/store
 */

import type { DevicePublicJwk } from './proof';

const DB_VERSION = 1;
const STORE_NAME = 'key';
const RECORD_KEY = 'current';

export interface DeviceKeyRecord {
  /** The private key is non-extractable; IndexedDB stores the pair by structured clone. */
  keyPair: CryptoKeyPair;
  /** The public key, exported once when the pair was generated. */
  jwk: DevicePublicJwk;
  /** The last counter value signed; 0 when the key is new. */
  counter: number;
  /** True once `POST /user/device/key` accepted the key. */
  enrolled: boolean;
}

export type GeneratedDeviceKey = Pick<DeviceKeyRecord, 'keyPair' | 'jwk'>;

export interface DeviceKeyStore {
  read(): Promise<DeviceKeyRecord | undefined>;
  /** The stored record; when there is none, `generate()` is stored. Another tab's record wins a race. */
  ensure(generate: () => Promise<GeneratedDeviceKey>): Promise<DeviceKeyRecord>;
  /** Adds one to the counter and stores it; undefined when there is no record. */
  next(): Promise<{ record: DeviceKeyRecord; ctr: number } | undefined>;
  markEnrolled(): Promise<void>;
  clear(): Promise<void>;
}

const requestResult = <T>(request: IDBRequest<T>): Promise<T> =>
  new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });

const transactionDone = (tx: IDBTransaction): Promise<void> =>
  new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error('The device key transaction was aborted'));
  });

export function createDeviceKeyStore(dbName: string): DeviceKeyStore {
  let opened: Promise<IDBDatabase> | undefined;

  const open = (): Promise<IDBDatabase> => {
    opened ??= new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open(dbName, DB_VERSION);
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains(STORE_NAME)) request.result.createObjectStore(STORE_NAME);
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(new Error('The device key database is blocked by another tab'));
    }).catch((error: unknown) => {
      // A failed open is not kept: the next call opens again.
      opened = undefined;
      throw error;
    });
    return opened;
  };

  /**
   * Runs `work` in one readwrite transaction and resolves with its value once the transaction has
   * committed. `work` must only issue requests on the store: any other `await` inside it would let
   * the transaction commit early.
   */
  const readwrite = async <T>(work: (store: IDBObjectStore) => Promise<T>): Promise<T> => {
    const db = await open();
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const done = transactionDone(tx);
    const value = await work(tx.objectStore(STORE_NAME));
    await done;
    return value;
  };

  const get = (store: IDBObjectStore) => requestResult(store.get(RECORD_KEY) as IDBRequest<DeviceKeyRecord | undefined>);

  const read = async (): Promise<DeviceKeyRecord | undefined> => {
    const db = await open();
    return await get(db.transaction(STORE_NAME, 'readonly').objectStore(STORE_NAME));
  };

  return {
    read,

    async ensure(generate) {
      const existing = await read();
      if (existing) return existing;
      // Generated before the transaction opens: a WebCrypto await inside it would commit it early.
      const key = await generate();
      return await readwrite(async (store) => {
        const current = await get(store);
        if (current) return current;
        const record: DeviceKeyRecord = { ...key, counter: 0, enrolled: false };
        store.put(record, RECORD_KEY);
        return record;
      });
    },

    next() {
      return readwrite(async (store) => {
        const record = await get(store);
        if (!record) return undefined;
        const ctr = record.counter + 1;
        const updated = { ...record, counter: ctr };
        store.put(updated, RECORD_KEY);
        return { record: updated, ctr };
      });
    },

    async markEnrolled() {
      await readwrite(async (store) => {
        const record = await get(store);
        if (record) store.put({ ...record, enrolled: true }, RECORD_KEY);
      });
    },

    async clear() {
      await readwrite((store) => requestResult(store.delete(RECORD_KEY)));
    },
  };
}
