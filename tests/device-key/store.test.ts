/**
 * The key store and the service over it: one record per database, a counter that rises by one per
 * proof, persisted, atomic across store instances (tabs), and a non-extractable private key.
 */
import { describe, expect, test, vi } from 'vitest';
import { createDeviceKeyService } from '../../lib/device-key';
import { createDeviceKeyStore } from '../../lib/device-key/store';
import { dbNameFor, decodeProof, generateKey, verifyProof } from './harness';

const DB = dbNameFor();

describe('device key store (REQ-2)', () => {
  test('TEST-20 an empty database has no record, and next() gives undefined', async () => {
    const store = createDeviceKeyStore(DB);

    expect(await store.read()).toBeUndefined();
    expect(await store.next()).toBeUndefined();
  });

  test('TEST-21 ensure() stores a new key with counter 0, not enrolled', async () => {
    const store = createDeviceKeyStore(DB);
    const generated = await generateKey();

    const record = await store.ensure(async () => generated);

    expect(record.counter).toBe(0);
    expect(record.enrolled).toBe(false);
    expect(record.jwk).toEqual(generated.jwk);
    expect((await store.read())?.jwk).toEqual(generated.jwk);
  });

  test('TEST-22 next() called N times returns 1..N in order', async () => {
    const store = createDeviceKeyStore(DB);
    await store.ensure(generateKey);

    const values: number[] = [];
    for (let i = 0; i < 5; i += 1) values.push((await store.next())?.ctr as number);

    expect(values).toEqual([1, 2, 3, 4, 5]);
    expect((await store.read())?.counter).toBe(5);
  });

  test('TEST-23 20 concurrent next() calls from two store instances get 20 distinct values covering 1..20', async () => {
    const a = createDeviceKeyStore(DB);
    const b = createDeviceKeyStore(DB);
    await a.ensure(generateKey);

    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => (i % 2 === 0 ? a : b).next()));
    const values = results.map((r) => r?.ctr as number);

    expect(new Set(values).size).toBe(20);
    expect([...values].sort((x, y) => x - y)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
    expect((await a.read())?.counter).toBe(20);
  });

  test('TEST-24 a new store instance on the same database continues from the last value', async () => {
    const first = createDeviceKeyStore(DB);
    await first.ensure(generateKey);
    await first.next();
    await first.next();
    await first.next();

    const second = createDeviceKeyStore(DB);

    expect((await second.next())?.ctr).toBe(4);
  });

  test('TEST-25 ensure() from two instances at once leaves one key, the same for both', async () => {
    const a = createDeviceKeyStore(DB);
    const b = createDeviceKeyStore(DB);

    const [ra, rb] = await Promise.all([a.ensure(generateKey), b.ensure(generateKey)]);

    expect(ra.jwk.x).toBe(rb.jwk.x);
    expect((await a.read())?.jwk.x).toBe(ra.jwk.x);
    expect((await b.read())?.jwk.x).toBe(ra.jwk.x);
  });

  test('TEST-26 ensure() keeps an existing record and its counter', async () => {
    const store = createDeviceKeyStore(DB);
    const first = await store.ensure(generateKey);
    await store.next();

    const again = await store.ensure(generateKey);

    expect(again.jwk).toEqual(first.jwk);
    expect(again.counter).toBe(1);
  });

  test('TEST-27 the stored private key is non-extractable and still signs', async () => {
    const store = createDeviceKeyStore(DB);
    await store.ensure(generateKey);

    const record = await store.read();

    expect(record?.keyPair.privateKey.extractable).toBe(false);
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      record?.keyPair.privateKey as CryptoKey,
      new TextEncoder().encode('x'),
    );
    expect(signature.byteLength).toBe(64);
  });

  test('TEST-28 markEnrolled() sets enrolled; clear() removes the record', async () => {
    const store = createDeviceKeyStore(DB);
    await store.ensure(generateKey);

    await store.markEnrolled();
    expect((await store.read())?.enrolled).toBe(true);

    await store.clear();
    expect(await store.read()).toBeUndefined();
  });

  test('TEST-29 databases with different names are independent', async () => {
    const plain = createDeviceKeyStore(dbNameFor());
    const prefixed = createDeviceKeyStore(dbNameFor('qa'));
    await plain.ensure(generateKey);

    expect(await prefixed.read()).toBeUndefined();
  });
});

describe('device key service (REQ-1, REQ-2)', () => {
  const service = () => createDeviceKeyService({ dbName: DB, deviceId: () => 'device-1' });

  test('TEST-30 supported is true with IndexedDB and crypto.subtle', () => {
    expect(service().supported).toBe(true);
  });

  test('TEST-31 proof() gives undefined with no key and with a key that is not enrolled', async () => {
    const s = service();
    expect(await s.proof('refresh', 'rc')).toBeUndefined();

    await createDeviceKeyStore(DB).ensure(generateKey);

    expect(await s.proof('refresh', 'rc')).toBeUndefined();
  });

  test('TEST-32 enrolProof() creates a non-extractable ES256 key and signs use "enrol" over the challenge with ctr 1', async () => {
    const s = service();
    const before = Math.floor(Date.now() / 1000);

    const proof = await s.enrolProof('enrol-challenge');

    const { payload, header } = decodeProof(proof);
    expect(payload).toMatchObject({ jti: 'enrol-challenge', ctr: 1, did: 'device-1', use: 'enrol' });
    expect(Number(payload.iat)).toBeGreaterThanOrEqual(before - 1);
    expect(Number(payload.iat)).toBeLessThanOrEqual(Math.floor(Date.now() / 1000) + 1);
    expect(await verifyProof(proof)).toBe(true);
    const record = await createDeviceKeyStore(DB).read();
    expect(record?.jwk).toEqual(header.jwk);
    expect(record?.keyPair.privateKey.extractable).toBe(false);
    expect(record?.enrolled).toBe(false);
  });

  test('TEST-33 after markEnrolled() every proof signs a strictly higher counter, persisted across service instances', async () => {
    const s = service();
    await s.enrolProof('e');
    await s.markEnrolled();

    const signIn = decodeProof((await s.proof('sign_in', 'c1')) as string).payload;
    const refresh = decodeProof((await s.proof('refresh', 'rc')) as string).payload;
    const later = decodeProof((await service().proof('refresh', 'rc')) as string).payload;

    expect(signIn).toMatchObject({ use: 'sign_in', jti: 'c1', did: 'device-1', ctr: 2 });
    expect(refresh).toMatchObject({ use: 'refresh', jti: 'rc', ctr: 3 });
    expect(later.ctr).toBe(4);
  });

  test('TEST-34 the proof carries the device id read at signing time', async () => {
    let id = 'device-a';
    const s = createDeviceKeyService({ dbName: DB, deviceId: () => id });
    await s.enrolProof('e');
    await s.markEnrolled();
    id = 'device-b';

    expect(decodeProof((await s.proof('refresh', 'rc')) as string).payload.did).toBe('device-b');
  });

  test('TEST-35 clear() deletes the key: proofs stop', async () => {
    const s = service();
    await s.enrolProof('e');
    await s.markEnrolled();

    await s.clear();

    expect(await createDeviceKeyStore(DB).read()).toBeUndefined();
    expect(await s.proof('refresh', 'rc')).toBeUndefined();
  });

  test('TEST-36 without IndexedDB: supported is false, proof() is undefined and enrolProof() rejects', async () => {
    vi.stubGlobal('indexedDB', undefined);
    const s = service();

    expect(s.supported).toBe(false);
    expect(await s.proof('refresh', 'rc')).toBeUndefined();
    await expect(s.enrolProof('e')).rejects.toBeInstanceOf(Error);
  });
});
