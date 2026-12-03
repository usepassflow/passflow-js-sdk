/**
 * `/auth/refresh` with the option on: always with credentials; with an enrolled key, a `refresh`
 * proof whose jti is the challenge of the token presented (the hash of the Bearer token in JSON
 * mode, the stored `refresh_challenge` in cookie mode), and a new counter value on every attempt.
 */
import { describe, expect, test } from 'vitest';
import {
  advance,
  apiError,
  bench,
  CREDENTIALS,
  cookieAnswer,
  DEVICE_ID_HEADER,
  decodeProof,
  keyStore,
  LOGIN_PATH,
  observe,
  pairAt,
  proofOf,
  REFRESH_PATH,
  seedKey,
  settle,
  sha256Base64Url,
  until,
  useFakeClock,
  verifyProof,
} from './harness';

describe('refresh proof, JSON delivery (REQ-2, REQ-3, REQ-5)', () => {
  test('TEST-40 the header is a valid refresh proof over SHA-256 of the sent refresh token, with the request device id', async () => {
    await seedKey({ enrolled: true });
    const b = bench({ deviceKey: true });
    const seeded = pairAt(1_700_000_000);
    b.sdk.setTokens(seeded);

    await b.sdk.refreshToken();

    const [sent] = b.wire(REFRESH_PATH);
    const proof = proofOf(sent) as string;
    expect(proof).toBeDefined();
    const { payload } = decodeProof(proof);
    expect(sent?.headers.authorization).toBe(`Bearer ${seeded.refresh_token}`);
    expect(payload.jti).toBe(sha256Base64Url(seeded.refresh_token));
    expect(payload.use).toBe('refresh');
    expect(payload.did).toBe(sent?.headers[DEVICE_ID_HEADER]);
    expect(payload.did).toBe(b.sdk.getDeviceId());
    expect(await verifyProof(proof)).toBe(true);
    expect(sent?.withCredentials).toBe(true);
  });

  test('TEST-41 the proof is signed by the stored key and its counter is the stored one, advanced', async () => {
    const store = await seedKey({ enrolled: true });
    const before = await store.read();
    const b = bench({ deviceKey: true });
    b.sdk.setTokens(pairAt(1_700_000_000));

    await b.sdk.refreshToken();

    const { header, payload } = decodeProof(proofOf(b.wire(REFRESH_PATH)[0]) as string);
    expect(header.jwk).toEqual(before?.jwk);
    expect(payload.ctr).toBe((before?.counter ?? 0) + 1);
    expect((await store.read())?.counter).toBe(payload.ctr);
  });

  test('TEST-42 consecutive refreshes hash each new refresh token and sign rising counters', async () => {
    await seedKey({ enrolled: true });
    const b = bench({ deviceKey: true });
    b.sdk.setTokens(pairAt(1_700_000_000));

    await b.sdk.refreshToken();
    await b.sdk.refreshToken();

    const sent = b.wire(REFRESH_PATH);
    expect(sent).toHaveLength(2);
    const [first, second] = sent.map((r) => decodeProof(proofOf(r) as string).payload);
    expect(first?.jti).toBe(sha256Base64Url(sent[0]?.headers.authorization?.replace('Bearer ', '') as string));
    expect(second?.jti).toBe(sha256Base64Url(sent[1]?.headers.authorization?.replace('Bearer ', '') as string));
    expect(second?.jti).not.toBe(first?.jti);
    expect(Number(second?.ctr)).toBeGreaterThan(Number(first?.ctr));
  });

  test('TEST-43 a transient failure and its retry send two proofs with rising counters over the same challenge', async () => {
    useFakeClock();
    await seedKey({ enrolled: true });
    const b = bench({ deviceKey: true });
    b.queue(REFRESH_PATH, apiError('error.http.503', 503));
    b.sdk.setTokens(pairAt(1_700_000_000));

    observe(b.sdk.refreshToken());
    await until(() => b.wire(REFRESH_PATH).length === 1);
    await advance(1_500);
    await until(() => b.wire(REFRESH_PATH).length === 2);

    const [first, second] = b.wire(REFRESH_PATH).map((r) => decodeProof(proofOf(r) as string).payload);
    expect(second?.jti).toBe(first?.jti);
    expect(Number(second?.ctr)).toBeGreaterThan(Number(first?.ctr));
    expect(b.wire(REFRESH_PATH).every((r) => r.withCredentials === true)).toBe(true);
  });

  test('TEST-44 a key that is present but not enrolled: no proof header, still withCredentials', async () => {
    await seedKey({ enrolled: false });
    const b = bench({ deviceKey: true });
    b.sdk.setTokens(pairAt(1_700_000_000));

    await b.sdk.refreshToken();

    const [sent] = b.wire(REFRESH_PATH);
    expect(proofOf(sent)).toBeUndefined();
    expect(sent?.withCredentials).toBe(true);
  });

  test('TEST-45 no key at all: no proof header, still withCredentials, no key created', async () => {
    const b = bench({ deviceKey: true });
    b.sdk.setTokens(pairAt(1_700_000_000));

    await b.sdk.refreshToken();

    const [sent] = b.wire(REFRESH_PATH);
    expect(proofOf(sent)).toBeUndefined();
    expect(sent?.withCredentials).toBe(true);
    expect(await keyStore().read()).toBeUndefined();
  });

  test('TEST-46 with keyStoragePrefix the SDK uses <prefix>_passflow_device_key', async () => {
    await seedKey({ enrolled: true, prefix: 'qa' });
    const b = bench({ deviceKey: true, keyStoragePrefix: 'qa' });
    b.sdk.setTokens(pairAt(1_700_000_000));

    await b.sdk.refreshToken();

    expect(proofOf(b.wire(REFRESH_PATH)[0])).toBeDefined();
    expect((await keyStore('qa').read())?.counter).toBe(1);
  });
});

describe('refresh proof, cookie delivery (REQ-3)', () => {
  test('TEST-47 the jti is the refresh_challenge of the sign-in answer, then of the refresh answer', async () => {
    await seedKey({ enrolled: true });
    const b = bench({ deviceKey: true });
    b.reply(LOGIN_PATH, cookieAnswer('rc-signin'));
    b.queue(REFRESH_PATH, cookieAnswer('rc-refresh-1'), cookieAnswer('rc-refresh-2'));
    await b.sdk.signIn(CREDENTIALS);

    await b.sdk.refreshToken();
    await b.sdk.refreshToken();

    const sent = b.wire(REFRESH_PATH);
    expect(sent).toHaveLength(2);
    const payloads = sent.map((r) => decodeProof(proofOf(r) as string).payload);
    expect(payloads.map((p) => p.jti)).toEqual(['rc-signin', 'rc-refresh-1']);
    expect(payloads.every((p) => p.use === 'refresh')).toBe(true);
    expect(Number(payloads[1]?.ctr)).toBeGreaterThan(Number(payloads[0]?.ctr));
    expect(sent.every((r) => r.withCredentials === true)).toBe(true);
    // Cookie mode carries no refresh token: the bearer is empty, as it is without device keys.
    expect(sent.every((r) => (r.headers.authorization ?? 'Bearer').trim() === 'Bearer')).toBe(true);
  });

  test('TEST-48 the refresh_challenge is stored in the platform storage with the session', async () => {
    const b = bench({ deviceKey: true });
    b.reply(LOGIN_PATH, cookieAnswer('rc-stored-marker'));

    await b.sdk.signIn(CREDENTIALS);
    await settle();

    expect(b.stores('rc-stored-marker')).toBe(true);
  });
});
