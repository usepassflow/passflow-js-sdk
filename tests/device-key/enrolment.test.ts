/**
 * Enrolment: automatically after a completed second factor, and on demand with enrolDeviceKey().
 * A failed enrolment never fails the sign-in; 401 error.device.key.reused deletes the key and signs
 * this tab out.
 */
import { describe, expect, test, vi } from 'vitest';
import { DeviceKeyErrorId } from '../../lib/device-key';
import { PassflowEvent } from '../../lib/store';
import {
  apiError,
  bench,
  CHALLENGE_PATH,
  CREDENTIALS,
  DEVICE_ID_HEADER,
  decodeProof,
  ENROL_PATH,
  keyStore,
  LOGIN_PATH,
  networkDown,
  PENDING_2FA,
  pairAt,
  REFRESH_PATH,
  seedKey,
  settle,
  VERIFY_2FA_PATH,
  verifyProof,
} from './harness';

const signedInAtSecondFactor = async () => {
  const b = bench({ deviceKey: true });
  b.reply(LOGIN_PATH, { ...PENDING_2FA });
  await b.sdk.signIn(CREDENTIALS);
  return b;
};

/** The proof in the first enrolment body. */
const enrolProof = (b: ReturnType<typeof bench>) => ((b.wire(ENROL_PATH)[0]?.data ?? {}) as { proof?: string }).proof ?? '';

const enrolErrors = (b: ReturnType<typeof bench>) => b.errors().filter((e) => e.operation === 'device-key.enrol');

describe('automatic enrolment after the second factor (REQ-1)', () => {
  test('TEST-70 verifyTwoFactor: challenge, then POST /user/device/key {proof (enrol), key_storage: software}; the key is enrolled when the call resolves', async () => {
    const b = await signedInAtSecondFactor();
    expect(b.wire(CHALLENGE_PATH)).toEqual([]);

    const response = await b.sdk.verifyTwoFactor('123456');

    expect(response.access_token).toBeDefined();
    const verifyAt = b.requests.findIndex((r) => r.path === VERIFY_2FA_PATH);
    const challengeAt = b.requests.findIndex((r) => r.path === CHALLENGE_PATH);
    const enrolAt = b.requests.findIndex((r) => r.path === ENROL_PATH);
    expect(verifyAt).toBeGreaterThanOrEqual(0);
    expect(challengeAt).toBeGreaterThan(verifyAt);
    expect(enrolAt).toBeGreaterThan(challengeAt);
    const enrol = b.wire(ENROL_PATH);
    expect(enrol).toHaveLength(1);
    expect(enrol[0]?.method).toBe('POST');
    const body = enrol[0]?.data as { proof: string; key_storage: string };
    expect(Object.keys(body).sort()).toEqual(['key_storage', 'proof']);
    expect(body.key_storage).toBe('software');
    const { header, payload } = decodeProof(body.proof);
    expect(payload).toMatchObject({ jti: 'challenge-1', use: 'enrol', did: enrol[0]?.headers[DEVICE_ID_HEADER] });
    expect(Number(payload.ctr)).toBeGreaterThanOrEqual(1);
    expect(await verifyProof(body.proof)).toBe(true);
    const record = await keyStore().read();
    expect(record?.enrolled).toBe(true);
    expect(record?.jwk).toEqual(header.jwk);
    expect(record?.keyPair.privateKey.extractable).toBe(false);
    expect(enrolErrors(b)).toEqual([]);
  });

  test('TEST-71 the enrolment request carries the new access token', async () => {
    const issued = pairAt(1_700_000_100);
    const b = await signedInAtSecondFactor();
    b.reply(VERIFY_2FA_PATH, { success: true, ...issued });

    await b.sdk.verifyTwoFactor('123456');

    expect(b.wire(ENROL_PATH)[0]?.headers.authorization).toBe(`Bearer ${issued.access_token}`);
  });

  test('TEST-72 useTwoFactorRecoveryCode also enrols', async () => {
    const b = await signedInAtSecondFactor();
    b.reply('/auth/2fa/recovery', { success: true, remaining_recovery_codes: 5, ...pairAt(1_700_000_000) });

    await b.sdk.useTwoFactorRecoveryCode('ABCD-EFGH-JKMN');

    expect(b.wire(ENROL_PATH)).toHaveLength(1);
    expect((await keyStore().read())?.enrolled).toBe(true);
  });

  test('TEST-73 a later refresh carries a proof by the enrolled key with a counter above the enrolment one', async () => {
    const b = await signedInAtSecondFactor();
    await b.sdk.verifyTwoFactor('123456');
    const enrolCtr = Number(decodeProof(enrolProof(b)).payload.ctr);

    await b.sdk.refreshToken();

    const proof = b.wire('/auth/refresh')[0]?.headers['x-passflow-device-proof'] as string;
    expect(proof).toBeDefined();
    expect(Number(decodeProof(proof).payload.ctr)).toBeGreaterThan(enrolCtr);
  });

  test('TEST-74 a sign-in without a second factor does not enrol', async () => {
    const b = bench({ deviceKey: true });

    await b.sdk.signIn(CREDENTIALS);
    await settle();

    expect(b.wire(ENROL_PATH)).toEqual([]);
    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
  });

  test.each([
    ['403 step-up required', apiError(DeviceKeyErrorId.stepUpRequired, 403), true],
    ['400 device id required', apiError('error.device.id.required', 400), true],
    ['400 proof invalid', apiError('error.device.proof.invalid', 400), true],
    ['429', apiError('error.rate_limited', 429), true],
    ['a network error', networkDown, true],
    // A 401 on an authenticated call has its own session handling; only the enrolment outcome is checked.
    ['401 token blocked', apiError('error.token.blocked', 401), false],
  ])(
    'TEST-75 enrolment answered %s: verify still resolves with the tokens; one enrol Error; key kept, not enrolled',
    async (_name, failure, sessionKept) => {
      const b = await signedInAtSecondFactor();
      b.reply(ENROL_PATH, failure);

      const response = await b.sdk.verifyTwoFactor('123456');

      expect(response.access_token).toBeDefined();
      expect(enrolErrors(b)).toHaveLength(1);
      const record = await keyStore().read();
      expect(record).toBeDefined();
      expect(record?.enrolled).toBe(false);
      if (sessionKept) {
        expect(b.sdk.getCachedTokens()?.access_token).toBe(response.access_token);
        expect(b.of(PassflowEvent.SignOut)).toEqual([]);
      }
    },
  );

  test('TEST-76 the enrolment challenge fails: verify still resolves; one enrol Error; nothing enrolled', async () => {
    const b = await signedInAtSecondFactor();
    b.reply(CHALLENGE_PATH, apiError('error.not.implemented', 501));

    const response = await b.sdk.verifyTwoFactor('123456');

    expect(response.access_token).toBeDefined();
    expect(b.wire(ENROL_PATH)).toEqual([]);
    expect(enrolErrors(b)).toHaveLength(1);
    expect((await keyStore().read())?.enrolled ?? false).toBe(false);
  });

  test('TEST-77 enrolment answered 401 error.device.key.reused: key and tokens gone, one SignOut from this tab, one enrol Error with that code', async () => {
    const issued = pairAt(1_700_000_200);
    const b = await signedInAtSecondFactor();
    b.reply(VERIFY_2FA_PATH, { success: true, ...issued });
    b.reply(ENROL_PATH, apiError(DeviceKeyErrorId.keyReused, 401));

    await b.sdk.verifyTwoFactor('123456').catch(() => undefined);
    await settle();

    expect(await keyStore().read()).toBeUndefined();
    expect(b.sdk.getCachedTokens()).toBeUndefined();
    expect(b.stores(issued.refresh_token)).toBe(false);
    expect(b.stores(issued.access_token)).toBe(false);
    const signOuts = b.of(PassflowEvent.SignOut);
    expect(signOuts).toHaveLength(1);
    expect(signOuts[0]).toMatchObject({ origin: 'this-tab' });
    const errors = enrolErrors(b);
    expect(errors).toHaveLength(1);
    expect(errors[0]?.code).toBe(DeviceKeyErrorId.keyReused);
  });
});

describe('enrolDeviceKey() on demand (REQ-1)', () => {
  test('TEST-78 signed in: challenge, enrolment with an enrol proof, record enrolled, resolves', async () => {
    const b = bench({ deviceKey: true });
    const tokens = pairAt(1_700_000_000);
    b.sdk.setTokens(tokens);

    await b.sdk.enrolDeviceKey();

    expect(b.wire(CHALLENGE_PATH)).toHaveLength(1);
    const enrol = b.wire(ENROL_PATH);
    expect(enrol).toHaveLength(1);
    expect(enrol[0]?.headers.authorization).toBe(`Bearer ${tokens.access_token}`);
    const body = enrol[0]?.data as { proof: string; key_storage: string };
    expect(body.key_storage).toBe('software');
    expect(decodeProof(body.proof).payload).toMatchObject({ use: 'enrol', jti: 'challenge-1' });
    expect((await keyStore().read())?.enrolled).toBe(true);
  });

  test('TEST-79 an existing key is enrolled as is, with a counter above its last one', async () => {
    const store = await seedKey({ enrolled: false });
    await store.next();
    await store.next();
    const before = await store.read();
    const b = bench({ deviceKey: true });
    b.sdk.setTokens(pairAt(1_700_000_000));

    await b.sdk.enrolDeviceKey();

    const { header, payload } = decodeProof(enrolProof(b));
    expect(header.jwk).toEqual(before?.jwk);
    expect(Number(payload.ctr)).toBeGreaterThan(before?.counter ?? 0);
    expect((await store.read())?.enrolled).toBe(true);
  });

  test('TEST-80 a 403 step-up answer: rejects, one enrol Error, key kept not enrolled, still signed in', async () => {
    const b = bench({ deviceKey: true });
    b.sdk.setTokens(pairAt(1_700_000_000));
    b.reply(ENROL_PATH, apiError(DeviceKeyErrorId.stepUpRequired, 403));

    await expect(b.sdk.enrolDeviceKey()).rejects.toBeTruthy();

    expect(enrolErrors(b)).toHaveLength(1);
    expect((await keyStore().read())?.enrolled).toBe(false);
    expect(b.sdk.getCachedTokens()).toBeDefined();
  });

  test('TEST-81 a 401 error.device.key.reused answer: rejects, key and tokens gone, one SignOut from this tab', async () => {
    const b = bench({ deviceKey: true });
    b.sdk.setTokens(pairAt(1_700_000_000));
    b.reply(ENROL_PATH, apiError(DeviceKeyErrorId.keyReused, 401));

    await expect(b.sdk.enrolDeviceKey()).rejects.toBeTruthy();
    await settle();

    expect(await keyStore().read()).toBeUndefined();
    expect(b.sdk.getCachedTokens()).toBeUndefined();
    expect(b.of(PassflowEvent.SignOut)).toEqual([expect.objectContaining({ origin: 'this-tab' })]);
    expect(enrolErrors(b).map((e) => e.code)).toEqual([DeviceKeyErrorId.keyReused]);
  });
});

describe('a runtime without IndexedDB (REQ-1, REQ-5)', () => {
  test('TEST-82 enrolDeviceKey() rejects with an Error, reported once, nothing enrolled', async () => {
    vi.stubGlobal('indexedDB', undefined);
    const b = bench({ deviceKey: true });
    b.sdk.setTokens(pairAt(1_700_000_000));

    await expect(b.sdk.enrolDeviceKey()).rejects.toBeInstanceOf(Error);

    expect(b.wire(ENROL_PATH)).toEqual([]);
    expect(enrolErrors(b)).toHaveLength(1);
  });

  test('TEST-83 a refresh goes with credentials and no proof; a sign-in sends no device challenge', async () => {
    vi.stubGlobal('indexedDB', undefined);
    const b = bench({ deviceKey: true });

    await b.sdk.signIn(CREDENTIALS);
    await b.sdk.refreshToken();

    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    const [refresh] = b.wire(REFRESH_PATH);
    expect(refresh?.withCredentials).toBe(true);
    expect(b.withProof()).toEqual([]);
  });

  test('TEST-84 a completed second factor still resolves with the tokens', async () => {
    vi.stubGlobal('indexedDB', undefined);
    const b = bench({ deviceKey: true });
    b.reply(LOGIN_PATH, { ...PENDING_2FA });
    await b.sdk.signIn(CREDENTIALS);

    const response = await b.sdk.verifyTwoFactor('123456');

    expect(response.access_token).toBeDefined();
    expect(b.wire(ENROL_PATH)).toEqual([]);
  });
});
