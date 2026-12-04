import { describe, expect, test, vi } from 'vitest';
import { DEVICE_ID_HEADER_KEY, type DevicePushProofUse, Passflow, pushChallengeOf } from '../../lib/index';
import {
  bench,
  CREDENTIALS,
  decodeProof,
  LOGIN_PATH,
  proofOf,
  REFRESH_PATH,
  seedKey,
  settle,
  sha256Base64Url,
  verifyProof,
} from './harness';

const WITHOUT_NUMBER = 'DDcSl-CpHweoA1kobZ4aKxEhht4zp28Xbv5Z4vvRIyo';
const WITH_NUMBER = '5AnjVubkKi5s0tQY6xUXKARUYgCSwVNQm796IFVe7Cc';
const CHALLENGE_VECTORS = [
  { id: 'ch-1', number: '', expected: WITHOUT_NUMBER },
  { id: 'ch-1', number: '42', expected: WITH_NUMBER },
  {
    id: '0b7f3c2e-9a1d-4e5f-8c6b-2d1a0e9f7b3c',
    number: '07',
    expected: 'KpergLHs2a57RLSdSDrtyhSvNDTlNJVc4zySF8YZ6v8',
  },
  { id: 'défi-✓', number: '12', expected: 'jFuN4znT9FIsjMl1uAdD7pNM7QXPwGwRG3cgAT4ed0k' },
];

const PUSH_USES = [
  { use: 'push_enrol', jti: 'device-challenge' },
  { use: 'push_info', jti: WITHOUT_NUMBER },
  { use: 'push_approve', jti: WITH_NUMBER },
  { use: 'push_deny', jti: WITHOUT_NUMBER },
] satisfies { use: DevicePushProofUse; jti: string }[];

function requireProof(proof: string | undefined): string {
  if (proof === undefined) throw new Error('Expected a device proof');
  return proof;
}

describe('pushChallengeOf', () => {
  test.each(CHALLENGE_VECTORS)(
    'REQ-4 hashes the UTF-8 bytes for $id and number "$number"',
    async ({ id, number, expected }) => {
      const challenge = await pushChallengeOf(id, number);

      expect(challenge).toBe(expected);
      expect(challenge).toBe(sha256Base64Url(`${id}\n${number}`));
      expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    },
  );

  test('REQ-4 defaults the number to empty and always includes the delimiter', async () => {
    const omitted = await pushChallengeOf('ch-1');

    expect(omitted).toBe(await pushChallengeOf('ch-1', ''));
    expect(omitted).not.toBe(await pushChallengeOf('ch-1', '42'));
    expect(await pushChallengeOf('a', 'b')).not.toBe(await pushChallengeOf('a\nb'));
  });
});

describe('devicePushProof', () => {
  test.each(PUSH_USES)('REQ-1 REQ-2 REQ-5 REQ-6 signs $use with the enrolled key locally', async ({ use, jti }) => {
    const fixture = await seedKey({ enrolled: true });
    const jwk = (await fixture.read())?.jwk;
    const b = bench({ deviceKey: true });
    const did = b.sdk.getDeviceId();
    await settle();
    b.clear();
    const earliest = Math.floor(Date.now() / 1000);

    const proof = requireProof(await b.sdk.devicePushProof(use, jti));

    const latest = Math.floor(Date.now() / 1000);
    const { header, payload } = decodeProof(proof);
    expect(header).toStrictEqual({ alg: 'ES256', typ: 'pf-device-proof+jwt', jwk });
    const { ctr, iat } = payload;
    expect(payload).toStrictEqual({ jti, ctr, did, use, iat });
    expect(Number.isInteger(ctr)).toBe(true);
    expect(ctr).toBeGreaterThanOrEqual(1);
    expect(Number.isInteger(iat)).toBe(true);
    expect(iat).toBeGreaterThanOrEqual(earliest);
    expect(iat).toBeLessThanOrEqual(latest);
    expect(await verifyProof(proof)).toBe(true);
    await settle();
    expect(b.requests).toEqual([]);
    expect(b.events).toEqual([]);
  });

  test('REQ-2 REQ-5 shares a rising counter with sign-in and refresh across SDK instances', async () => {
    await seedKey({ enrolled: true });
    const b = bench({ deviceKey: true });
    await b.sdk.signIn(CREDENTIALS);
    await b.sdk.refreshToken();
    const [login] = b.wire(LOGIN_PATH);
    const [refresh] = b.wire(REFRESH_PATH);
    const signInProof = decodeProof(requireProof(proofOf(login)));
    const refreshProof = decodeProof(requireProof(proofOf(refresh)));

    const info = decodeProof(requireProof(await b.sdk.devicePushProof('push_info', 'info-challenge')));
    const approve = decodeProof(requireProof(await b.sdk.devicePushProof('push_approve', 'approve-challenge')));
    const deny = decodeProof(requireProof(await b.sdk.devicePushProof('push_deny', 'deny-challenge')));
    const next = bench({ deviceKey: true }).sdk;
    const resumed = decodeProof(requireProof(await next.devicePushProof('push_info', 'next-challenge')));

    const did = b.sdk.getDeviceId();
    expect(login?.headers[DEVICE_ID_HEADER_KEY.toLowerCase()]).toBe(did);
    expect(signInProof.payload).toMatchObject({ did, use: 'sign_in' });
    expect(refreshProof.payload).toMatchObject({ did, use: 'refresh' });
    expect(info.payload.did).toBe(did);
    expect(refreshProof.payload.ctr).toBeGreaterThan(Number(signInProof.payload.ctr));
    expect(info.payload.ctr).toBeGreaterThan(Number(refreshProof.payload.ctr));
    expect(approve.payload.ctr).toBeGreaterThan(Number(info.payload.ctr));
    expect(deny.payload.ctr).toBeGreaterThan(Number(approve.payload.ctr));
    expect(resumed.payload.ctr).toBeGreaterThan(Number(deny.payload.ctr));
    for (const proof of [refreshProof, info, approve, deny, resumed]) {
      expect(proof.header.jwk).toEqual(signInProof.header.jwk);
    }
  });

  test.each([{ key: 'absent' }, { key: 'unenrolled' }])('REQ-3 returns undefined with an $key key', async ({ key }) => {
    if (key === 'unenrolled') await seedKey({ enrolled: false });
    const { sdk } = bench({ deviceKey: true });

    await expect(sdk.devicePushProof('push_info', 'challenge')).resolves.toBeUndefined();
  });

  test.each([{ deviceKey: undefined }, { deviceKey: false }])(
    'REQ-3 does not sign with an existing key when deviceKey is $deviceKey',
    async ({ deviceKey }) => {
      await seedKey({ enrolled: true });
      const { sdk } = bench({ deviceKey });

      await expect(sdk.devicePushProof('push_info', 'challenge')).resolves.toBeUndefined();
    },
  );

  test('REQ-3 does not sign with an existing key in BFF mode', async () => {
    await seedKey({ enrolled: true });
    const { sdk } = bench({
      deviceKey: true,
      config: { tokenExchange: { enabled: true, callbackUrl: 'https://app.invalid/bff/callback' } },
    });

    await expect(sdk.devicePushProof('push_info', 'challenge')).resolves.toBeUndefined();
  });

  test.each(['IndexedDB', 'SubtleCrypto'])('REQ-3 returns undefined without %s', async (missing) => {
    await seedKey({ enrolled: true });
    if (missing === 'IndexedDB') {
      vi.stubGlobal('indexedDB', undefined);
    } else {
      vi.stubGlobal('crypto', {
        getRandomValues: crypto.getRandomValues.bind(crypto),
        randomUUID: crypto.randomUUID.bind(crypto),
      });
    }
    const { sdk } = bench({ deviceKey: true });

    await expect(sdk.devicePushProof('push_info', 'challenge')).resolves.toBeUndefined();
  });

  test('REQ-4 REQ-5 exports the push helper, signer and device ID interface', () => {
    expect(typeof pushChallengeOf).toBe('function');
    expect(typeof Passflow.prototype.devicePushProof).toBe('function');
    expect(typeof Passflow.prototype.getDeviceId).toBe('function');
    expect(DEVICE_ID_HEADER_KEY).toBe('X-Passflow-DeviceId');
  });
});
