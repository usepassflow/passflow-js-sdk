/**
 * The proof is a compact JWS the server can verify: ES256 header with the public JWK, the five
 * documented claims, and a raw 64-byte r||s signature. The refresh challenge is base64url SHA-256.
 */
import { describe, expect, test } from 'vitest';
import { buildDeviceProof, refreshChallengeOf } from '../../lib/device-key/proof';
import { decodeProof, generateKey, sha256Base64Url, verifyProof } from './harness';

const input = async (overrides: Partial<Parameters<typeof buildDeviceProof>[0]> = {}) => {
  const { keyPair, jwk } = await generateKey();
  return {
    privateKey: keyPair.privateKey,
    jwk,
    jti: 'challenge-abc',
    ctr: 7,
    did: 'device-1',
    use: 'sign_in' as const,
    iat: 1_900_000_000,
    ...overrides,
  };
};

describe('buildDeviceProof (REQ-2)', () => {
  test('TEST-10 the header is exactly {alg: ES256, typ: pf-device-proof+jwt, jwk: public EC P-256 key}', async () => {
    const args = await input();

    const { header } = decodeProof(await buildDeviceProof(args));

    expect(header).toEqual({ alg: 'ES256', typ: 'pf-device-proof+jwt', jwk: args.jwk });
    expect(Object.keys(header.jwk as object).sort()).toEqual(['crv', 'kty', 'x', 'y']);
    expect(header.jwk).not.toHaveProperty('d');
  });

  test('TEST-11 the payload holds exactly jti, ctr, did, use and iat with the given values', async () => {
    const args = await input({ use: 'refresh', ctr: 42, jti: 'rc', did: 'dev-9', iat: 1_234_567_890 });

    const { payload } = decodeProof(await buildDeviceProof(args));

    expect(payload).toEqual({ jti: 'rc', ctr: 42, did: 'dev-9', use: 'refresh', iat: 1_234_567_890 });
  });

  test.each(['enrol', 'sign_in', 'refresh', 'push_enrol', 'push_info', 'push_approve', 'push_deny'] as const)(
    'TEST-12 REQ-1 a %s proof verifies with WebCrypto against its own header key',
    async (use) => {
      const proof = await buildDeviceProof(await input({ use }));

      expect(await verifyProof(proof)).toBe(true);
      expect(decodeProof(proof).payload.use).toBe(use);
    },
  );

  test('TEST-13 the signature is the raw 64-byte r||s, base64url without padding', async () => {
    const proof = await buildDeviceProof(await input());

    expect(decodeProof(proof).signature.byteLength).toBe(64);
    expect(proof).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  });

  test('TEST-14 a proof altered after signing no longer verifies', async () => {
    const proof = await buildDeviceProof(await input({ ctr: 1 }));
    const [h, , s] = proof.split('.');
    const forged = Buffer.from(
      JSON.stringify({ jti: 'challenge-abc', ctr: 2, did: 'device-1', use: 'sign_in', iat: 1_900_000_000 }),
    ).toString('base64url');

    expect(await verifyProof(`${h}.${forged}.${s}`)).toBe(false);
  });
});

describe('refreshChallengeOf (REQ-3)', () => {
  test('TEST-15 "abc" gives the known base64url SHA-256 vector, without padding', async () => {
    const challenge = await refreshChallengeOf('abc');

    expect(challenge).toBe('ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0');
    expect(challenge).not.toContain('=');
  });

  test.each(['eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1In0.sig', 'pässwörd-tökén ✓', ''])(
    'TEST-16 hashes the UTF-8 bytes of %j',
    async (token) => {
      expect(await refreshChallengeOf(token)).toBe(sha256Base64Url(token));
    },
  );
});
