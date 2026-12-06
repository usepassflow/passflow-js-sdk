/**
 * Sign-in with the option on: an enrolled key asks for a fresh device challenge and signs a
 * `sign_in` proof over it; no enrolled key sends neither. A failed challenge or signature lets the
 * sign-in go without a proof and keeps the key.
 */
import { webcrypto } from 'node:crypto';
import { describe, expect, test, vi } from 'vitest';
import {
  apiError,
  bench,
  CHALLENGE_PATH,
  CREDENTIALS,
  DEVICE_ID_HEADER,
  decodeProof,
  keyStore,
  LOGIN_PATH,
  networkDown,
  PASSKEY_COMPLETE_PATH,
  pairAt,
  proofOf,
  seedKey,
  verifyProof,
} from './harness';

type Flow = { name: string; path: string; run: (b: ReturnType<typeof bench>) => Promise<unknown> };

const SECURITY_KEY_COMPLETE_PATH = '/auth/webauthn/authenticate/complete';
const securityKeySignIn = (b: ReturnType<typeof bench>) => {
  b.reply('/auth/webauthn/authenticate/start', { challenge_id: 'sk-auth', publicKey: { challenge: 'ch', rpId: 'rp' } });
  b.reply(SECURITY_KEY_COMPLETE_PATH, () => ({ ...pairAt(1_700_000_000) }));
  return b.sdk.securityKeyAuthenticate({ email: CREDENTIALS.email, relying_party_id: 'rp' });
};

const FLOWS: Flow[] = [
  { name: 'password signIn', path: LOGIN_PATH, run: (b) => b.sdk.signIn(CREDENTIALS) },
  {
    name: 'passkeyAuthenticate',
    path: PASSKEY_COMPLETE_PATH,
    run: (b) => b.sdk.passkeyAuthenticate({ relying_party_id: 'rp' } as never),
  },
  { name: 'securityKeyAuthenticate', path: SECURITY_KEY_COMPLETE_PATH, run: securityKeySignIn },
];

describe.each(FLOWS)('$name with the option on (REQ-2)', ({ path, run }) => {
  test('TEST-60 enrolled: a device challenge goes first, then the sign-in with a sign_in proof over that challenge', async () => {
    const store = await seedKey({ enrolled: true });
    const before = await store.read();
    const b = bench({ deviceKey: true });

    await run(b);

    const challengeAt = b.requests.findIndex((r) => r.path === CHALLENGE_PATH);
    const signInAt = b.requests.findIndex((r) => r.path === path);
    expect(b.wire(CHALLENGE_PATH)).toHaveLength(1);
    expect(b.wire(CHALLENGE_PATH)[0]?.method).toBe('POST');
    expect(challengeAt).toBeGreaterThanOrEqual(0);
    expect(challengeAt).toBeLessThan(signInAt);
    const sent = b.wire(path)[0];
    const proof = proofOf(sent) as string;
    expect(proof).toBeDefined();
    const { header, payload } = decodeProof(proof);
    expect(payload).toMatchObject({ jti: 'challenge-1', use: 'sign_in', did: sent?.headers[DEVICE_ID_HEADER] });
    expect(payload.ctr).toBe((before?.counter ?? 0) + 1);
    expect(header.jwk).toEqual(before?.jwk);
    expect(await verifyProof(proof)).toBe(true);
  });

  test('TEST-61 two sign-ins use two fresh challenges and rising counters', async () => {
    await seedKey({ enrolled: true });
    const b = bench({ deviceKey: true });

    await run(b);
    await run(b);

    const payloads = b.wire(path).map((r) => decodeProof(proofOf(r) as string).payload);
    expect(payloads.map((p) => p.jti)).toEqual(['challenge-1', 'challenge-2']);
    expect(Number(payloads[1]?.ctr)).toBeGreaterThan(Number(payloads[0]?.ctr));
  });

  test('TEST-62 no key: no device challenge and no proof', async () => {
    const b = bench({ deviceKey: true });

    await run(b);

    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(proofOf(b.wire(path)[0])).toBeUndefined();
    expect(await keyStore().read()).toBeUndefined();
  });

  test('TEST-63 a key that is not enrolled: no device challenge and no proof', async () => {
    await seedKey({ enrolled: false });
    const b = bench({ deviceKey: true });

    await run(b);

    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(proofOf(b.wire(path)[0])).toBeUndefined();
  });

  test.each([
    ['a 501', apiError('error.not.implemented', 501)],
    ['a 429', apiError('error.rate_limited', 429)],
    ['a network error', networkDown],
  ])('TEST-64 the challenge fails with %s: the sign-in goes without a proof and the key is kept', async (_name, failure) => {
    const store = await seedKey({ enrolled: true });
    const before = await store.read();
    const b = bench({ deviceKey: true });
    b.reply(CHALLENGE_PATH, failure);

    await run(b);

    expect(b.wire(path)).toHaveLength(1);
    expect(proofOf(b.wire(path)[0])).toBeUndefined();
    const after = await store.read();
    expect(after?.jwk).toEqual(before?.jwk);
    expect(after?.enrolled).toBe(true);
    expect(b.sdk.getCachedTokens()).toBeDefined();
  });

  test('TEST-65 signing fails: the sign-in goes without a proof and the key is kept', async () => {
    const store = await seedKey({ enrolled: true });
    const b = bench({ deviceKey: true });
    vi.spyOn(webcrypto.subtle, 'sign').mockRejectedValue(new Error('signing failed'));

    await run(b);

    expect(b.wire(path)).toHaveLength(1);
    expect(proofOf(b.wire(path)[0])).toBeUndefined();
    expect((await store.read())?.enrolled).toBe(true);
    expect(b.sdk.getCachedTokens()).toBeDefined();
  });
});
