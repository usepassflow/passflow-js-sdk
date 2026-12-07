/**
 * Without `deviceKey: true` the SDK behaves exactly as before: no IndexedDB, no proof header, no
 * device challenge, `/auth/refresh` with today's arguments and credentials, no refresh challenge
 * stored. A key left in IndexedDB by an earlier opt-in run changes nothing.
 */
import { beforeEach, describe, expect, type MockInstance, test, vi } from 'vitest';
import { AuthAPI } from '../../lib/api/auth';
import {
  bench,
  CHALLENGE_PATH,
  CREDENTIALS,
  cookieAnswer,
  LOGIN_PATH,
  PASSKEY_COMPLETE_PATH,
  PROOF_HEADER,
  pairAt,
  REFRESH_PATH,
  seedKey,
  settle,
} from './harness';

describe.each<[string, boolean | undefined]>([
  ['deviceKey omitted', undefined],
  ['deviceKey: false', false],
])('option off (%s) — REQ-6', (_name, deviceKey) => {
  let open: MockInstance;

  beforeEach(async () => {
    // An enrolled key from an earlier run must not be used.
    await seedKey({ enrolled: true });
    open = vi.spyOn(indexedDB, 'open');
  });

  test('TEST-1 password sign-in: no proof header, no device challenge, no IndexedDB', async () => {
    const b = bench({ deviceKey });

    await b.sdk.signIn(CREDENTIALS);

    expect(b.wire(LOGIN_PATH)).toHaveLength(1);
    expect(b.wire(LOGIN_PATH)[0]?.headers[PROOF_HEADER]).toBeUndefined();
    expect(b.withProof()).toEqual([]);
    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });

  test('TEST-2 passkey sign-in: no proof header, no device challenge, no IndexedDB', async () => {
    const b = bench({ deviceKey });

    await b.sdk.passkeyAuthenticate({ relying_party_id: 'rp' } as never);

    expect(b.wire(PASSKEY_COMPLETE_PATH)).toHaveLength(1);
    expect(b.withProof()).toEqual([]);
    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });

  test('TEST-2b security-key sign-in: no proof header, no device challenge, no IndexedDB', async () => {
    const b = bench({ deviceKey });
    b.reply('/auth/webauthn/authenticate/start', { challenge_id: 'sk-auth', publicKey: { challenge: 'ch', rpId: 'rp' } });
    b.reply('/auth/webauthn/authenticate/complete', () => ({ ...pairAt(1_700_000_000) }));

    await b.sdk.securityKeyAuthenticate({ email: CREDENTIALS.email, relying_party_id: 'rp' });

    expect(b.wire('/auth/webauthn/authenticate/complete')).toHaveLength(1);
    expect(b.withProof()).toEqual([]);
    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });

  test('TEST-3 JSON refresh: refreshToken gets exactly (refresh, scopes, access); no withCredentials, no proof', async () => {
    const refreshToken = vi.spyOn(AuthAPI.prototype, 'refreshToken');
    const b = bench({ deviceKey });
    const seeded = pairAt(1_700_000_000);
    b.sdk.setTokens(seeded);

    await b.sdk.refreshToken();

    expect(refreshToken).toHaveBeenCalledTimes(1);
    const args = refreshToken.mock.calls[0] as unknown[];
    expect(args[0]).toBe(seeded.refresh_token);
    expect(args[1]).toEqual(seeded.scopes);
    expect(args[2]).toBe(seeded.access_token);
    expect(args.slice(3).every((arg) => arg === undefined)).toBe(true);
    const sent = b.wire(REFRESH_PATH);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.withCredentials).toBeFalsy();
    expect(sent[0]?.headers.authorization).toBe(`Bearer ${seeded.refresh_token}`);
    expect(b.withProof()).toEqual([]);
    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });

  test('TEST-4 cookie refresh: no proof header, no device argument, no IndexedDB', async () => {
    const refreshToken = vi.spyOn(AuthAPI.prototype, 'refreshToken');
    const b = bench({ deviceKey });
    b.reply(LOGIN_PATH, cookieAnswer('rc-signin'));
    b.reply(REFRESH_PATH, cookieAnswer('rc-refresh'));
    await b.sdk.signIn(CREDENTIALS);

    await b.sdk.refreshToken();

    expect(b.wire(REFRESH_PATH)).toHaveLength(1);
    expect(refreshToken.mock.calls[0]?.[4]).toBeUndefined();
    expect(b.withProof()).toEqual([]);
    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });

  test('TEST-5 a refresh_challenge in a token answer is not stored', async () => {
    const b = bench({ deviceKey });
    b.reply(LOGIN_PATH, { ...pairAt(1_700_000_000), refresh_challenge: 'rc-json-marker' });

    await b.sdk.signIn(CREDENTIALS);
    await settle();

    expect(b.stores('rc-json-marker')).toBe(false);
    expect([...b.items.keys()].filter((key) => key.includes('refresh_challenge'))).toEqual([]);
  });

  test('TEST-6 a completed second factor sends no enrolment and no challenge', async () => {
    const b = bench({ deviceKey });
    b.reply(LOGIN_PATH, { requires_2fa: true, tfa_token: 'tfa.jwt.token', challenge_id: 'c-1' });
    await b.sdk.signIn(CREDENTIALS);

    await b.sdk.verifyTwoFactor('123456');
    await settle();

    expect(b.wire('/user/device/key')).toEqual([]);
    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });

  test('TEST-7 enrolDeviceKey() rejects and tells the app to set deviceKey: true', async () => {
    const b = bench({ deviceKey });
    b.sdk.setTokens(pairAt(1_700_000_000));

    await expect(b.sdk.enrolDeviceKey()).rejects.toThrow(/deviceKey: true/);

    expect(b.wire('/user/device/key')).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });
});
