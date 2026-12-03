/**
 * Device-key proofs against a running Passflow server (v0.137.0 or later).
 *
 * Opt-in: set INTEGRATION_TEST_DEVICE_KEY_URL to the server's URL and, when it differs from the
 * in-memory config's, INTEGRATION_TEST_MANAGEMENT_KEY. One `Passflow` with `deviceKey: true` signs
 * up, sets up TOTP, signs in again through the second factor (which enrols the key), then refreshes
 * with a valid proof, without one, and with a counter that did not rise.
 */
import 'fake-indexeddb/auto';
import { webcrypto } from 'node:crypto';
import { URLSearchParams as NativeURLSearchParams } from 'node:url';
import { IDBFactory } from 'fake-indexeddb';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { DeviceKeyErrorId } from '../../lib/device-key';
import { createDeviceKeyStore } from '../../lib/device-key/store';
import { Passflow } from '../../lib/passflow';
import { type ErrorPayload, PassflowEvent } from '../../lib/store';
import { TokenType } from '../../lib/token';
import { totp } from '../helpers/totp';

const url = process.env.INTEGRATION_TEST_DEVICE_KEY_URL;
const managementKey = process.env.INTEGRATION_TEST_MANAGEMENT_KEY ?? 'test-management-key';
const SCOPES = ['id', 'offline', 'email', 'openid'];

async function createPasswordApp(): Promise<string> {
  const response = await fetch(`${url}/management/apps/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Passflow-Key': managementKey },
    body: JSON.stringify({
      name: `sdk-device-key-${Date.now()}`,
      type: 'spa',
      active: true,
      offline: true,
      registration_allowed: true,
      redirect_urls: [window.location.origin],
      origins: [window.location.origin],
      auth_strategies: [{ type: 'internal', strategy: { identity: 'email', challenge: 'password', transport: 'none' } }],
      // A user's TOTP is asked for at sign-in only when the app's policy allows a second factor.
      two_factor_settings: { policy: 'optional' },
    }),
  });
  expect(response.status).toBe(200);
  return (await response.json()).id;
}

const sdks: Passflow[] = [];

beforeEach(() => {
  vi.stubGlobal('URLSearchParams', NativeURLSearchParams);
  vi.stubGlobal('crypto', webcrypto);
  vi.stubGlobal('indexedDB', new IDBFactory());
});

afterEach(() => {
  for (const sdk of sdks.splice(0)) sdk.dispose();
  vi.unstubAllGlobals();
});

describe.skipIf(!url)('device-key proofs against a live server', () => {
  test('enrol after TOTP, refresh with a proof, refused without one, key.reused on a counter that did not rise', async () => {
    const appId = await createPasswordApp();
    const prefix = `device-key-${Date.now()}`;
    const store = createDeviceKeyStore(`${prefix}_passflow_device_key`);
    const passflow = new Passflow({
      url,
      appId,
      keyStoragePrefix: prefix,
      parseQueryParams: false,
      refreshCoordination: 'none',
      scopes: SCOPES,
      deviceKey: true,
    });
    sdks.push(passflow);
    const events: Array<{ event: PassflowEvent; payload: unknown }> = [];
    passflow.subscribe({ onAuthChange: (event, payload) => events.push({ event, payload }) });
    const errors = () => events.filter((e) => e.event === PassflowEvent.Error).map((e) => e.payload as ErrorPayload);

    const email = `device-key-${Date.now()}@example.com`;
    const password = `Aa1!${crypto.randomUUID()}`;

    // 1. Sign up, then set up TOTP on the signed-in session.
    await passflow.signUp({ user: { email, password } });
    const setup = await passflow.beginTwoFactorSetup();
    expect(setup.secret).toBeTruthy();
    const setupAt = Date.now();
    await passflow.confirmTwoFactorSetup(totp(setup.secret, setupAt));

    // 2. Sign in again through the second factor: the key is created and enrolled.
    await passflow.logOut();
    const first = await passflow.signIn({ email, password });
    expect(first.tfa_token).toBeTruthy();
    // The next 30 s step, so the setup code is not used twice; the server accepts one step of drift.
    await passflow.verifyTwoFactor(totp(setup.secret, setupAt + 30_000));

    const enrolled = await store.read();
    expect(enrolled?.enrolled).toBe(true);
    expect(errors().filter((e) => e.operation === 'device-key.enrol')).toEqual([]);

    // 3. A refresh with a valid proof succeeds and issues a new refresh token.
    const counterBefore = (await store.read())?.counter ?? 0;
    const refreshBefore = passflow.getToken(TokenType.refresh_token);
    await passflow.refreshToken();
    const refreshAfter = passflow.getToken(TokenType.refresh_token);
    expect(refreshAfter).toBeTruthy();
    expect(refreshAfter).not.toBe(refreshBefore);
    expect((await store.read())?.counter).toBeGreaterThan(counterBefore);

    // 4. The bound session refuses a refresh without a proof, and keeps the token.
    const raw = await fetch(`${url}/auth/refresh`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${refreshAfter}`,
        'X-Passflow-DeviceID': passflow.getDeviceId(),
        'X-Passflow-ClientID': appId,
      },
      body: JSON.stringify({ scopes: SCOPES }),
    });
    expect(raw.status).toBe(401);
    expect((await raw.json()).error?.id).toBe(DeviceKeyErrorId.proofRequired);
    expect(passflow.getToken(TokenType.refresh_token)).toBe(refreshAfter);

    // 5. Rewind the counter to its value before step 3: the next proof repeats step 3's counter.
    const current = await store.read();
    if (!current) throw new Error('the enrolled key disappeared');
    await store.clear();
    await store.ensure(async () => ({ keyPair: current.keyPair, jwk: current.jwk }));
    await store.markEnrolled();
    for (let i = 0; i < counterBefore; i += 1) await store.next();
    expect((await store.read())?.counter).toBe(counterBefore);

    const replay = await passflow.refreshToken().then(
      () => undefined,
      (error: unknown) => error,
    );

    expect(replay).toMatchObject({ id: DeviceKeyErrorId.keyReused });
    expect(events.filter((e) => e.event === PassflowEvent.SessionExpired)).toHaveLength(1);
    expect(errors().filter((e) => e.code === DeviceKeyErrorId.keyReused)).toHaveLength(1);
    expect(passflow.getToken(TokenType.refresh_token)).toBeUndefined();
    expect(passflow.getToken(TokenType.access_token)).toBeUndefined();
    expect(await store.read()).toBeUndefined();
  }, 60_000);
});
