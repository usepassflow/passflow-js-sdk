/**
 * The public names, the refresh classification of device errors, the stored refresh challenge,
 * and BFF mode ignoring the option.
 */
import { describe, expect, test, vi } from 'vitest';
import { PassflowError } from '../../lib/api/model';
import { DeviceKeyErrorId as ErrorIdFromDeviceKey, DEVICE_PROOF_HEADER_KEY as fromDeviceKey } from '../../lib/device-key';
import { DEVICE_PROOF_HEADER_KEY, DeviceKeyErrorId } from '../../lib/index';
import { BLOCKED_REFRESH_TOKEN_ID, classifyRefreshFailure, engineErrorId } from '../../lib/refresh/classify';
import { StorageManager } from '../../lib/storage';
import { FakeStorage } from '../storage/fake-storage';
import { bench, CHALLENGE_PATH, CREDENTIALS, LOGIN_PATH, pairAt, seedKey, settle } from './harness';

const passflowError = (id: string, status?: number) =>
  new PassflowError({ id, message: id, status: status as number, location: '/auth/refresh', time: '2026-12-03T00:00:00Z' });

const axiosBody = (status: number, id: string) => ({
  isAxiosError: true,
  message: 'Request failed',
  config: { url: '/auth/refresh', method: 'post' },
  response: { status, headers: {}, data: { error: { id } } },
});

describe('public names (REQ-4)', () => {
  test('TEST-90 DeviceKeyErrorId lists the four device ids, exported from the package root', () => {
    expect(DeviceKeyErrorId).toEqual({
      keyReused: 'error.device.key.reused',
      proofRequired: 'error.device.proof.required',
      stepUpRequired: 'error.device.key.step_up_required',
      proofUnavailable: 'error.device.proof.unavailable',
    });
    expect(ErrorIdFromDeviceKey).toEqual(DeviceKeyErrorId);
  });

  test('TEST-91 the proof header is X-Passflow-Device-Proof', () => {
    expect(DEVICE_PROOF_HEADER_KEY).toBe('X-Passflow-Device-Proof');
    expect(fromDeviceKey).toBe(DEVICE_PROOF_HEADER_KEY);
  });
});

describe('classifyRefreshFailure for device errors (REQ-4)', () => {
  test.each([
    ['error.device.key.reused / 401', passflowError('error.device.key.reused', 401)],
    ['error.device.proof.required / 401', passflowError('error.device.proof.required', 401)],
    ['error.device.proof.unavailable, no status', passflowError('error.device.proof.unavailable')],
    ['an unknown error.device.* id / 400', passflowError('error.device.something.new', 400)],
    ['error.device.key.reused at 503', passflowError('error.device.key.reused', 503)],
    ['error.device.key.reused, raw axios body', axiosBody(401, 'error.device.key.reused')],
  ])('TEST-92 %s is a terminal auth failure', (_name, error) => {
    expect(classifyRefreshFailure(error)).toMatchObject({ kind: 'auth', terminal: true });
  });

  test('TEST-93 error.token.blocked is still blocked, and other auth ids are not terminal', () => {
    expect(classifyRefreshFailure(passflowError(BLOCKED_REFRESH_TOKEN_ID, 400)).kind).toBe('blocked');
    expect(classifyRefreshFailure(passflowError('error.token.invalid.error', 400)).terminal).toBeFalsy();
    expect(classifyRefreshFailure(passflowError('error.unauthorized', 401)).terminal).toBeFalsy();
    expect(classifyRefreshFailure(axiosBody(403, 'error.dbsc.proof.required'))).toMatchObject({ kind: 'auth' });
    expect(classifyRefreshFailure(axiosBody(403, 'error.dbsc.proof.required')).terminal).toBeFalsy();
  });

  test('TEST-94 engineErrorId reads the id of a PassflowError', () => {
    expect(engineErrorId(passflowError('error.device.key.reused', 401))).toBe('error.device.key.reused');
  });
});

describe('stored refresh challenge (REQ-3)', () => {
  test('TEST-95 set, read back, and removed by deleteTokens()', () => {
    const storage = new FakeStorage();
    const manager = new StorageManager({ storage });
    manager.saveTokens({ access_token: 'a', refresh_token: 'r', id_token: 'i' });

    manager.setRefreshChallenge('rc-1');
    expect(manager.getRefreshChallenge()).toBe('rc-1');
    expect([...storage.data.values()]).toContain('rc-1');

    manager.deleteTokens();
    expect(manager.getRefreshChallenge()).toBeFalsy();
    expect([...storage.data.values()]).not.toContain('rc-1');
  });

  test('TEST-96 the key is per app, like the CSRF token of the cookie session it pairs with', () => {
    const storage = new FakeStorage();
    new StorageManager({ storage, prefix: 'myapp', appId: 'app-1' }).setRefreshChallenge('rc-2');

    const keys = [...storage.data.entries()].filter(([, value]) => value === 'rc-2').map(([key]) => key);
    expect(keys).toEqual(['passflow_refresh_challenge:app-1']);
  });

  test('TEST-97 option on: a JSON sign-in answer stores its refresh_challenge; sign-out removes it', async () => {
    const b = bench({ deviceKey: true });
    b.reply(LOGIN_PATH, { ...pairAt(1_700_000_000), refresh_challenge: 'rc-json-marker' });

    await b.sdk.signIn(CREDENTIALS);
    await settle();
    expect(b.stores('rc-json-marker')).toBe(true);

    await b.sdk.logOut();
    await settle();
    expect(b.stores('rc-json-marker')).toBe(false);
  });
});

describe('BFF mode ignores the option (REQ-6)', () => {
  test('TEST-98 an enrolled key is not used: no IndexedDB, no device challenge, no proof', async () => {
    await seedKey({ enrolled: true });
    const open = vi.spyOn(indexedDB, 'open');
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({ authenticated: true }) }));
    const b = bench({
      deviceKey: true,
      config: { tokenExchange: { enabled: true, callbackUrl: 'https://app.invalid/bff/callback' } },
    });

    await b.sdk.signIn(CREDENTIALS).catch(() => undefined);
    await settle();

    expect(b.wire(CHALLENGE_PATH)).toEqual([]);
    expect(b.withProof()).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });
});
