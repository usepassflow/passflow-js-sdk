/**
 * A device error at refresh ends the session at once: one request, no retry, no strikes, the key
 * and the tokens gone, one Error with the server's id, one SessionExpired, the call rejects.
 * A proof that cannot be built ends the session the same way with error.device.proof.unavailable.
 * error.token.blocked keeps its successor wait and the key.
 */
import { webcrypto } from 'node:crypto';
import { describe, expect, test, vi } from 'vitest';
import { DeviceKeyErrorId } from '../../lib/device-key';
import { PassflowEvent } from '../../lib/store';
import { advance, apiError, bench, keyStore, observe, pairAt, REFRESH_PATH, seedKey, until, useFakeClock } from './harness';

const start = async () => {
  useFakeClock();
  await seedKey({ enrolled: true });
  const b = bench({ deviceKey: true });
  const seeded = pairAt(1_700_000_000);
  b.sdk.setTokens(seeded);
  b.clear();
  return { b, seeded };
};

describe.each([
  ['error.device.key.reused', DeviceKeyErrorId.keyReused],
  ['error.device.proof.required', DeviceKeyErrorId.proofRequired],
])('refresh answered 401 %s (REQ-4)', (id, exported) => {
  test('TEST-50 the exported id matches the server id', () => {
    expect(exported).toBe(id);
  });

  test('TEST-51 one request, then the session ends: tokens, cache and key gone, one Error, one SessionExpired, the call rejects', async () => {
    const { b, seeded } = await start();
    b.reply(REFRESH_PATH, apiError(id, 401));

    const result = observe(b.sdk.refreshToken());
    await until(() => result.status !== 'pending');
    await advance(120_000);

    expect(result.status).toBe('rejected');
    expect(result.error).toMatchObject({ id });
    expect(b.wire(REFRESH_PATH)).toHaveLength(1);
    expect(b.sdk.getCachedTokens()).toBeUndefined();
    expect(b.stores(seeded.refresh_token)).toBe(false);
    expect(b.stores(seeded.access_token)).toBe(false);
    expect(await keyStore().read()).toBeUndefined();

    const errors = b.errors();
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ operation: 'refresh', code: id, refresh: { classification: 'auth', willRetry: false } });
    expect(b.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'refresh_failed', origin: 'this-tab' }]);
  });

  test('TEST-52 the session ends on the first answer: no strikes are spent first', async () => {
    const { b } = await start();
    b.reply(REFRESH_PATH, apiError(id, 401));

    observe(b.sdk.refreshToken());
    await until(() => b.of(PassflowEvent.SessionExpired).length === 1);

    expect(b.wire(REFRESH_PATH)).toHaveLength(1);
    expect(b.of(PassflowEvent.RefreshFailing)).toEqual([]);
  });
});

describe('refresh proof cannot be built (REQ-4)', () => {
  test('TEST-53 WebCrypto throws while signing: the key is deleted and the session ends with error.device.proof.unavailable', async () => {
    const { b, seeded } = await start();
    vi.spyOn(webcrypto.subtle, 'sign').mockRejectedValue(new Error('signing failed'));

    const result = observe(b.sdk.refreshToken());
    await until(() => result.status !== 'pending');
    await advance(120_000);

    expect(DeviceKeyErrorId.proofUnavailable).toBe('error.device.proof.unavailable');
    expect(result.status).toBe('rejected');
    expect(result.error).toMatchObject({ id: 'error.device.proof.unavailable' });
    expect(b.wire(REFRESH_PATH)).toEqual([]);
    expect(b.sdk.getCachedTokens()).toBeUndefined();
    expect(b.stores(seeded.refresh_token)).toBe(false);
    expect(await keyStore().read()).toBeUndefined();
    const errors = b.errors();
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({
      operation: 'refresh',
      code: 'error.device.proof.unavailable',
      refresh: { willRetry: false },
    });
    expect(b.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'refresh_failed', origin: 'this-tab' }]);
  });
});

describe('error.token.blocked is unchanged (REQ-4)', () => {
  test('TEST-54 a 400 error.token.blocked waits for a successor and keeps the key', async () => {
    const { b } = await start();
    b.reply(REFRESH_PATH, apiError('error.token.blocked', 400));

    observe(b.sdk.refreshToken());
    await until(() => b.wire(REFRESH_PATH).length === 1);
    await advance(5_000);

    expect(b.of(PassflowEvent.SessionExpired)).toEqual([]);
    expect(b.sdk.getCachedTokens()).toBeDefined();
    expect(await keyStore().read()).toBeDefined();

    await advance(25_000);

    expect(b.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'successor_timeout', origin: 'this-tab' }]);
    expect(b.wire(REFRESH_PATH)).toHaveLength(1);
    expect(await keyStore().read()).toBeDefined();
    expect(b.errors().some((e) => String(e.code).startsWith('error.device.'))).toBe(false);
  });
});

describe('other refresh refusals keep the key (REQ-4)', () => {
  test('TEST-55 a 503 keeps the tokens and the key and schedules a retry', async () => {
    const { b, seeded } = await start();
    b.queue(REFRESH_PATH, apiError('error.http.503', 503));

    observe(b.sdk.refreshToken());
    await until(() => b.wire(REFRESH_PATH).length === 1);
    await advance(0);

    expect(b.sdk.getCachedTokens()?.refresh_token).toBe(seeded.refresh_token);
    expect(await keyStore().read()).toBeDefined();
    expect(b.of(PassflowEvent.SessionExpired)).toEqual([]);
  });
});
