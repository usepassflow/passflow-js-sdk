// @vitest-environment jsdom
import { IDBFactory } from 'fake-indexeddb';
import { expect, test, vi } from 'vitest';
import { cookie, expectCookie, jwt, ok, REFRESH, world } from './wire';

test('REQ-2 REQ-5 sends a proof with an enrolled device’s cookie refresh', async () => {
  vi.stubGlobal('indexedDB', new IDBFactory());
  const h = world();
  const t = h.open({ deviceKey: true });
  const enrol = '/user/device/key';
  const challenge = '/auth/device/challenge';
  h.reply(challenge, ok({ challenge: 'device-enrol-challenge', expires_in: 120 }));
  h.reply(enrol, ok({ status: 'ok' }));
  await h.signIn(t, jwt(), { refresh_challenge: 'device-refresh-challenge' });
  await t.sdk.enrolDeviceKey();
  h.reply(REFRESH, ok(cookie(jwt({ jti: 'device-refreshed' }))));

  await t.sdk.refreshToken();

  expect(h.wire(enrol)).toHaveLength(1);
  expectCookie(h.wire(enrol)[0]);
  expect(h.wire(REFRESH)).toHaveLength(1);
  const [sent] = h.wire(REFRESH);
  expectCookie(sent);
  expect(sent?.headers.get('X-Passflow-Device-Proof')).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);
});
