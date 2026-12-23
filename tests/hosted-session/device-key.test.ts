import { expect, test, vi } from 'vitest';
import { PassflowError, PassflowEvent } from '../../lib';
import {
  APP_ID,
  apiError,
  bench,
  CHALLENGE_PATH,
  CREDENTIALS,
  decodeProof,
  ENROL_PATH,
  keyStore,
  LOGIN_PATH,
  PENDING_2FA,
  proofOf,
  VERIFY_2FA_PATH,
} from '../device-key/harness';
import { HOSTED, INFO, INFO_BODY, SESSION_APP, UNSUPPORTED } from './harness';
import { FORM_POST, factors } from './sign-in-paths';

const SETTINGS = '/app/settings';
const REUSED = 'error.device.key.reused';
const OTP = '123456';

function start(info: Omit<typeof INFO_BODY, 'app_id'> & { app_id?: string } = INFO_BODY) {
  vi.useRealTimers();
  const b = bench({ deviceKey: true, config: { hostedSession: true } });
  b.reply(SETTINGS, { id: APP_ID, pkce_enabled: false });
  b.reply(INFO, info);
  b.reply(LOGIN_PATH, PENDING_2FA);
  b.reply(VERIFY_2FA_PATH, { success: true, ...HOSTED });
  return b;
}

function assertPaths(b: ReturnType<typeof start>, paths: string[]) {
  const requests = b.requests.map((request) => request.path);
  expect(
    requests.filter((path) => path !== SETTINGS),
    'Unexpected device-key requests: ' + requests.join(', '),
  ).toEqual(paths);
}

function enrolErrors(b: ReturnType<typeof start>) {
  return b.errors().filter((event) => event.operation === 'device-key.enrol');
}

test.each(factors)('REQ-13 REQ-14 $name enrols for the session app after SignIn', async (factor) => {
  const b = start();
  const writes: unknown[] = [];
  for (const method of ['put', 'add'] as const) {
    const original = IDBObjectStore.prototype[method];
    vi.spyOn(IDBObjectStore.prototype, method).mockImplementation(function (this: IDBObjectStore, value, key) {
      writes.push(value);
      return original.call(this, value, key);
    });
  }
  const timeline: string[] = [];
  b.sdk.subscribe({
    onAuthChange(event) {
      if (event !== PassflowEvent.SignIn) return;
      expect(b.sdk.isAuthenticated()).toBe(true);
      timeline.push('SignIn');
    },
  });
  b.reply(INFO, () => {
    timeline.push('info');
    return INFO_BODY;
  });
  b.reply(ENROL_PATH, () => {
    timeline.push('enrol');
    return { status: 'ok' };
  });
  b.reply(factor.path, { success: true, ...HOSTED });
  await b.sdk.signIn(CREDENTIALS);
  expect(b.wire(CHALLENGE_PATH)).toEqual([]);
  await expect(factor.run(b)).resolves.toMatchObject(HOSTED);
  expect(timeline).toEqual(['info', 'SignIn', 'enrol']);
  assertPaths(b, [LOGIN_PATH, factor.path, INFO, CHALLENGE_PATH, ENROL_PATH]);
  for (const path of [CHALLENGE_PATH, ENROL_PATH]) {
    const request = b.wire(path)[0];
    expect(request?.headers['x-passflow-clientid']).toBe(SESSION_APP);
    expect(request?.headers['x-passflow-csrf']).toBe('1');
    expect(request?.headers['x-passflow-deviceid']).toEqual(expect.any(String));
    expect(request?.headers.authorization).toBeUndefined();
    expect(request?.withCredentials).toBe(true);
  }
  const proof = (b.wire(ENROL_PATH)[0]!.data as { proof: string }).proof;
  expect(decodeProof(proof).payload).toMatchObject({ use: 'enrol' });
  expect(writes.length).toBeGreaterThan(0);
  const record = await keyStore().read();
  expect(record?.enrolled).toBe(true);
  expect(record?.keyPair.privateKey.extractable).toBe(false);

  b.clear();
  b.reply(LOGIN_PATH, HOSTED);
  await b.sdk.signIn(CREDENTIALS);
  expect(b.wire(CHALLENGE_PATH)[0]?.headers['x-passflow-clientid']).toBe(APP_ID);
  expect(b.wire(LOGIN_PATH)[0]?.headers['x-passflow-clientid']).toBe(APP_ID);
  expect(decodeProof(proofOf(b.wire(LOGIN_PATH)[0])!).payload).toMatchObject({ use: 'sign_in' });
  expect(await b.sdk.getAppSettings()).toMatchObject({ id: APP_ID });
  assertPaths(b, [CHALLENGE_PATH, LOGIN_PATH, INFO]);
});

test('REQ-3 enrolDeviceKey without a session app rejects locally', async () => {
  const { app_id: _appId, ...info } = INFO_BODY;
  const b = start(info);
  const state = await b.sdk.hostedSession!.refresh();
  expect(state).toMatchObject({ status: 'signed-in' });
  b.clear();

  const result = b.sdk.enrolDeviceKey();
  await expect(result).rejects.toBeInstanceOf(PassflowError);
  await expect(result).rejects.toMatchObject({ id: UNSUPPORTED });
  expect(b.requests).toEqual([]);
});

test('REQ-14 no app id skips enrolment without emitting an error', async () => {
  const b = start({ ...INFO_BODY, app_id: undefined });
  await b.sdk.signIn(CREDENTIALS);
  await expect(b.sdk.verifyTwoFactor(OTP)).resolves.toMatchObject(HOSTED);
  assertPaths(b, [LOGIN_PATH, VERIFY_2FA_PATH, INFO]);
  expect(b.of(PassflowEvent.Error)).toEqual([]);
  expect(b.of(PassflowEvent.SignIn)).toHaveLength(1);
});

test('REQ-14 a parent answer does not enrol', async () => {
  const b = start();
  b.reply(VERIFY_2FA_PATH, { success: true, form_post: FORM_POST });
  await b.sdk.signIn(CREDENTIALS);
  await expect(b.sdk.verifyTwoFactor(OTP)).resolves.toMatchObject({ form_post: FORM_POST });
  assertPaths(b, [LOGIN_PATH, VERIFY_2FA_PATH]);
  expect(b.of(PassflowEvent.SignIn)).toEqual([]);
});

test.each([
  ['enrolment rejected', 'error.device.proof.invalid', 400],
  ['key reused', REUSED, 401],
] as const)('REQ-14 %s reports an error without rejecting the sign-in', async (_name, id, status) => {
  const b = start();
  b.reply(ENROL_PATH, apiError(id, status));
  await b.sdk.signIn(CREDENTIALS);
  await expect(b.sdk.verifyTwoFactor(OTP)).resolves.toMatchObject(HOSTED);
  assertPaths(b, [LOGIN_PATH, VERIFY_2FA_PATH, INFO, CHALLENGE_PATH, ENROL_PATH]);
  expect(b.of(PassflowEvent.SignIn)).toHaveLength(1);
  expect(enrolErrors(b)).toEqual([expect.objectContaining({ code: id })]);
  if (id === REUSED) {
    expect(await keyStore().read()).toBeUndefined();
    expect(b.sdk.hostedSession?.state).toEqual({ status: 'signed-out' });
    expect(b.sdk.isAuthenticated()).toBe(false);
  } else expect(b.sdk.isAuthenticated()).toBe(true);
});
