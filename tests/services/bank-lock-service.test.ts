/**
 * BankLockService: the security-key ceremonies run on the server's options exactly as answered,
 * the credential is posted as `{ response }`, a failed ceremony sends no complete, and the
 * list calls answer as documented.
 *
 * The service runs over a real BankLockAPI whose axios instance answers through a recording
 * adapter, and a mock platform whose passkey ceremonies are spies.
 */
import { beforeEach, describe, expect, test } from 'vitest';
import { BankLockAPI, BankLockService, PassflowError } from '../../lib';
import type { PlatformAdapter } from '../../lib/platform';
import { StorageManager } from '../../lib/storage';
import {
  type Answer,
  assertionCredential,
  attestationCredential,
  bodyOf,
  type Captured,
  capture,
  errorBody,
  queryOf,
  REQUEST_ID,
  sampleKey,
  sampleKeyStart,
  sampleList,
  sampleRequest,
  sampleSignStart,
  TENANT,
  where,
} from '../helpers/bank-lock-fixtures';
import { TEST_CONFIG } from '../helpers/fixtures';
import { createMockPlatform, type MockPlatform } from '../helpers/mock-platform';

const CONFIG = { ...TEST_CONFIG, url: 'https://passflow.example.test' };
const BASE = '/user/bank-lock';
const T = TENANT;
const R = REQUEST_ID;
const SIGN_START = `${BASE}/tenants/${T}/requests/${R}/sign/start`;
const SIGN_COMPLETE = `${BASE}/tenants/${T}/requests/${R}/sign/complete`;
const ADD_START = `${BASE}/keys/add/start`;
const ADD_COMPLETE = `${BASE}/keys/add/complete`;

const signedRequest = () => ({ ...sampleRequest(), state: 'waiting' as const });

const answers = (config: Captured): Answer => {
  const { method, path } = where(config);
  if (path === SIGN_START) return { status: 200, data: sampleSignStart() };
  if (path === SIGN_COMPLETE) return { status: 200, data: signedRequest() };
  if (path === ADD_START) return { status: 200, data: sampleKeyStart() };
  if (path === ADD_COMPLETE) return { status: 201, data: sampleKey() };
  if (path === `${BASE}/keys` && method === 'GET') return { status: 200, data: { keys: [sampleKey()] } };
  if (method === 'DELETE') return { status: 204, data: '' };
  if (path.endsWith('/requests')) return { status: 200, data: sampleList() };
  return { status: 200, data: sampleRequest() };
};

let platform: MockPlatform & PlatformAdapter;
let api: BankLockAPI;
let requests: Captured[];
let service: BankLockService;

const paths = () => requests.map((c) => where(c).path);

beforeEach(() => {
  localStorage.clear();
  platform = createMockPlatform();
  platform.passkeys.startAuthentication.mockResolvedValue(assertionCredential());
  platform.passkeys.startRegistration.mockResolvedValue(attestationCredential());
  api = new BankLockAPI(CONFIG, new StorageManager({ prefix: '' }));
  requests = capture(api, answers);
  service = new BankLockService(api, platform);
});

describe('sign', () => {
  test('REQ-20 sign starts, passes public_key unchanged to startAuthentication, and posts the credential', async () => {
    const result = await service.sign(T, R);

    expect(platform.passkeys.startAuthentication).toHaveBeenCalledTimes(1);
    const [options] = platform.passkeys.startAuthentication.mock.calls[0];
    expect(options).toEqual(sampleSignStart().public_key);
    expect(options.hints).toEqual(['security-key']);
    expect(options.allowCredentials).toEqual(sampleSignStart().public_key.allowCredentials);
    expect(options.userVerification).toBe('required');
    expect(options.timeout).toBe(300000);
    expect(options).not.toHaveProperty('publicKey');

    expect(paths()).toEqual([SIGN_START, SIGN_COMPLETE]);
    expect(where(requests[0]).method).toBe('POST');
    expect(bodyOf(requests[0])).toEqual({});
    expect(where(requests[1]).method).toBe('POST');
    expect(bodyOf(requests[1])).toEqual({ response: assertionCredential() });
    expect(result).toEqual(signedRequest());
  });

  test('REQ-21 finishSign passes the given public_key object itself, sends no sign start, and leaves the start untouched', async () => {
    const start = sampleSignStart();
    const snapshot = structuredClone(start);

    const result = await service.finishSign(T, R, start);

    expect(platform.passkeys.startAuthentication).toHaveBeenCalledTimes(1);
    expect(platform.passkeys.startAuthentication.mock.calls[0][0]).toBe(start.public_key);
    expect(start).toEqual(snapshot);
    expect(paths()).toEqual([SIGN_COMPLETE]);
    expect(bodyOf(requests[0])).toEqual({ response: assertionCredential() });
    expect(result).toEqual(signedRequest());
  });

  test('REQ-21 startSign sends the sign start and resolves with its answer', async () => {
    await expect(service.startSign(T, R)).resolves.toEqual(sampleSignStart());
    expect(paths()).toEqual([SIGN_START]);
    expect(platform.passkeys.startAuthentication).not.toHaveBeenCalled();
  });
});

describe('addKey', () => {
  test('REQ-22 addKey(name) passes public_key unchanged to startRegistration and posts { name, response }', async () => {
    const key = await service.addKey('Desk key');

    expect(platform.passkeys.startRegistration).toHaveBeenCalledTimes(1);
    const [options] = platform.passkeys.startRegistration.mock.calls[0];
    expect(options).toEqual(sampleKeyStart().public_key);
    expect(options.user.id).toBe('dXNlci0xLWJhc2U2NHVybA');
    expect(options.attestation).toBe('direct');
    expect(options.excludeCredentials).toEqual(sampleKeyStart().public_key.excludeCredentials);
    expect(options.hints).toEqual(['security-key']);
    expect(options).not.toHaveProperty('publicKey');

    expect(paths()).toEqual([ADD_START, ADD_COMPLETE]);
    expect(bodyOf(requests[0])).toEqual({ name: 'Desk key' });
    expect(bodyOf(requests[1])).toEqual({ name: 'Desk key', response: attestationCredential() });
    expect(key).toEqual(sampleKey());
  });

  test('REQ-22 addKey() without a name posts {} then { response }', async () => {
    await service.addKey();

    expect(paths()).toEqual([ADD_START, ADD_COMPLETE]);
    expect(bodyOf(requests[0])).toEqual({});
    expect(bodyOf(requests[1])).toEqual({ response: attestationCredential() });
  });
});

describe('ceremony failures', () => {
  test.each([
    ['finishSign', (s: BankLockService) => s.finishSign(T, R, sampleSignStart())],
    ['sign', (s: BankLockService) => s.sign(T, R)],
    ['addKey', (s: BankLockService) => s.addKey('Desk key')],
  ])('REQ-23 %s without platform passkeys rejects before any request', async (_name, call) => {
    const bare = createMockPlatform({ passkeys: undefined } as never);
    const noPasskeys = new BankLockService(api, bare);

    await expect(call(noPasskeys)).rejects.toThrow('Passkeys are not supported on this platform');
    expect(requests).toHaveLength(0);
  });

  test.each([
    ['finishSign', (s: BankLockService) => s.finishSign(T, R, sampleSignStart())],
    ['sign', (s: BankLockService) => s.sign(T, R)],
  ])('REQ-24 %s rejects and sends no sign complete when startAuthentication resolves undefined', async (_name, call) => {
    platform.passkeys.startAuthentication.mockResolvedValue(undefined);

    await expect(call(service)).rejects.toThrow('Security key signature was not completed');
    expect(paths()).not.toContain(SIGN_COMPLETE);
  });

  test('REQ-24 addKey rejects and sends no add complete when startRegistration resolves undefined', async () => {
    platform.passkeys.startRegistration.mockResolvedValue(undefined);

    await expect(service.addKey('Desk key')).rejects.toThrow('Security key registration was not completed');
    expect(paths()).toEqual([ADD_START]);
  });

  test.each([
    ['finishSign', (s: BankLockService) => s.finishSign(T, R, sampleSignStart())],
    ['sign', (s: BankLockService) => s.sign(T, R)],
  ])('REQ-25 %s passes the ceremony rejection through and sends no sign complete', async (_name, call) => {
    const cancelled = new DOMException('The operation was cancelled.', 'NotAllowedError');
    platform.passkeys.startAuthentication.mockRejectedValue(cancelled);

    await expect(call(service)).rejects.toBe(cancelled);
    expect(paths()).not.toContain(SIGN_COMPLETE);
  });

  test('REQ-25 addKey passes the ceremony rejection through and sends no add complete', async () => {
    const cancelled = new DOMException('The operation was cancelled.', 'NotAllowedError');
    platform.passkeys.startRegistration.mockRejectedValue(cancelled);

    await expect(service.addKey('Desk key')).rejects.toBe(cancelled);
    expect(paths()).toEqual([ADD_START]);
  });

  test('REQ-12 a refused sign start rejects with the PassflowError and runs no ceremony', async () => {
    requests = capture(api, () => ({ status: 400, data: errorBody('error.banklock.origin.not_allowed', 400) }));

    await expect(service.sign(T, R)).rejects.toMatchObject({ id: 'error.banklock.origin.not_allowed', status: 400 });
    await expect(service.sign(T, R)).rejects.toBeInstanceOf(PassflowError);
    expect(platform.passkeys.startAuthentication).not.toHaveBeenCalled();
  });
});

describe('pass-through calls', () => {
  test('REQ-26 listKeys resolves with the keys array', async () => {
    await expect(service.listKeys()).resolves.toEqual([sampleKey()]);
    expect(where(requests[0])).toMatchObject({ method: 'GET', path: `${BASE}/keys` });
  });

  test('REQ-26 listKeys resolves with an empty array when there are no keys', async () => {
    requests = capture(api, () => ({ status: 200, data: { keys: [] } }));
    await expect(service.listKeys()).resolves.toEqual([]);
  });

  test('REQ-27 listRequests returns the page as answered and does not follow next_cursor', async () => {
    await expect(service.listRequests(T, { open: true })).resolves.toEqual(sampleList());
    expect(requests).toHaveLength(1);
    expect(queryOf(requests[0])).toEqual({ open: 'true' });
  });

  test('REQ-27 getRequest, cancelRequest, veto and deleteKey send the same requests as the API', async () => {
    await expect(service.getRequest(T, R)).resolves.toEqual(sampleRequest());
    await expect(service.cancelRequest(T, R)).resolves.toEqual(sampleRequest());
    await expect(service.veto(T, R)).resolves.toEqual(sampleRequest());
    await expect(service.deleteKey('key-1')).resolves.toBeUndefined();

    expect(requests.map((c) => [where(c).method, where(c).path])).toEqual([
      ['GET', `${BASE}/tenants/${T}/requests/${R}`],
      ['POST', `${BASE}/tenants/${T}/requests/${R}/cancel`],
      ['POST', `${BASE}/tenants/${T}/requests/${R}/veto`],
      ['DELETE', `${BASE}/keys/key-1`],
    ]);
    expect(bodyOf(requests[1])).toEqual({});
    expect(bodyOf(requests[2])).toEqual({});
  });
});
