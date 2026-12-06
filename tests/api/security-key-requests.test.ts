/**
 * Security keys on the wire: method, path and body of every security-key route, and the passkey
 * add start body. Auth routes run through the real AuthAPI and stop at a capturing adapter; the
 * signed-in user's routes run through a real Passflow over a stubbed axios transport.
 */
import type { AxiosAdapter, InternalAxiosRequestConfig } from 'axios';
import { beforeEach, describe, expect, expectTypeOf, test } from 'vitest';
import {
  type AppSettings,
  AuthAPI,
  OS,
  type PassflowSecurityKeyAuthenticateStartPayload,
  type PassflowSecurityKeyRegisterStartPayload,
  type SecurityKeysSetting,
} from '../../lib/api';
import { StorageManager } from '../../lib/storage';
import { harness, NO_BOT_MODE } from '../anti-bot/harness';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';

const PROOF = 'x-passflow-device-proof';
const REGISTRATION = { id: 'reg-id', rawId: 'reg-id', type: 'public-key', response: {} } as never;
const ASSERTION = { id: 'auth-id', rawId: 'auth-id', type: 'public-key', response: {} } as never;
const START = { challenge_id: 'sk-1', publicKey: { user: { id: 'uid', name: 'u', displayName: 'u' }, challenge: 'ch' } };

const bodyOf = (request: InternalAxiosRequestConfig | undefined): Record<string, unknown> =>
  typeof request?.data === 'string' ? JSON.parse(request.data) : (request?.data ?? {});
const pathOf = (request: InternalAxiosRequestConfig | undefined) => new URL(request?.url ?? '', 'https://api.example').pathname;
const headerOf = (request: InternalAxiosRequestConfig | undefined, name: string) => {
  const raw = request?.headers as unknown as { toJSON?: () => Record<string, unknown> } | undefined;
  const flat = typeof raw?.toJSON === 'function' ? raw.toJSON() : { ...(raw ?? {}) };
  const hit = Object.entries(flat).find(([k]) => k.toLowerCase() === name);
  return hit?.[1] === undefined || hit?.[1] === null ? undefined : String(hit[1]);
};

describe('AuthAPI security-key routes', () => {
  let api: AuthAPI;
  let requests: InternalAxiosRequestConfig[];

  beforeEach(() => {
    localStorage.clear();
    api = new AuthAPI(TEST_CONFIG, new StorageManager({ prefix: '' }));
    requests = [];
    const adapter: AxiosAdapter = async (config) => {
      requests.push(config);
      return { data: START, status: 200, statusText: '', headers: {}, config };
    };
    // The axios instance is private; reaching it is the point of this harness.
    (
      api as unknown as { axiosClient: { instance: { defaults: { adapter: unknown } } } }
    ).axiosClient.instance.defaults.adapter = adapter;
  });

  test('REQ-1 register start posts the identifier and passkey fields, create_tenant false when absent, no user_id', async () => {
    await api.securityKeyRegisterStart(
      { email: 'a@example.com', relying_party_id: 'rp.example', redirect_url: 'https://app.example', scopes: ['id'] },
      'device-1',
      OS.web,
    );

    expect(requests).toHaveLength(1);
    expect(requests[0]?.method).toBe('post');
    expect(pathOf(requests[0])).toBe('/auth/webauthn/register/start');
    const body = bodyOf(requests[0]);
    expect(body).toMatchObject({
      email: 'a@example.com',
      relying_party_id: 'rp.example',
      redirect_url: 'https://app.example',
      scopes: ['id'],
      device: 'device-1',
      os: 'web',
      create_tenant: false,
    });
    expect(body).not.toHaveProperty('user_id');
  });

  test('REQ-1 register start keeps create_tenant true when the payload sets it', async () => {
    await api.securityKeyRegisterStart(
      { email: 'a@example.com', relying_party_id: 'rp', redirect_url: '', scopes: ['id'], create_tenant: true },
      'device-1',
      OS.web,
    );

    expect(bodyOf(requests[0]).create_tenant).toBe(true);
  });

  test.each([
    ['phone', { phone: '+15550100' }],
    ['username', { username: 'ann' }],
  ])('REQ-1 register start by %s sends that identifier only', async (field, identifier) => {
    await api.securityKeyRegisterStart(
      { ...identifier, relying_party_id: 'rp', redirect_url: '', scopes: ['id'] } as PassflowSecurityKeyRegisterStartPayload,
      'device-1',
      OS.web,
    );

    const body = bodyOf(requests[0]);
    expect(body[field]).toBe(Object.values(identifier)[0]);
    for (const other of ['email', 'phone', 'username', 'user_id'].filter((f) => f !== field)) {
      expect(body).not.toHaveProperty(other);
    }
  });

  test('REQ-1 register complete posts exactly challenge_id, device and webauthn_data, with credentials', async () => {
    await api.securityKeyRegisterComplete(REGISTRATION, 'device-1', 'sk-1');

    expect(requests[0]?.method).toBe('post');
    expect(pathOf(requests[0])).toBe('/auth/webauthn/register/complete');
    expect(bodyOf(requests[0])).toEqual({ challenge_id: 'sk-1', device: 'device-1', webauthn_data: REGISTRATION });
    expect(requests[0]?.withCredentials).toBe(true);
  });

  test('REQ-1 authenticate start by email posts the identifier, device and os, and no user_id', async () => {
    await api.securityKeyAuthenticateStart({ email: 'a@example.com', relying_party_id: 'rp.example' }, 'device-1', OS.web);

    expect(requests[0]?.method).toBe('post');
    expect(pathOf(requests[0])).toBe('/auth/webauthn/authenticate/start');
    const body = bodyOf(requests[0]);
    expect(body).toMatchObject({ email: 'a@example.com', relying_party_id: 'rp.example', device: 'device-1', os: 'web' });
    expect(body).not.toHaveProperty('user_id');
  });

  test('REQ-1 authenticate start by user id sends user_id and no typed identifier', async () => {
    await api.securityKeyAuthenticateStart({ user_id: 'user-123', relying_party_id: 'rp' }, 'device-1', OS.web);

    const body = bodyOf(requests[0]);
    expect(body.user_id).toBe('user-123');
    for (const other of ['email', 'phone', 'username']) expect(body).not.toHaveProperty(other);
  });

  test('REQ-1 authenticate complete posts challenge_id, device and webauthn_data with credentials and no proof', async () => {
    await api.securityKeyAuthenticateComplete(ASSERTION, 'device-1', 'sk-1');

    expect(requests[0]?.method).toBe('post');
    expect(pathOf(requests[0])).toBe('/auth/webauthn/authenticate/complete');
    expect(bodyOf(requests[0])).toEqual({ challenge_id: 'sk-1', device: 'device-1', webauthn_data: ASSERTION });
    expect(requests[0]?.withCredentials).toBe(true);
    expect(headerOf(requests[0], PROOF)).toBeUndefined();
  });

  test('REQ-2 authenticate complete sends a given device proof as X-Passflow-Device-Proof', async () => {
    await api.securityKeyAuthenticateComplete(ASSERTION, 'device-1', 'sk-1', undefined, 'proof.jwt.value');

    expect(headerOf(requests[0], PROOF)).toBe('proof.jwt.value');
  });
});

describe("the signed-in user's security keys and passkeys", () => {
  const signedIn = () => {
    const h = harness(NO_BOT_MODE);
    h.sdk.setTokens({ ...VALID_TOKENS });
    return h;
  };

  test('REQ-1 getUserSecurityKeys sends GET /user/webauthn and returns the rows', async () => {
    const h = signedIn();
    const rows = [{ id: 'k1', name: 'Desk key' }];
    h.reply('/user/webauthn', rows);

    await expect(h.sdk.getUserSecurityKeys()).resolves.toEqual(rows);

    const [sent] = h.wire('/user/webauthn');
    expect(sent?.method).toBe('GET');
    expect(sent?.headers.authorization).toBe(`Bearer ${VALID_TOKENS.access_token}`);
  });

  test('REQ-1 renameUserSecurityKey sends PUT with { name } on the URL-encoded id', async () => {
    const h = signedIn();
    h.reply('/user/webauthn/a%2Fb', { result: 'ok' });

    await h.sdk.renameUserSecurityKey('Desk key', 'a/b');

    const [sent] = h.wire('/user/webauthn/a%2Fb');
    expect(sent?.method).toBe('PUT');
    expect(sent?.data).toEqual({ name: 'Desk key' });
  });

  test('REQ-1 deleteUserSecurityKey sends DELETE on the URL-encoded id', async () => {
    const h = signedIn();
    h.reply('/user/webauthn/a%2Fb', { result: 'ok' });

    await h.sdk.deleteUserSecurityKey('a/b');

    const [sent] = h.wire('/user/webauthn/a%2Fb');
    expect(sent?.method).toBe('DELETE');
  });

  test('REQ-1 addUserSecurityKey posts the add start body with device, then completes with webauthn_data', async () => {
    const h = signedIn();
    h.reply('/user/webauthn/add/start', START);
    h.reply('/user/webauthn/add/complete', { result: 'ok' });

    await h.sdk.addUserSecurityKey({ relyingPartyId: 'rp.example', passkeyUsername: 'ann', passkeyDisplayName: 'Ann' });

    const [start] = h.wire('/user/webauthn/add/start');
    expect(start?.method).toBe('POST');
    const startBody = start?.data as Record<string, unknown>;
    expect(startBody).toMatchObject({
      os: 'web',
      passkey_display_name: 'Ann',
      passkey_username: 'ann',
      relying_party_id: 'rp.example',
    });
    expect(typeof startBody.device).toBe('string');
    expect(startBody.device).not.toBe('');
    expect(startBody).not.toHaveProperty('deviceId');

    const [complete] = h.wire('/user/webauthn/add/complete');
    expect(complete?.method).toBe('POST');
    expect(complete?.data).toEqual({
      challenge_id: 'sk-1',
      device: startBody.device,
      webauthn_data: { id: 'reg-id', rawId: 'reg-id', type: 'public-key', response: {} },
    });
  });

  test('addUserPasskey start body carries device and no deviceId', async () => {
    const h = signedIn();
    h.reply('/user/passkey/add/start', START);
    h.reply('/user/passkey/add/complete', { result: 'ok' });

    await h.sdk.addUserPasskey({ relyingPartyId: 'rp.example', passkeyUsername: 'ann', passkeyDisplayName: 'Ann' });

    const [start] = h.wire('/user/passkey/add/start');
    const body = start?.data as Record<string, unknown>;
    expect(body).toMatchObject({
      os: 'web',
      passkey_display_name: 'Ann',
      passkey_username: 'ann',
      relying_party_id: 'rp.example',
    });
    expect(typeof body.device).toBe('string');
    expect(body.device).not.toBe('');
    expect(body).not.toHaveProperty('deviceId');
  });
});

describe('security-key types', () => {
  test('REQ-1 a sign-up identifier is exactly one of email, phone or username', () => {
    const base = { relying_party_id: 'rp', redirect_url: '', scopes: ['id'] };
    const ok: PassflowSecurityKeyRegisterStartPayload = { ...base, email: 'a@example.com' };
    // @ts-expect-error two identifiers
    const two: PassflowSecurityKeyRegisterStartPayload = { ...base, email: 'a@example.com', phone: '+1' };
    // @ts-expect-error no identifier
    const none: PassflowSecurityKeyRegisterStartPayload = { ...base };
    // @ts-expect-error sign-up takes no user_id
    const withId: PassflowSecurityKeyRegisterStartPayload = { ...base, email: 'a@example.com', user_id: 'u' };
    expect([ok, two, none, withId]).toHaveLength(4);
  });

  test('REQ-1 a sign-in identifier is a typed identifier or a user id, never both', () => {
    const byEmail: PassflowSecurityKeyAuthenticateStartPayload = { relying_party_id: 'rp', email: 'a@example.com' };
    const byId: PassflowSecurityKeyAuthenticateStartPayload = { relying_party_id: 'rp', user_id: 'u' };
    // @ts-expect-error user_id with email
    const both: PassflowSecurityKeyAuthenticateStartPayload = { relying_party_id: 'rp', user_id: 'u', email: 'a@example.com' };
    expect([byEmail, byId, both]).toHaveLength(3);
  });

  test('REQ-4 AppSettings carries security_keys', () => {
    expectTypeOf<AppSettings['security_keys']>().toEqualTypeOf<SecurityKeysSetting | undefined>();
    expectTypeOf<SecurityKeysSetting>().toEqualTypeOf<'off' | 'second_factor' | 'sign_in'>();
  });
});
