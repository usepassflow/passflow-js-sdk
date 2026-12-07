/**
 * Security-key sign-up, sign-in and the signed-in user's keys through the public Passflow facade
 * over a stubbed axios transport. Only the server answers and the platform's WebAuthn ceremony
 * are controlled; tests read the wire, the events, the stored tokens and the result.
 */
import { createHash } from 'node:crypto';
import { describe, expect, test, vi } from 'vitest';
import { PassflowError, PassflowEvent } from '../../lib/index';
import { apiError, EMAIL, type Harness, harness, NO_BOT_MODE, outcome } from '../anti-bot/harness';
import { VALID_TOKENS } from '../helpers/fixtures';

const REGISTER_START = '/auth/webauthn/register/start';
const REGISTER_COMPLETE = '/auth/webauthn/register/complete';
const AUTH_START = '/auth/webauthn/authenticate/start';
const AUTH_COMPLETE = '/auth/webauthn/authenticate/complete';
const REGISTRATION = { id: 'reg-id', rawId: 'reg-id', type: 'public-key', response: {} };
const ASSERTION = { id: 'auth-id', rawId: 'auth-id', type: 'public-key', response: {} };
const CODE_STEP = { challenge_id: 'ch-1', message: 'We sent a code.', email_verification_required: true as const };
const PENDING_2FA = { requires_2fa: true, tfa_token: 'tfa.jwt.token', challenge_id: 'c-1' };
const FLOW_EVENTS = [
  PassflowEvent.RegisterStart,
  PassflowEvent.SignInStart,
  PassflowEvent.Register,
  PassflowEvent.SignIn,
  PassflowEvent.EmailVerificationRequired,
  PassflowEvent.TwoFactorRequired,
  PassflowEvent.Error,
];

const signUpPayload = () => ({
  email: EMAIL,
  relying_party_id: 'rp',
  redirect_url: 'https://app.example',
  scopes: ['id', 'offline'],
});
const names = (h: Harness) => h.events.filter((e) => FLOW_EVENTS.includes(e.event)).map((e) => e.event);
const errors = (h: Harness) => h.of(PassflowEvent.Error) as Array<{ operation?: string; code?: string }>;
const s256 = (value: string) => createHash('sha256').update(value).digest('base64url');

describe('securityKeyRegister', () => {
  test('REQ-2 tokens: Register and SignIn after RegisterStart, tokens stored, payload untouched', async () => {
    const h = harness(NO_BOT_MODE);
    const payload = signUpPayload();
    const before = structuredClone(payload);

    const result = await h.sdk.securityKeyRegister(payload);

    expect(result.access_token).toBe(VALID_TOKENS.access_token);
    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
    expect(names(h)).toEqual([PassflowEvent.RegisterStart, PassflowEvent.Register, PassflowEvent.SignIn]);
    expect(payload).toEqual(before);

    const start = h.wire(REGISTER_START)[0]?.data as Record<string, unknown>;
    expect(start).toMatchObject({ email: EMAIL, relying_party_id: 'rp', scopes: ['id', 'offline'], os: 'web' });
    expect(start.create_tenant).toBe(false);
    expect(start).not.toHaveProperty('user_id');
    expect(h.platform.passkeys?.startRegistration).toHaveBeenCalledWith(
      expect.objectContaining({ user: expect.objectContaining({ id: Buffer.from('uid').toString('base64') }) }),
    );
    expect(h.wire(REGISTER_COMPLETE)[0]?.data).toEqual({
      challenge_id: 'sk-reg',
      device: start.device,
      webauthn_data: REGISTRATION,
    });
  });

  test('REQ-2 PKCE app: the start sends a code_challenge and the code is redeemed with its verifier', async () => {
    const h = harness({ ...NO_BOT_MODE, pkce_enabled: true });
    h.reply(REGISTER_COMPLETE, { code: 'authz-code' });

    const result = await h.sdk.securityKeyRegister(signUpPayload());

    const challenge = ((h.wire(REGISTER_START)[0]?.data ?? {}) as { code_challenge?: string }).code_challenge;
    expect(typeof challenge).toBe('string');
    const exchange = h.wire('/auth/pkce_exchange');
    expect(exchange).toHaveLength(1);
    const sent = Object.values(exchange[0]?.data as Record<string, unknown>);
    expect(sent).toContain('authz-code');
    expect(sent.some((v) => typeof v === 'string' && s256(v) === challenge)).toBe(true);
    expect(result).not.toHaveProperty('code');
    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
  });

  test('REQ-2 email code step: returned as is, EmailVerificationRequired, no session; verifyEmailCode finishes it', async () => {
    const h = harness(NO_BOT_MODE);
    h.reply(REGISTER_COMPLETE, CODE_STEP);

    const result = await h.sdk.securityKeyRegister(signUpPayload());

    expect(result).toEqual(CODE_STEP);
    expect(h.sdk.getCachedTokens()).toBeUndefined();
    expect(names(h)).toEqual([PassflowEvent.RegisterStart, PassflowEvent.EmailVerificationRequired]);
    expect(h.of(PassflowEvent.EmailVerificationRequired)).toEqual([
      expect.objectContaining({ operation: 'sign-up', email: EMAIL, challengeId: 'ch-1' }),
    ]);

    h.clear();
    await h.sdk.verifyEmailCode({ challenge_id: 'ch-1', otp: '123456' });

    expect(h.wire('/auth/validate')).toHaveLength(1);
    expect(names(h)).toEqual([PassflowEvent.Register, PassflowEvent.SignIn]);
    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
  });

  test('REQ-2 pending second factor: returned, TwoFactorRequired, no SignIn, nothing stored', async () => {
    const h = harness(NO_BOT_MODE);
    h.reply(REGISTER_COMPLETE, PENDING_2FA);

    const result = await h.sdk.securityKeyRegister(signUpPayload());

    expect(result).toMatchObject({ tfa_token: PENDING_2FA.tfa_token });
    expect(names(h)).toContain(PassflowEvent.TwoFactorRequired);
    expect(names(h)).not.toContain(PassflowEvent.SignIn);
    expect(h.sdk.getCachedTokens()).toBeUndefined();
  });

  test('REQ-2 a taken identifier: rejects with the server error, one Error event, no ceremony', async () => {
    const h = harness(NO_BOT_MODE);
    h.reply(REGISTER_START, apiError('error.passkey.user.id.is.already.registered', 409));

    const error = await outcome(h.sdk.securityKeyRegister(signUpPayload()));

    expect(error).toBeInstanceOf(PassflowError);
    expect((error as PassflowError).id).toBe('error.passkey.user.id.is.already.registered');
    expect(errors(h)).toEqual([
      expect.objectContaining({ operation: 'security-key.register', code: 'error.passkey.user.id.is.already.registered' }),
    ]);
    expect(h.platform.passkeys?.startRegistration).not.toHaveBeenCalled();
    expect(h.wire(REGISTER_COMPLETE)).toEqual([]);
  });

  test('REQ-2 the ceremony answers undefined: rejects, no complete, one Error event', async () => {
    const h = harness(NO_BOT_MODE, {
      platform: { passkeys: { startRegistration: vi.fn().mockResolvedValue(undefined), startAuthentication: vi.fn() } },
    });

    const error = await outcome(h.sdk.securityKeyRegister(signUpPayload()));

    expect((error as Error).message).toBe('Security key registration was not completed');
    expect(h.wire(REGISTER_COMPLETE)).toEqual([]);
    expect(errors(h)).toEqual([expect.objectContaining({ operation: 'security-key.register' })]);
    expect(h.sdk.getCachedTokens()).toBeUndefined();
  });

  test('REQ-2 no WebAuthn on the platform: rejects before any event or request', async () => {
    const h = harness(NO_BOT_MODE, { platform: { passkeys: undefined } });

    const error = await outcome(h.sdk.securityKeyRegister(signUpPayload()));

    expect((error as Error).message).toBe('Security keys are not supported on this platform');
    expect(names(h)).toEqual([]);
    expect(h.wire(REGISTER_START)).toEqual([]);
  });
});

describe('securityKeyAuthenticate', () => {
  test('REQ-2 tokens: SignInStart then SignIn, identifier sent as given, webauthn_data on complete', async () => {
    const h = harness(NO_BOT_MODE);

    const result = await h.sdk.securityKeyAuthenticate({ email: EMAIL, relying_party_id: 'rp' });

    expect(result.access_token).toBe(VALID_TOKENS.access_token);
    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
    expect(names(h)).toEqual([PassflowEvent.SignInStart, PassflowEvent.SignIn]);
    const start = h.wire(AUTH_START)[0]?.data as Record<string, unknown>;
    expect(start).toMatchObject({ email: EMAIL, relying_party_id: 'rp', os: 'web' });
    expect(start).not.toHaveProperty('user_id');
    expect(h.platform.passkeys?.startAuthentication).toHaveBeenCalledTimes(1);
    expect(h.wire(AUTH_COMPLETE)[0]?.data).toEqual({ challenge_id: 'sk-auth', device: start.device, webauthn_data: ASSERTION });
  });

  test('REQ-2 sign-in by user id sends user_id', async () => {
    const h = harness(NO_BOT_MODE);

    await h.sdk.securityKeyAuthenticate({ user_id: 'user-123', relying_party_id: 'rp' });

    expect(((h.wire(AUTH_START)[0]?.data ?? {}) as Record<string, unknown>).user_id).toBe('user-123');
  });

  test('REQ-2 email code step on a PKCE app: returned as is; verifyEmailCode redeems the code with the start verifier', async () => {
    const h = harness({ ...NO_BOT_MODE, pkce_enabled: true });
    h.reply(AUTH_COMPLETE, CODE_STEP);
    h.reply('/auth/validate', { code: 'authz-code' });

    const result = await h.sdk.securityKeyAuthenticate({ email: EMAIL, relying_party_id: 'rp' });

    expect(result).toEqual(CODE_STEP);
    expect(h.sdk.getCachedTokens()).toBeUndefined();
    expect(names(h)).toEqual([PassflowEvent.SignInStart, PassflowEvent.EmailVerificationRequired]);
    expect(h.of(PassflowEvent.EmailVerificationRequired)).toEqual([
      expect.objectContaining({ operation: 'sign-in', email: EMAIL, challengeId: 'ch-1' }),
    ]);

    const challenge = ((h.wire(AUTH_START)[0]?.data ?? {}) as { code_challenge?: string }).code_challenge;
    expect(typeof challenge).toBe('string');

    h.clear();
    const signedIn = await h.sdk.verifyEmailCode({ challenge_id: 'ch-1', otp: '123456' });

    const exchange = h.wire('/auth/pkce_exchange');
    expect(exchange).toHaveLength(1);
    const sent = Object.values(exchange[0]?.data as Record<string, unknown>);
    expect(sent).toContain('authz-code');
    expect(sent.some((v) => typeof v === 'string' && s256(v) === challenge)).toBe(true);
    expect(signedIn.access_token).toBe(VALID_TOKENS.access_token);
    expect(names(h)).toEqual([PassflowEvent.SignIn]);
  });

  test('REQ-2 pending second factor: TwoFactorRequired, no SignIn, nothing stored', async () => {
    const h = harness(NO_BOT_MODE);
    h.reply(AUTH_COMPLETE, PENDING_2FA);

    const result = await h.sdk.securityKeyAuthenticate({ email: EMAIL, relying_party_id: 'rp' });

    expect(result).toMatchObject({ tfa_token: PENDING_2FA.tfa_token });
    expect(names(h)).toContain(PassflowEvent.TwoFactorRequired);
    expect(names(h)).not.toContain(PassflowEvent.SignIn);
    expect(h.sdk.getCachedTokens()).toBeUndefined();
  });

  test('REQ-2 a key signed without user verification: one Error event carrying the server id, nothing stored', async () => {
    const h = harness(NO_BOT_MODE);
    const id = 'error.passkey.security_key.user_verification.required';
    h.reply(AUTH_COMPLETE, apiError(id, 403));

    const error = await outcome(h.sdk.securityKeyAuthenticate({ email: EMAIL, relying_party_id: 'rp' }));

    expect((error as PassflowError).id).toBe(id);
    expect(errors(h)).toEqual([expect.objectContaining({ operation: 'security-key.authenticate', code: id })]);
    expect(names(h)).not.toContain(PassflowEvent.SignIn);
    expect(h.sdk.getCachedTokens()).toBeUndefined();
  });

  test('REQ-2 the ceremony answers undefined: rejects, no complete, one Error event', async () => {
    const h = harness(NO_BOT_MODE, {
      platform: { passkeys: { startRegistration: vi.fn(), startAuthentication: vi.fn().mockResolvedValue(undefined) } },
    });

    const error = await outcome(h.sdk.securityKeyAuthenticate({ email: EMAIL, relying_party_id: 'rp' }));

    expect((error as Error).message).toBe('Security key authentication was not completed');
    expect(h.wire(AUTH_COMPLETE)).toEqual([]);
    expect(errors(h)).toEqual([expect.objectContaining({ operation: 'security-key.authenticate' })]);
  });
});

describe("the signed-in user's security keys", () => {
  const signedIn = (platform?: object) => {
    const h = harness(NO_BOT_MODE, platform ? { platform } : {});
    h.sdk.setTokens({ ...VALID_TOKENS });
    h.reply('/user/webauthn/add/start', {
      challenge_id: 'add-1',
      publicKey: { user: { id: 'user-123', name: 'u', displayName: 'u' }, challenge: 'ch', rp: { id: 'rp', name: 'rp' } },
    });
    h.reply('/user/webauthn/add/complete', { result: 'ok' });
    return h;
  };

  test('REQ-2 add: relying party defaults to the page host, user.id is base64, the credential is completed', async () => {
    const h = signedIn();

    await h.sdk.addUserSecurityKey();

    const start = h.wire('/user/webauthn/add/start')[0]?.data as Record<string, unknown>;
    expect(start.relying_party_id).toBe('test-hostname.com');
    expect(h.platform.passkeys?.startRegistration).toHaveBeenCalledWith(
      expect.objectContaining({ user: expect.objectContaining({ id: Buffer.from('user-123').toString('base64') }) }),
    );
    expect(h.wire('/user/webauthn/add/complete')[0]?.data).toEqual({
      challenge_id: 'add-1',
      device: start.device,
      webauthn_data: REGISTRATION,
    });
  });

  test('REQ-2 add: a ceremony that answers undefined rejects, sends no complete and reports security-key.add', async () => {
    const h = signedIn({
      passkeys: { startRegistration: vi.fn().mockResolvedValue(undefined), startAuthentication: vi.fn() },
    });

    await expect(h.sdk.addUserSecurityKey()).rejects.toThrow('Security key registration was not completed');

    expect(h.wire('/user/webauthn/add/complete')).toEqual([]);
    expect(errors(h)).toEqual([expect.objectContaining({ operation: 'security-key.add' })]);
  });

  test.each([
    ['list', 'GET', '/user/webauthn', (h: Harness) => h.sdk.getUserSecurityKeys()],
    ['rename', 'PUT', '/user/webauthn/k1', (h: Harness) => h.sdk.renameUserSecurityKey('Desk key', 'k1')],
    ['delete', 'DELETE', '/user/webauthn/k1', (h: Harness) => h.sdk.deleteUserSecurityKey('k1')],
  ])('REQ-3 %s: a server error rejects and reports security-key.%s', async (op, method, path, run) => {
    const h = signedIn();
    h.reply(path, apiError('error.api.bad_request', 400));

    await expect(run(h)).rejects.toBeDefined();

    expect(h.wire(path)[0]?.method).toBe(method);
    expect(errors(h)).toEqual([expect.objectContaining({ operation: `security-key.${op}` })]);
  });
});
