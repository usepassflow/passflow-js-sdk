// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { type Passflow, PassflowEvent, TokenType } from '../../lib';
import { CHALLENGE, COMPLETE, GOOGLE, START } from '../helpers/google-native';
import { APP, cookie, DENIED, fault, HOST, jwt, LOGIN, network, ok, PAGE, PASSWORD, pair, SCOPES, USER, world } from './wire';

const RESET = '/auth/password/change';
const VALIDATE = '/auth/validate';
const FACTOR = '/auth/2fa/verify';
const FACTOR_TOKEN = 'tfa.jwt.token';
const TFA = { tfa_token: FACTOR_TOKEN, challenge_id: 'second-factor', requires_2fa: true };
const EMAIL_STEP = { challenge_id: 'email-code', email_verification_required: true, message: 'Check your email' };
const PW = '/auth/passwordless';
const OTP = '123456';
type World = ReturnType<typeof world>;

const ceremony = {
  challenge_id: 'public-key-ceremony',
  publicKey: {
    challenge: 'ch',
    rpId: 'app.example.test',
    rp: { id: 'app.example.test', name: 'App' },
    user: { id: 'uid', name: 'user', displayName: 'User' },
    allowCredentials: [{ id: 'cred-1', type: 'public-key' }],
  },
};
const webOptions = { relying_party_id: 'app.example.test', redirect_url: PAGE, scopes: SCOPES };
const passkeys = [
  {
    name: 'passkey sign-in',
    path: '/auth/passkey/authenticate',
    call: (sdk: Passflow) => sdk.passkeyAuthenticate(webOptions),
  },
  {
    name: 'passkey registration',
    path: '/auth/passkey/register',
    call: (sdk: Passflow) => sdk.passkeyRegister({ ...webOptions, passkey_username: 'person' }),
  },
  {
    name: 'security key sign-in',
    path: '/auth/webauthn/authenticate',
    call: (sdk: Passflow) => sdk.securityKeyAuthenticate({ ...webOptions, email: USER.email }),
  },
  {
    name: 'security key registration',
    path: '/auth/webauthn/register',
    call: (sdk: Passflow) => sdk.securityKeyRegister({ ...webOptions, email: USER.email }),
  },
];

const cases: Array<{
  name: string;
  path: string;
  authorization?: string;
  run(sdk: Passflow, h: World): Promise<unknown>;
}> = [
  { name: 'password', path: LOGIN, run: (sdk) => sdk.signIn(PASSWORD) },
  { name: 'registration', path: '/auth/register', run: (sdk) => sdk.signUp({ user: PASSWORD }) },
  {
    name: 'password reset',
    path: RESET,
    authorization: 'Bearer qa-reset-token',
    run: (sdk) => sdk.resetPassword(PASSWORD.password, undefined, 'qa-reset-token'),
  },
  {
    name: 'emailed code',
    path: VALIDATE,
    async run(sdk, h) {
      h.reply(LOGIN, ok(EMAIL_STEP));
      await expect(sdk.signIn(PASSWORD)).resolves.toMatchObject(EMAIL_STEP);
      return sdk.verifyEmailCode({ challenge_id: EMAIL_STEP.challenge_id, otp: OTP });
    },
  },
  {
    name: 'second factor',
    path: FACTOR,
    authorization: `Bearer ${FACTOR_TOKEN}`,
    async run(sdk, h) {
      h.reply(LOGIN, ok(TFA));
      await sdk.signIn(PASSWORD);
      return sdk.verifyTwoFactor(OTP);
    },
  },
  {
    name: 'v2 second factor',
    path: '/v2/auth/2fa/verify',
    authorization: `Bearer ${FACTOR_TOKEN}`,
    async run(sdk, h) {
      h.reply(LOGIN, ok(TFA));
      await sdk.signIn(PASSWORD);
      return sdk.twoFactor.verifyV2({ challenge_id: TFA.challenge_id, method: 'totp', response: OTP });
    },
  },
  {
    name: 'passwordless email',
    path: PW + '/complete',
    async run(sdk, h) {
      h.reply(PW + '/start', ok({ challenge_id: 'pw-step', expires_at: new Date(Date.now() + 60_000).toISOString() }));
      const step = await sdk.passwordlessSignIn({
        email: USER.email,
        challenge_type: 'otp',
        redirect_url: PAGE,
        scopes: SCOPES,
      });
      return sdk.passwordlessSignInComplete({ challenge_id: step.challenge_id, otp: OTP, challenge_type: 'otp' });
    },
  },
  {
    name: 'native Google',
    path: COMPLETE,
    async run(sdk, h) {
      h.reply(START, ok(CHALLENGE));
      return sdk.googleNativeSignIn({ mode: 'active' });
    },
  },
  ...passkeys.map(({ name, path, call }) => ({
    name,
    path: path + '/complete',
    run(sdk: Passflow, h: World) {
      h.reply(path + '/start', ok(ceremony));
      return call(sdk);
    },
  })),
];

test.each(cases)('REQ-2 REQ-3 $name sends credentials and keeps only the ID', async (scenario) => {
  const { name, path, authorization, run } = scenario;
  const h = world({
    ...(name === 'native Google' ? { page: HOST + '/account' } : {}),
    settings: ok({ id: APP, pkce_enabled: false, google: { ...GOOGLE, token_delivery: 'cookie' } }),
  });
  const t = h.open();
  const id = jwt();
  h.reply(path, ok(cookie(id, { success: true })));

  const result = await run(t.sdk, h);

  expect(h.wire(path)).toHaveLength(1);
  const sent = h.wire(path)[0]!;
  expect(sent.credentials).toBe('include');
  expect(sent.headers.get('Authorization')).toBe(authorization ?? null);
  expect(sent.headers.has('X-CSRF-Token')).toBe(false);
  expect(t.of(PassflowEvent.SignIn)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(true);
  expect(t.sdk.getParsedTokens()?.id_token).toMatchObject({ sub: USER.id });
  expect(await t.sdk.getTokens()).toMatchObject({ id_token: id });
  expect(t.sdk.getToken(TokenType.access_token)).toBeUndefined();
  for (const value of [result, await t.sdk.getTokens(), t.sdk.getCachedTokens(), ...t.of(PassflowEvent.SignIn)]) {
    const serialized = JSON.stringify(value) ?? '';
    expect(serialized).not.toMatch(/"(access_token|refresh_token)"\s*:\s*"/);
  }
});

test('REQ-3 removes prior JSON tokens and drops stray tokens before return, event, cache, or write', async () => {
  const h = world();
  const t = h.open();
  const older = pair();
  h.reply(LOGIN, ok({ ...older, token_delivery: 'json_body' }));
  await t.sdk.signIn(PASSWORD);
  expect([...h.storage.items.values()].join(' ')).toContain(older.refresh_token);
  t.events.length = 0;
  h.writes.length = 0;
  const stray = {
    access_token: jwt({ jti: 'stray-access' }),
    refresh_token: jwt({ jti: 'stray-refresh' }),
  };
  const id = jwt({ jti: 'current-id' });
  h.reply(LOGIN, ok(cookie(id, stray)));

  const answer = await t.sdk.signIn(PASSWORD);
  const exposed = JSON.stringify([answer, t.events, t.sdk.getCachedTokens(), await t.sdk.getTokens(), h.writes]);
  const persisted = [...h.storage.items.values()].join(' ');

  expect(t.of(PassflowEvent.SignIn)).toHaveLength(1);
  expect(persisted).toContain(id);
  for (const secret of [older.access_token, older.refresh_token, stray.access_token, stray.refresh_token]) {
    expect(exposed).not.toContain(secret);
    expect(persisted).not.toContain(secret);
  }
});

test('REQ-3 setTokens retains caller-supplied tokens in its event and cache, not cookie-mode storage', async () => {
  const h = world();
  const t = h.open();
  await h.signIn(t);
  t.events.length = 0;
  const provided = pair();

  t.sdk.setTokens(provided);

  expect(t.of(PassflowEvent.SignIn)).toEqual([expect.objectContaining({ tokens: expect.objectContaining(provided) })]);
  expect(t.sdk.getCachedTokens()).toMatchObject(provided);
  const stored = [...h.storage.items.values()].join(' ');
  expect(stored).not.toContain(provided.access_token);
  expect(stored).not.toContain(provided.refresh_token);
});

test.each([
  { signedIn: false, step: TFA },
  { signedIn: true, step: TFA },
  { signedIn: false, step: EMAIL_STEP },
  { signedIn: true, step: EMAIL_STEP },
])('REQ-3 empty cookies for $step.challenge_id keep authentication ($signedIn)', async ({ signedIn, step }) => {
  const h = world();
  const t = h.open();
  const id = signedIn ? await h.signIn(t) : undefined;
  t.events.length = 0;
  h.reply(LOGIN, ok(cookie(jwt({ jti: 'unused' }), { cookies: [], ...step })));

  await t.sdk.signIn(PASSWORD);

  expect(t.of(PassflowEvent.SignIn)).toEqual([]);
  expect(t.sdk.isAuthenticated()).toBe(signedIn);
  const tokens = await t.sdk.getTokens();
  if (signedIn) expect(tokens).toMatchObject({ id_token: id });
  else expect(tokens?.id_token).toBeUndefined();
});

test('REQ-3 an empty cookie list is not a completed second factor', async () => {
  const h = world();
  const t = h.open();
  h.reply(LOGIN, ok(TFA));
  await t.sdk.signIn(PASSWORD);
  h.reply(FACTOR, ok(cookie(jwt(), { cookies: [], success: true })));

  await expect(t.sdk.verifyTwoFactor(OTP)).rejects.toBeDefined();

  expect(t.of(PassflowEvent.SignIn)).toEqual([]);
  expect(t.sdk.isAuthenticated()).toBe(false);
});

test.each([
  { name: 'unlisted', response: fault(403, DENIED), code: DENIED },
  { name: 'untrusted', response: network, code: undefined },
])('REQ-3 a $name origin fails without saving a session', async ({ response, code }) => {
  const settings = ok({ id: APP, pkce_enabled: false, token_delivery: 'cookie', origins: ['https://other.test'] });
  const h = world({ settings });
  const t = h.open();
  h.reply(LOGIN, response);

  const error: unknown = await t.sdk.signIn(PASSWORD).then(
    () => null,
    (reason: unknown) => reason,
  );

  expect(error).toBeTruthy();
  if (code) expect(error).toMatchObject({ id: code, status: 403 });
  else expect(error).not.toMatchObject({ id: DENIED });
  expect(h.wire(LOGIN)).toHaveLength(1);
  expect(t.of(PassflowEvent.SignIn)).toEqual([]);
  expect(await t.sdk.getTokens()).toBeUndefined();
  expect([...h.storage.items.values()].join(' ')).not.toContain('id_token');
});
