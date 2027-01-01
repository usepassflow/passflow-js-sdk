// @vitest-environment jsdom
/** A password reset that only changes the password, and the answers of a server that signs in with it. */
import { expect, test } from 'vitest';
import { isPasswordChanged, PASSWORD_SAVED_SIGN_IN_AGAIN_ERROR_ID, PassflowEvent, TokenType } from '../../lib';
import { cookie, EXCHANGE, fault, LOGIN, ok, PASSWORD, pair, SCOPES, USER, world } from '../cookie-delivery/wire';

const RESET = '/auth/password/change';
const TOKEN = 'reset-link-token';
const BFF = { enabled: true, callbackUrl: '/bff/callback', statusUrl: '/bff/status', refreshUrl: '/bff/refresh' };
const modes = [
  { mode: 'json', answer: () => pair(), config: {} },
  { mode: 'cookie', answer: () => cookie(), config: {} },
  { mode: 'bff', answer: () => pair(), config: { tokenExchange: BFF } },
];

async function open({ answer, config }: (typeof modes)[number], signedIn: boolean, pkce = false) {
  const h = world({ pkce });
  h.reply(BFF.callbackUrl, ok({ status: 'ok' }));
  h.reply(BFF.statusUrl, ok(signedIn ? { authenticated: true, sub: USER.id } : { authenticated: false }));
  const t = h.open(config);
  if (signedIn) {
    h.reply(LOGIN, ok(answer()));
    await t.sdk.signIn(PASSWORD);
    expect(t.sdk.isAuthenticated()).toBe(true);
  }
  // The page load's own session check, in BFF mode, is done.
  await h.advance();
  h.requests.length = 0;
  t.events.length = 0;
  return { h, t };
}
const reset = (t: Awaited<ReturnType<typeof open>>['t']) => t.sdk.resetPassword('a-new-password', undefined, TOKEN);

test.each(
  modes.flatMap((mode) =>
    [true, false].flatMap((signedIn) => [
      { ...mode, signedIn, body: { status: 'password_changed', redirect_url: 'https://app.example.test/next' } },
      { ...mode, signedIn, body: { status: 'password_changed' } },
    ]),
  ),
)('password_changed is returned as it is and changes no session ($mode, signed in: $signedIn)', async (scenario) => {
  const { signedIn, body } = scenario;
  const { h, t } = await open(scenario, signedIn);
  const before = new Map(h.storage.items);
  const cached = t.sdk.getCachedTokens();
  h.reply(RESET, ok(body));

  const answer = await reset(t);

  expect(answer).toEqual(body);
  expect(isPasswordChanged(answer)).toBe(true);
  expect(t.sdk.isAuthenticated()).toBe(signedIn);
  expect(t.sdk.getCachedTokens()).toEqual(cached);
  const stored = (items: Iterable<[string, string]>) => [...items].filter(([key]) => !/device/i.test(key));
  expect(stored(h.storage.items)).toEqual(stored(before));
  expect(t.events.map(({ event }) => event)).toEqual([PassflowEvent.SignInStart]);
  expect(h.requests.filter(({ url }) => !url.pathname.endsWith('/settings')).map(({ url }) => url.pathname)).toEqual([RESET]);
});

test.each([false, true])('the reset asks for no login and keeps the rest of its request (PKCE: %s)', async (pkce) => {
  const { h, t } = await open(modes[0]!, false, pkce);
  h.reply(RESET, ok({ status: 'password_changed' }));

  await reset(t);

  const [sent] = h.wire(RESET);
  expect(sent?.body).toEqual({
    password: 'a-new-password',
    scopes: SCOPES,
    login: false,
    ...(pkce ? { code_challenge: expect.any(String) } : {}),
  });
  expect(sent?.credentials).toBe('include');
  expect(sent?.headers.get('Authorization')).toBe(`Bearer ${TOKEN}`);
  expect(sent?.headers.has('X-Passflow-ClientID')).toBe(false);
  expect(h.wire(EXCHANGE)).toEqual([]);
});

test.each(modes)('a refused reset link leaves the stored session valid ($mode)', async (mode) => {
  const { h, t } = await open(mode, true);
  const before = new Map(h.storage.items);
  h.reply(RESET, fault(401, 'error.api.request.token.invalid'));

  await expect(reset(t)).rejects.toMatchObject({ status: 401 });

  expect(t.sdk.isAuthenticated()).toBe(true);
  expect(new Map(h.storage.items)).toEqual(before);
  expect(t.events.map(({ event }) => event)).toEqual([PassflowEvent.SignInStart, PassflowEvent.Error]);
});

test('a password saved without a login rejects with its own id', async () => {
  const { h, t } = await open(modes[0]!, false);
  h.reply(RESET, fault(403, 'error.reset.password_saved.sign_in_again'));

  await expect(reset(t)).rejects.toMatchObject({ id: PASSWORD_SAVED_SIGN_IN_AGAIN_ERROR_ID, status: 403 });
});

test('an older server that signs in with the reset works as before', async () => {
  const { h, t } = await open(modes[0]!, false);
  const tokens = pair();
  h.reply(RESET, ok(tokens));

  const answer = await reset(t);

  expect(isPasswordChanged(answer)).toBe(false);
  expect(answer).toMatchObject(tokens);
  expect(t.sdk.getToken(TokenType.access_token)).toBe(tokens.access_token);
  expect(t.of(PassflowEvent.SignIn)).toHaveLength(1);
});

test.each(modes)('a password sign-up finished from its emailed link still signs in on the same route ($mode)', async (mode) => {
  const { h, t } = await open(mode, false);
  h.reply(RESET, ok(mode.answer()));

  const answer = await reset(t);

  expect(isPasswordChanged(answer)).toBe(false);
  expect(t.of(PassflowEvent.SignIn)).toHaveLength(1);
  expect(t.sdk.isAuthenticated()).toBe(true);
});

const TFA = { tfa_token: 'tfa.jwt.token', challenge_id: 'second-factor', requires_2fa: true };

/** Signed in, with a second sign-in that waits for its second factor. */
async function openPending(mode: (typeof modes)[number], pkce = false) {
  const { h, t } = await open(mode, true, pkce);
  h.reply(LOGIN, ok(TFA));
  await t.sdk.signIn(PASSWORD);
  expect(t.sdk.twoFactor.isVerificationRequired()).toBe(true);
  expect(sessionStorage.getItem('passflow_2fa_challenge')).not.toBeNull();
  expect(sessionStorage.getItem('passflow_2fa_pkce') !== null).toBe(pkce);
  t.events.length = 0;
  return { h, t };
}

test.each(modes.flatMap((mode) => [false, true].map((pkce) => ({ ...mode, pkce }))))(
  'password_changed clears the pending second factor of an older sign-in ($mode, PKCE: $pkce)',
  async (scenario) => {
    const { h, t } = await openPending(scenario, scenario.pkce);
    const before = new Map(h.storage.items);
    const cached = t.sdk.getCachedTokens();
    h.reply(RESET, ok({ status: 'password_changed' }));

    await reset(t);

    expect(t.sdk.twoFactor.isVerificationRequired()).toBe(false);
    expect(sessionStorage.getItem('passflow_2fa_challenge')).toBeNull();
    expect(sessionStorage.getItem('passflow_2fa_pkce')).toBeNull();
    expect(t.sdk.isAuthenticated()).toBe(true);
    expect(new Map(h.storage.items)).toEqual(before);
    expect(t.sdk.getCachedTokens()).toEqual(cached);
    expect(t.events.map(({ event }) => event)).toEqual([PassflowEvent.SignInStart]);
  },
);

test.each([
  { name: 'an empty answer', answer: ok('') },
  { name: 'a refusal', answer: fault(401, 'error.api.request.token.invalid') },
])('$name of the reset route keeps the pending second factor', async ({ answer }) => {
  const { h, t } = await openPending(modes[0]!);
  h.reply(RESET, answer);

  await reset(t).catch(() => undefined);

  expect(t.sdk.twoFactor.isVerificationRequired()).toBe(true);
  expect(sessionStorage.getItem('passflow_2fa_challenge')).not.toBeNull();
});

test.each([undefined, null, '', 'password_changed', 1, {}, { status: 'ok' }])('isPasswordChanged(%j) is false', (answer) => {
  expect(isPasswordChanged(answer)).toBe(false);
});

test('an empty answer of the reset route is neither a changed password nor a sign-in', async () => {
  const { h, t } = await open(modes[0]!, false);
  h.reply(RESET, ok(undefined));

  await expect(reset(t)).rejects.toBeInstanceOf(Error);

  expect(t.events.map(({ event }) => event)).toEqual([PassflowEvent.SignInStart, PassflowEvent.Error]);
  expect(t.sdk.isAuthenticated()).toBe(false);
});
