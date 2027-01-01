// @vitest-environment jsdom
/**
 * `passflow.recovery` on a real `Passflow` over a faked wire, with the recorded answers of the server:
 * what each call sends and answers, how long the recovery session lives, and that no call touches the
 * stored session.
 */
import { expect, test, vi } from 'vitest';
import {
  ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID,
  ACCOUNT_RECOVERY_NOT_OFFERED_ERROR_ID,
  ACCOUNT_RECOVERY_PASSKEY_NOT_VERIFIED_ERROR_ID,
  ACCOUNT_RECOVERY_PROOF_INVALID_ERROR_ID,
  ACCOUNT_RECOVERY_RATE_LIMITED_ERROR_ID,
  ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID,
  type Passflow,
  PassflowError,
  PassflowEvent,
  PassflowSendLimitError,
  PassflowSmsQuotaExceededError,
} from '../../lib';
import { APP, cookie, fault, LOGIN, network, ok, PASSWORD, pair, REFRESH, USER, world } from '../cookie-delivery/wire';
import { serialiseAll } from '../helpers/pkce-harness';

const START = '/auth/recovery/start';
const ADMIN = '/auth/recovery/admin-request';
const VERIFY = '/auth/recovery/verify';
const SEND = '/auth/recovery/second-factor/send';
const SECOND = '/auth/recovery/second-factor/verify';
const PASSKEY_START = '/auth/recovery/passkey/start';
const PASSKEY_COMPLETE = '/auth/recovery/passkey/complete';
const SET_PASSWORD = '/auth/recovery/password';

const FIRST_SESSION = '2first.recovery-s3cr3t';
const SECOND_SESSION = '2second.recovery-s3cr3t';
const CODE = 'ABCD-EFGH-JKLM-NPQR';
const NEW_PASSWORD = 'a-new-recovered-password';
const SECRETS = [FIRST_SESSION, SECOND_SESSION, CODE, NEW_PASSWORD];

const STARTED = { recovery_id: '2abc', expires_in: 600, code_length: 8 };
const NEEDS_SECOND = {
  next: 'second_factor',
  expires_in: 600,
  second_factors: [{ method: 'totp' }, { method: 'sms_otp', sent_to: '+61*****12' }, { method: 'recovery_code' }],
};
const SET_UP = { next: 'set_up', expires_in: 600, set_up: ['passkey', 'password'], recovery_codes_left: 7 };
const SENT = { challenge_id: 'ch-1', expires_in: 300, code_length: 6, sent_to: '+61*****12' };
const FINISHED = {
  status: 'recovered',
  set_up: 'password',
  removed: ['passkey', 'password', 'google'],
  recovery_codes_left: 6,
};
const CEREMONY = { challenge_id: 'pk-1', publicKey: { challenge: 'ch', user: { id: 'dWlk', name: 'u', displayName: 'u' } } };

type World = ReturnType<typeof world>;
type Tab = ReturnType<World['open']>;

const proof = { method: 'recovery_code', email: USER.email, code: CODE } as const;

function recoveryWorld(config: Parameters<World['open']>[0] = {}) {
  const h = world();
  h.reply(START, ok(STARTED));
  h.reply(ADMIN, ok({ result: 'ok' }));
  h.reply(VERIFY, ok({ recovery_session: FIRST_SESSION, ...SET_UP }));
  h.reply(SEND, ok(SENT));
  h.reply(SECOND, ok({ recovery_session: SECOND_SESSION, ...SET_UP }));
  h.reply(PASSKEY_START, ok(CEREMONY));
  h.reply(PASSKEY_COMPLETE, ok({ ...FINISHED, set_up: 'passkey' }));
  h.reply(SET_PASSWORD, ok(FINISHED));
  return { h, t: h.open(config) };
}

const calls: Array<{ name: string; path: string; operation: string; session: boolean; run(sdk: Passflow): Promise<unknown> }> =
  [
    {
      name: 'start',
      path: START,
      operation: 'recovery.start',
      session: false,
      run: (sdk) => sdk.recovery.start({ email: USER.email }),
    },
    {
      name: 'requestAdmin',
      path: ADMIN,
      operation: 'recovery.request-admin',
      session: false,
      run: (sdk) => sdk.recovery.requestAdmin({ email: USER.email }),
    },
    { name: 'verify', path: VERIFY, operation: 'recovery.verify', session: false, run: (sdk) => sdk.recovery.verify(proof) },
    {
      name: 'sendSecondFactor',
      path: SEND,
      operation: 'recovery.second-factor.send',
      session: true,
      run: (sdk) => sdk.recovery.sendSecondFactor('sms_otp'),
    },
    {
      name: 'verifySecondFactor',
      path: SECOND,
      operation: 'recovery.second-factor.verify',
      session: true,
      run: (sdk) => sdk.recovery.verifySecondFactor({ method: 'recovery_code', code: CODE }),
    },
    {
      name: 'addPasskey',
      path: PASSKEY_START,
      operation: 'recovery.passkey.add',
      session: true,
      run: (sdk) => sdk.recovery.addPasskey(),
    },
    {
      name: 'addPasskey (complete)',
      path: PASSKEY_COMPLETE,
      operation: 'recovery.passkey.add',
      session: true,
      run: (sdk) => sdk.recovery.addPasskey(),
    },
    {
      name: 'setPassword',
      path: SET_PASSWORD,
      operation: 'recovery.password.set',
      session: true,
      run: (sdk) => sdk.recovery.setPassword(NEW_PASSWORD),
    },
  ];
const sessionCalls = calls.filter((call) => call.session && call.path !== PASSKEY_COMPLETE);

const refused = async (result: Promise<unknown>): Promise<PassflowError> => {
  const error: unknown = await result.then(
    () => undefined,
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(PassflowError);
  return error as PassflowError;
};

/** The call is answered here, as by the server, and nothing is sent. */
async function expectEnded(h: World, t: Tab) {
  for (const { run, operation } of sessionCalls) {
    h.requests.length = 0;
    t.events.length = 0;
    expect(await refused(run(t.sdk))).toMatchObject({ id: ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID, status: 401 });
    expect(h.requests).toEqual([]);
    expect(t.events.map(({ event }) => event)).toEqual([PassflowEvent.Error]);
    expect(t.of(PassflowEvent.Error)[0]).toMatchObject({ operation, code: ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID });
  }
}

async function expectKept(h: World, t: Tab, session = FIRST_SESSION) {
  h.requests.length = 0;
  await t.sdk.recovery.sendSecondFactor('sms_otp');
  expect(h.wire(SEND)[0]?.headers.get('Authorization')).toBe(`Bearer ${session}`);
}

test('the error ids are the server wire ids', () => {
  expect([
    ACCOUNT_RECOVERY_NOT_OFFERED_ERROR_ID,
    ACCOUNT_RECOVERY_PASSKEY_NOT_VERIFIED_ERROR_ID,
    ACCOUNT_RECOVERY_PROOF_INVALID_ERROR_ID,
    ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID,
    ACCOUNT_RECOVERY_RATE_LIMITED_ERROR_ID,
    ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID,
  ]).toEqual([
    'error.recovery.not_offered',
    'error.recovery.passkey_not_verified',
    'error.recovery.proof.invalid',
    'error.recovery.session.ended',
    'error.recovery.rate_limited',
    'error.recovery.incomplete',
  ]);
});

test.each([{ email: USER.email }, { phone: '+61400000012' }, { username: 'ann' }])(
  'start and requestAdmin post the identifier %j with the app id and no bearer',
  async (who) => {
    const { h, t } = recoveryWorld();
    t.sdk.setTokens(pair());

    expect(await t.sdk.recovery.start(who)).toEqual(STARTED);
    expect(await t.sdk.recovery.requestAdmin(who)).toEqual({ result: 'ok' });

    for (const path of [START, ADMIN]) {
      expect(h.wire(path)).toHaveLength(1);
      const [sent] = h.wire(path);
      expect(sent).toMatchObject({ method: 'POST', body: who });
      expect(sent?.headers.has('Authorization')).toBe(false);
      expect(sent?.headers.get('X-Passflow-ClientID')).toBe(APP);
    }
  },
);

test.each([
  [
    { method: 'email_code', recovery_id: '2abc', code: '12345678' },
    { method: 'email_code', recovery_id: '2abc', code: '12345678' },
  ],
  [
    { method: 'recovery_code', email: USER.email, code: ' abcd-efgh-jklm-npqr ' },
    { method: 'recovery_code', email: USER.email, code: CODE },
  ],
  [
    { method: 'admin_token', user_id: '2usr', code: 'abcd-efgh jklm-npqr' },
    { method: 'admin_token', user_id: '2usr', code: 'ABCD-EFGHJKLM-NPQR' },
  ],
  // A code that cannot be read goes as typed: the server refuses it.
  [
    { method: 'recovery_code', phone: '+61400000012', code: 'abc_def!' },
    { method: 'recovery_code', phone: '+61400000012', code: 'abc_def!' },
  ],
] as const)('verify sends %j', async (given, body) => {
  const { h, t } = recoveryWorld();
  t.sdk.setTokens(pair());

  await t.sdk.recovery.verify(given);

  const [sent] = h.wire(VERIFY);
  expect(sent?.body).toEqual(body);
  expect(sent?.headers.has('Authorization')).toBe(false);
});

test('a recovery with a second factor: the bearer of each call, and answers without the session', async () => {
  const { h, t } = recoveryWorld();
  t.sdk.setTokens(pair());
  h.reply(VERIFY, ok({ recovery_session: FIRST_SESSION, ...NEEDS_SECOND }));

  expect(await t.sdk.recovery.verify(proof)).toEqual(NEEDS_SECOND);
  expect(await t.sdk.recovery.sendSecondFactor('sms_otp')).toEqual(SENT);
  expect(await t.sdk.recovery.verifySecondFactor({ method: 'sms_otp', code: '123456', challenge_id: 'ch-1' })).toEqual(SET_UP);
  expect(await t.sdk.recovery.setPassword(NEW_PASSWORD)).toEqual(FINISHED);

  expect(h.wire(SEND)[0]?.body).toEqual({ method: 'sms_otp' });
  expect(h.wire(SECOND)[0]?.body).toEqual({ method: 'sms_otp', code: '123456', challenge_id: 'ch-1' });
  expect(h.wire(SET_PASSWORD)[0]?.body).toEqual({ password: NEW_PASSWORD });
  expect([SEND, SECOND, SET_PASSWORD].map((path) => h.wire(path)[0]?.headers.get('Authorization'))).toEqual([
    `Bearer ${FIRST_SESSION}`,
    `Bearer ${FIRST_SESSION}`,
    `Bearer ${SECOND_SESSION}`,
  ]);
});

test('a recovery code as the second proof is normalised, an authenticator code goes as typed', async () => {
  const { h, t } = recoveryWorld();
  await t.sdk.recovery.verify(proof);

  await t.sdk.recovery.verifySecondFactor({ method: 'recovery_code', code: ' abcd-efgh-jklm-npqr' });
  await t.sdk.recovery.verifySecondFactor({ method: 'totp', code: '123456' });

  expect(h.wire(SECOND).map(({ body }) => body)).toEqual([
    { method: 'recovery_code', code: CODE },
    { method: 'totp', code: '123456' },
  ]);
});

test.each([
  { options: undefined, sent: 'page host' },
  { options: { relyingPartyId: 'login.example.test' }, sent: 'login.example.test' },
])('addPasskey runs the ceremony on the options as received ($sent)', async ({ options, sent }) => {
  const { h, t } = recoveryWorld();
  const passkeys = t.sdk['platform'].passkeys!;
  const register = vi.spyOn(passkeys, 'startRegistration');
  await t.sdk.recovery.verify(proof);

  expect(await t.sdk.recovery.addPasskey(options)).toEqual({ ...FINISHED, set_up: 'passkey' });

  const host = t.sdk['platform'].getCurrentUrl()?.hostname;
  expect(h.wire(PASSKEY_START)[0]?.body).toEqual({ relying_party_id: options ? sent : host });
  expect(register).toHaveBeenCalledExactlyOnceWith(CEREMONY.publicKey);
  expect(h.wire(PASSKEY_COMPLETE)[0]?.body).toEqual({
    challenge_id: 'pk-1',
    passkey_data: expect.objectContaining({ id: 'credential' }),
  });
  for (const path of [PASSKEY_START, PASSKEY_COMPLETE]) {
    expect(h.wire(path)[0]?.headers.get('Authorization')).toBe(`Bearer ${FIRST_SESSION}`);
  }
});

test('without a recovery session every call that needs one is refused here', async () => {
  const { h, t } = recoveryWorld();
  await expectEnded(h, t);
});

const endings: Array<{ name: string; end(h: World, t: Tab): Promise<unknown> | void }> = [
  { name: 'the password finish', end: (_h, t) => t.sdk.recovery.setPassword(NEW_PASSWORD) },
  { name: 'the passkey finish', end: (_h, t) => t.sdk.recovery.addPasskey() },
  {
    name: 'next admin from verify',
    async end(h, t) {
      h.reply(VERIFY, ok({ next: 'admin' }));
      expect(await t.sdk.recovery.verify(proof)).toEqual({ next: 'admin' });
    },
  },
  {
    name: 'next admin from the second proof',
    async end(h, t) {
      h.reply(SECOND, ok({ next: 'admin' }));
      expect(await t.sdk.recovery.verifySecondFactor({ method: 'totp', code: '123456' })).toEqual({ next: 'admin' });
    },
  },
  { name: 'cancel()', end: (_h, t) => t.sdk.recovery.cancel() },
  { name: 'setAppId', end: (_h, t) => t.sdk.setAppId('another-app') },
  { name: 'its time', end: (h) => h.advance(600_000) },
  {
    name: '401 session ended',
    async end(h, t) {
      h.reply(SECOND, fault(401, ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID));
      await refused(t.sdk.recovery.verifySecondFactor({ method: 'totp', code: '123456' }));
    },
  },
  {
    name: '500 incomplete',
    async end(h, t) {
      h.reply(SET_PASSWORD, fault(500, ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID));
      expect(await refused(t.sdk.recovery.setPassword(NEW_PASSWORD))).toMatchObject({
        id: ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID,
        status: 500,
      });
    },
  },
];

test.each(endings)('$name ends the recovery session', async ({ end }) => {
  const { h, t } = recoveryWorld();
  await t.sdk.recovery.verify(proof);

  await end(h, t);

  await expectEnded(h, t);
});

const survived: Array<{ name: string; run(h: World, t: Tab): Promise<unknown> }> = [
  {
    name: 'a wrong second proof',
    run(h, t) {
      h.reply(SECOND, fault(401, ACCOUNT_RECOVERY_PROOF_INVALID_ERROR_ID));
      return refused(t.sdk.recovery.verifySecondFactor({ method: 'totp', code: '000000' }));
    },
  },
  {
    name: 'a passkey that did not verify the person',
    run(h, t) {
      h.reply(PASSKEY_COMPLETE, fault(400, ACCOUNT_RECOVERY_PASSKEY_NOT_VERIFIED_ERROR_ID));
      return refused(t.sdk.recovery.addPasskey());
    },
  },
  {
    name: 'a refused password',
    run(h, t) {
      h.reply(SET_PASSWORD, fault(400, 'error.api.password.policy'));
      return refused(t.sdk.recovery.setPassword(NEW_PASSWORD));
    },
  },
  {
    name: 'a closed passkey prompt',
    async run(h, t) {
      const closed = new DOMException('The operation was not allowed.', 'NotAllowedError');
      vi.spyOn(t.sdk['platform'].passkeys!, 'startRegistration').mockRejectedValueOnce(closed);
      await expect(t.sdk.recovery.addPasskey()).rejects.toBe(closed);
      expect(h.wire(PASSKEY_COMPLETE)).toEqual([]);
    },
  },
  {
    name: 'a network failure',
    run(h, t) {
      h.reply(SET_PASSWORD, network);
      return refused(t.sdk.recovery.setPassword(NEW_PASSWORD));
    },
  },
];

test.each(survived)('$name keeps the recovery session', async ({ run }) => {
  const { h, t } = recoveryWorld();
  await t.sdk.recovery.verify(proof);

  await run(h, t);

  await expectKept(h, t);
});

test('a recovery cancelled while the passkey prompt is open sends no passkey', async () => {
  const { h, t } = recoveryWorld();
  await t.sdk.recovery.verify(proof);
  const passkeys = t.sdk['platform'].passkeys!;
  const register = passkeys.startRegistration.bind(passkeys);
  vi.spyOn(passkeys, 'startRegistration').mockImplementation((options) => {
    t.sdk.recovery.cancel();
    return register(options);
  });

  expect(await refused(t.sdk.recovery.addPasskey())).toMatchObject({ id: ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID });
  expect(h.wire(PASSKEY_COMPLETE)).toEqual([]);
});

test('the session is this instance only, and never stored', async () => {
  const { h, t } = recoveryWorld();
  await t.sdk.recovery.verify(proof);

  const stored = JSON.stringify([[...h.storage.items], h.writes, { ...localStorage }, { ...sessionStorage }, document.cookie]);
  for (const secret of SECRETS) expect(stored).not.toContain(secret);
  await expectEnded(h, h.open());
  await expectKept(h, t);
});

const BFF = { enabled: true, callbackUrl: '/bff/callback', statusUrl: '/bff/status', refreshUrl: '/bff/refresh' };
const modes = [
  { mode: 'json', answer: () => pair(), config: {} },
  { mode: 'cookie', answer: () => cookie(), config: {} },
  { mode: 'bff', answer: () => pair(), config: { tokenExchange: BFF } },
];
const answers = [200, 400, 401, 403, 429, 500];

test.each(modes.flatMap((mode) => answers.map((status) => ({ ...mode, status }))))(
  'no recovery call touches the stored session in $mode mode on $status',
  async ({ answer, config, status }) => {
    for (const { name, path, operation, session, run } of calls) {
      const { h, t } = recoveryWorld(config);
      h.reply(BFF.callbackUrl, ok({ status: 'ok' }));
      h.reply(BFF.statusUrl, ok({ authenticated: true, sub: USER.id }));
      h.reply(LOGIN, ok(answer()));
      await t.sdk.signIn(PASSWORD);
      expect(t.sdk.isAuthenticated()).toBe(true);
      if (session) await t.sdk.recovery.verify(proof);
      const before = new Map(h.storage.items);
      const cached = t.sdk.getCachedTokens();
      h.requests.length = 0;
      t.events.length = 0;
      // The ids a stored session is refused with, on a call that does not carry it.
      if (status !== 200) h.reply(path, fault(status, status === 401 ? 'error.token.blocked' : 'error.qa.refused'));

      const result: unknown = await run(t.sdk).catch((error: unknown) => error);

      expect(result instanceof PassflowError, name).toBe(status !== 200);
      expect(t.sdk.isAuthenticated(), name).toBe(true);
      expect(new Map(h.storage.items), name).toEqual(before);
      expect(t.sdk.getCachedTokens(), name).toEqual(cached);
      expect(
        h.requests.every(({ url }) => url.pathname.startsWith('/auth/recovery/')),
        name,
      ).toBe(true);
      expect(h.wire(REFRESH), name).toEqual([]);
      expect(
        t.events.map(({ event }) => event),
        name,
      ).toEqual(status === 200 ? [] : [PassflowEvent.Error]);
      if (status !== 200) expect(t.of(PassflowEvent.Error)[0]).toMatchObject({ operation, originalError: result });
      const exposed = serialiseAll([result, t.events]);
      for (const secret of SECRETS) expect(exposed, name).not.toContain(secret);
      t.close();
    }
  },
);

test.each(calls)('$name: a 429 is a PassflowError with retryAfter and no request data', async ({ path, session, run }) => {
  const { h, t } = recoveryWorld();
  if (session) await t.sdk.recovery.verify(proof);
  h.reply(path, { ...fault(429, ACCOUNT_RECOVERY_RATE_LIMITED_ERROR_ID), headers: { 'retry-after': '45' } });

  const error = await refused(run(t.sdk));

  expect(error).toMatchObject({ id: ACCOUNT_RECOVERY_RATE_LIMITED_ERROR_ID, status: 429, retryAfter: 45 });
  const exposed = serialiseAll([error, t.events]);
  expect(exposed).not.toContain('"config"');
  for (const secret of [...SECRETS, USER.email]) expect(exposed).not.toContain(secret);
  expect(h.wire(path)).toHaveLength(1);
});

test('a refused text of the second factor rejects with the typed send errors', async () => {
  const { h, t } = recoveryWorld();
  await t.sdk.recovery.verify(proof);

  h.reply(SEND, fault(429, 'error.2fa.sms.quota.exceeded'));
  expect(await refused(t.sdk.recovery.sendSecondFactor('sms_otp'))).toBeInstanceOf(PassflowSmsQuotaExceededError);
  h.reply(SEND, { ...fault(429, 'error.2fa.rate_limit_exceeded'), headers: { 'retry-after': '30' } });
  const limited = await refused(t.sdk.recovery.sendSecondFactor('sms_otp'));
  expect(limited).toBeInstanceOf(PassflowSendLimitError);
  expect(limited.retryAfter).toBe(30);
});

test('a plain-text 429 keeps its status and Retry-After', async () => {
  const { h, t } = recoveryWorld();
  h.reply(START, { status: 429, data: 'Too Many Requests', headers: { 'retry-after': '45' } });

  const error = await refused(t.sdk.recovery.start({ email: USER.email }));

  expect(error).toMatchObject({ status: 429, retryAfter: 45 });
});

test('the recovery session does not show when the public object is logged or serialised', async () => {
  const { t } = recoveryWorld();
  const { recovery } = t.sdk;
  await recovery.verify(proof);

  expect(Object.keys(recovery)).not.toContain('session');
  expect(Object.values({ ...recovery })).not.toContainEqual(expect.objectContaining({ token: FIRST_SESSION }));
  const seen = new WeakSet<object>();
  const json = JSON.stringify(recovery, (_key, value: unknown) => {
    if (typeof value !== 'object' || value === null) return value;
    if (seen.has(value)) return '[seen]';
    seen.add(value);
    return value;
  });
  expect(json).not.toContain(FIRST_SESSION);
});

test('the calls work through a Proxy around the object, as a reactive framework makes one', async () => {
  const { h, t } = recoveryWorld();
  const recovery = new Proxy(t.sdk.recovery, {});

  await recovery.verify(proof);
  expect(Object.keys(recovery)).not.toContain('session');
  await recovery.verifySecondFactor({ method: 'totp', code: '123456' });
  await recovery.setPassword(NEW_PASSWORD);

  expect(h.wire(SET_PASSWORD)[0]?.headers.get('Authorization')).toBe(`Bearer ${SECOND_SESSION}`);
  await expectEnded(h, t);
});

test('addPasskey without passkey support sends nothing and keeps the recovery session', async () => {
  const { h, t } = recoveryWorld();
  await t.sdk.recovery.verify(proof);
  const platform = t.sdk['platform'];
  const { passkeys } = platform;
  platform.passkeys = undefined;

  await expect(t.sdk.recovery.addPasskey()).rejects.toThrow('Passkeys are not supported on this platform');

  platform.passkeys = passkeys;
  expect(h.wire(PASSKEY_START)).toEqual([]);
  expect(t.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation: 'recovery.passkey.add' })]);
  await expectKept(h, t);
});
