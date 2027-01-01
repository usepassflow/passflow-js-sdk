import { expect, test, vi } from 'vitest';
import { PassflowError, PassflowEvent, type PassflowOperation } from '../../lib';
import {
  begin,
  ceremony,
  emailProof,
  ended,
  expectEnded,
  expectNoAuthEvents,
  expectNoSecrets,
  expectOneError,
  factor,
  factorProof,
  finish,
  hostedInfo,
  ok,
  password,
  path,
  refusal,
  rejected,
  sentCode,
  sessions,
  setup,
  started,
  tokens,
  USER,
  type World,
  world,
} from './fixture';

const newerProof = { ...emailProof, recovery_id: 'recovery-id-b', code: '37190248' };

const hostedRequired = 'error.api.hosted_session.required';
const tokenInvalid = 'error.api.request.token.invalid';

async function readSignedInHostedSession(h: World) {
  const hosted = h.sdk.hostedSession;
  if (!hosted) throw new Error('Expected a hosted session');
  h.reply(path.info, ok(hostedInfo()));
  expect(await hosted.refresh()).toMatchObject({ status: 'signed-in', session: { sub: USER.id } });
  h.events.length = 0;
  return hosted;
}

test.each([
  { id: hostedRequired, bearer: true, status: 'signed-out' },
  { id: tokenInvalid, bearer: false, status: 'signed-out' },
  { id: tokenInvalid, bearer: true, status: 'signed-in' },
  { id: ended, bearer: true, status: 'signed-in' },
  { id: 'error.recovery.proof.invalid', bearer: true, status: 'signed-in' },
] as const)('a recovery 401 with $id (bearer: $bearer) leaves the hosted login $status', async ({ id, bearer, status }) => {
  const h = world({ hosted: true });
  const hosted = await readSignedInHostedSession(h);
  const before = hosted.state;
  const endpoint = bearer ? path.password : path.start;
  const body = bearer ? { password } : { email: USER.email };
  if (bearer) await begin(h);
  h.reply(endpoint, refusal(401, id));

  const error = await rejected(bearer ? h.sdk.recovery.setPassword(password) : h.sdk.recovery.start({ email: USER.email }));

  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id, status: 401 });
  expect(h.post(endpoint, body).headers.get('authorization')).toBe(bearer ? `Bearer ${sessions.first}` : null);
  expectOneError(h, bearer ? 'recovery.password.set' : 'recovery.start', id);
  expect(hosted.state).toEqual(status === 'signed-in' ? before : { status: 'signed-out' });
  expect(h.sdk.isAuthenticated()).toBe(status === 'signed-in');
  expect(h.sdk.getCachedTokens()?.id_token).toBeUndefined();
  expect(h.wire(path.info)).toHaveLength(1);
  expect(h.wire(path.refresh)).toEqual([]);
  if (status === 'signed-in') {
    expect(h.of(PassflowEvent.HostedSessionChanged)).toEqual([]);
    expectNoAuthEvents(h);
  }
});

test('a hosted-session-required account 401 still signs out the hosted login', async () => {
  const h = world({ hosted: true });
  const hosted = await readSignedInHostedSession(h);
  h.reply(path.account, refusal(401, hostedRequired));

  await expect(h.sdk.getTwoFactorStatus()).rejects.toBeDefined();

  expect(h.wire(path.account)).toHaveLength(1);
  expect(hosted.state).toEqual({ status: 'signed-out' });
  expect(h.sdk.isAuthenticated()).toBe(false);
});

test('does not refresh an expired access token to handle a refused recovery', async () => {
  const h = world();
  const now = Date.now();
  const initial = tokens('stored-login', 3600);
  h.sdk.setTokens(initial);
  expect(h.sdk.isAuthenticated()).toBe(true);
  h.events.length = 0;
  const stored = h.platformWrites
    .filter(({ value }) => value.includes(initial.refresh_token))
    .map(({ key }) => [key, localStorage.getItem(key)] as const);
  expect(stored.length).toBeGreaterThan(0);
  const id = 'error.api.request.token.invalid';
  h.reply(path.refresh, ok(tokens('unexpected-refresh')));
  h.reply(path.password, refusal(401, id));
  // Move wall time past the access expiry without running the signed-in client's own timers.
  vi.setSystemTime(now + 3_601_000);
  await begin(h);

  const error = await rejected(h.sdk.recovery.setPassword(password));

  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ status: 401, id });
  h.post(path.password, { password }, sessions.first);
  expectOneError(h, 'recovery.password.set', id);
  expect(h.wire(path.refresh)).toEqual([]);
  expect(h.sdk.getCachedTokens()).toMatchObject(initial);
  for (const [key, value] of stored) expect(localStorage.getItem(key)).toBe(value);
  expectNoAuthEvents(h);
});

const refusals: {
  uri: string;
  operation: PassflowOperation;
  stage?: 'second_factor' | 'set_up';
  invoke(h: World): Promise<unknown>;
}[] = [
  { uri: path.start, operation: 'recovery.start', invoke: (h) => h.sdk.recovery.start({ email: USER.email }) },
  { uri: path.admin, operation: 'recovery.request-admin', invoke: (h) => h.sdk.recovery.requestAdmin({ email: USER.email }) },
  { uri: path.verify, operation: 'recovery.verify', invoke: (h) => h.sdk.recovery.verify(emailProof) },
  {
    uri: path.send,
    operation: 'recovery.second-factor.send',
    stage: 'second_factor',
    invoke: (h) => h.sdk.recovery.sendSecondFactor('sms_otp'),
  },
  {
    uri: path.prove,
    operation: 'recovery.second-factor.verify',
    stage: 'second_factor',
    invoke: (h) => h.sdk.recovery.verifySecondFactor(factorProof),
  },
  {
    uri: path.passkeyStart,
    operation: 'recovery.passkey.add',
    stage: 'set_up',
    invoke: (h) => h.sdk.recovery.addPasskey(),
  },
  {
    uri: path.password,
    operation: 'recovery.password.set',
    stage: 'set_up',
    invoke: (h) => h.sdk.recovery.setPassword(password),
  },
];

test.each(refusals)('$operation reports a server refusal once, with Retry-After and no credential leak', async (row) => {
  const h = world();
  if (row.stage === 'second_factor') {
    h.reply(path.verify, ok({ ...factor, recovery_session: sessions.first }));
    await expect(h.sdk.recovery.verify(emailProof)).resolves.toEqual(factor);
  } else if (row.stage === 'set_up') {
    await begin(h);
  }
  const id = 'error.fixture.rate_limited';
  h.reply(row.uri, refusal(429, id, { 'Retry-After': '37' }));

  const error = await rejected(row.invoke(h));

  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id, status: 429, retryAfter: 37 });
  expect(h.wire(row.uri)).toHaveLength(1);
  expectOneError(h, row.operation, id);
  expectNoSecrets([error, h.events], [emailProof.code, factorProof.code, password, sessions.first]);
  expectNoAuthEvents(h);
});

test('reports the proxy status for a plain-text 429 instead of a JSON error', async () => {
  const h = world();
  h.reply(path.start, {
    status: 429,
    headers: { 'content-type': 'text/plain' },
    data: 'Too many requests at the gateway.',
  });

  const error = await rejected(h.sdk.recovery.start({ email: USER.email }));

  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ status: 429 });
  h.post(path.start, { email: USER.email });
  expectOneError(h, 'recovery.start');
});

test.each(['start succeeds', 'start refuses', 'verify routes to admin', 'verify refuses', 'app changes'] as const)(
  'drops the earlier recovery when %s',
  async (action) => {
    const h = world();
    await begin(h);
    const id = 'error.fixture.refused';
    switch (action) {
      case 'start succeeds':
        h.reply(path.start, ok(started));
        await expect(h.sdk.recovery.start({ email: USER.email })).resolves.toEqual(started);
        break;
      case 'start refuses': {
        const response = h.hold(path.start);
        const pending = rejected(h.sdk.recovery.start({ email: USER.email }));
        await response.observed(pending);
        await expectEnded(h);
        response.release(refusal(400, id));
        expect(await pending).toMatchObject({ status: 400, id });
        break;
      }
      case 'verify routes to admin':
        h.reply(path.verify, ok({ next: 'admin' }));
        await expect(h.sdk.recovery.verify(newerProof)).resolves.toEqual({ next: 'admin' });
        break;
      case 'verify refuses': {
        const response = h.hold(path.verify);
        const pending = rejected(h.sdk.recovery.verify(newerProof));
        await response.observed(pending);
        await expectEnded(h);
        response.release(refusal(400, id));
        expect(await pending).toMatchObject({ status: 400, id });
        break;
      }
      case 'app changes':
        h.sdk.setAppId('another-recovery-app');
        break;
    }

    await expectEnded(h);
  },
);

test.each(['initial proof', 'second proof'] as const)('rejects a late %s without replacing the newer bearer', async (stage) => {
  const h = world();
  if (stage === 'second proof') {
    h.reply(path.verify, ok({ ...factor, recovery_session: sessions.first }));
    await expect(h.sdk.recovery.verify(emailProof)).resolves.toEqual(factor);
  }
  const held = h.hold(stage === 'initial proof' ? path.verify : path.prove);
  const old = rejected(
    stage === 'initial proof' ? h.sdk.recovery.verify(emailProof) : h.sdk.recovery.verifySecondFactor(factorProof),
  );
  await held.observed(old);
  await begin(h, sessions.second, setup, newerProof);
  held.release(ok({ ...setup, recovery_session: 'stale.recovery.fixture' }));

  const error = await old;
  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ status: 401, id: ended });

  h.reply(path.password, ok(finish('password')));
  await expect(h.sdk.recovery.setPassword(password)).resolves.toEqual(finish('password'));
  h.post(path.password, { password }, sessions.second);
});

test.each(['password', 'passkey'] as const)('returns a late %s finish without ending the newer recovery', async (method) => {
  const h = world();
  await begin(h);
  h.reply(path.passkeyStart, ok(ceremony));
  const endpoint = method === 'password' ? path.password : path.passkeyComplete;
  const held = h.hold(endpoint);
  const old = method === 'password' ? h.sdk.recovery.setPassword(password) : h.sdk.recovery.addPasskey();
  const sent = await held.observed(old);
  expect(sent.headers.get('authorization')).toBe(`Bearer ${sessions.first}`);
  h.reply(path.verify, ok({ ...factor, recovery_session: sessions.second }));
  await expect(h.sdk.recovery.verify(newerProof)).resolves.toEqual(factor);
  held.release(ok(finish(method)));

  await expect(old).resolves.toEqual(finish(method));

  h.reply(path.send, ok(sentCode));
  await expect(h.sdk.recovery.sendSecondFactor('sms_otp')).resolves.toEqual(sentCode);
  h.post(path.send, { method: 'sms_otp' }, sessions.second);
});
