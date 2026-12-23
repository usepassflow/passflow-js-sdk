// @vitest-environment node
// First: it installs the storage the shared helpers read when they load.
import './harness';
import { expect, test } from 'vitest';
import { emailOtpFactor, PASSFLOW_CLOUD_URL, totpFactor, UpgradeSessionChangedError } from '../../lib';
import { deferred, rejected, until } from '../helpers/pkce-harness';
import {
  ACCOUNT,
  APP,
  accountCall,
  errorBody,
  expectHeaders,
  failure,
  fetchWire,
  hosted,
  INFO,
  INFO_BODY,
  REQUIRED,
  SERVER,
  SESSION_APP,
  type Surface,
  upgradeHeader,
} from './harness';

const START = '/auth/session/upgrade/start';
const COMMIT = '/auth/session/upgrade';
const START_ANSWER = { challenge_id: 'step-up', method: 'email_otp', expires_at: '2099-01-01T00:00:00Z' };
const CHALLENGE = { status: 401, acrValues: '2', requiredLevel: 2 };
const header = { 'www-authenticate': upgradeHeader };
const challengeBody = (status: number) => errorBody('error.upgrade.required', status);

function fixture(surface: Surface | 'elevate', status = 401, url: string | null = SERVER, repeatChallenge = false) {
  const h = hosted({ config: { url: url ?? undefined } });
  const origin = url ?? PASSFLOW_CLOUD_URL;
  const trace: string[] = [];
  h.reply(START, () => {
    trace.push(START);
    return START_ANSWER;
  });
  h.reply(COMMIT, () => {
    trace.push(COMMIT);
    return {};
  });
  h.reply(INFO, () => {
    trace.push(INFO);
    return { ...INFO_BODY, acr: '2' };
  });
  h.queue(INFO, INFO_BODY);
  const refuse = h.httpError(status, challengeBody(status), header);
  const call = fetchWire([origin + ACCOUNT], () => {
    trace.push(ACCOUNT);
    if (trace.filter((path) => path === ACCOUNT).length === 1 || repeatChallenge) {
      return Response.json(challengeBody(status), { status, headers: header });
    }
    return Response.json({ enabled: true });
  });
  h.queue(
    ACCOUNT,
    (request: Parameters<typeof refuse>[0]) => {
      trace.push(ACCOUNT);
      return refuse(request);
    },
    (request: Parameters<typeof refuse>[0]) => {
      trace.push(ACCOUNT);
      return repeatChallenge ? refuse(request) : { enabled: true };
    },
  );
  const run = () =>
    surface === 'elevate'
      ? h.sdk.upgrade.elevate(CHALLENGE, { kind: 'imperative' })
      : accountCall(h, surface, call, origin + ACCOUNT);
  return { h, call, trace, run };
}

function enable(h: ReturnType<typeof hosted>, prompts: unknown[], factor: 'totp' | 'email_otp' = 'totp') {
  return h.sdk.upgrade.enable({
    factors: [factor === 'email_otp' ? emailOtpFactor : totpFactor],
    prompt: async (request) => {
      prompts.push(request.previousError ?? request.challenge);
      if (request.previousError) return { type: 'cancel' };
      request.onFactorSelected(factor);
      return { type: 'submit', factor, code: '123456' };
    },
  });
}

function expectUpgradeWire(h: ReturnType<typeof hosted>, app: string, starts = false) {
  if (!starts) expect(h.wire(START)).toEqual([]);
  for (const path of starts ? [START, COMMIT] : [COMMIT]) {
    expect(h.wire(path)).toHaveLength(1);
    const request = h.wire(path)[0]!;
    expect(request.method).toBe('post');
    expect(request.withCredentials).toBe(true);
    expectHeaders(request.headers, app);
  }
}

const successRows = (['core axios', 'withAuth', 'attachAuth', 'createClient'] as const).flatMap((surface) =>
  [401, 403].map((status) => ({ surface, status })),
);

test.each(successRows)('REQ-12 $surface handles $status and repeats once after info', async ({ surface, status }) => {
  const { h, run, trace } = fixture(surface, status);
  expect(h.sdk.hostedUpgrade).toBe(h.sdk.upgrade);
  await h.session.refresh();
  const prompts: unknown[] = [];
  const disable = enable(h, prompts, 'email_otp');
  try {
    const result = await run();
    if (surface === 'withAuth') expect((result as Response).status).toBe(200);
    else if (surface === 'core axios') expect(result).toEqual({ enabled: true });
    else expect(result).toMatchObject({ status: 200, data: { enabled: true } });
    expect(trace).toEqual([ACCOUNT, START, COMMIT, INFO, ACCOUNT]);
    expect(prompts).toHaveLength(1);
    expectUpgradeWire(h, SESSION_APP, true);
    expect(h.session.state).toMatchObject({ status: 'signed-in', session: { acr: '2' } });
  } finally {
    disable();
  }
});

test('REQ-12 under a parent elevate() uses the configured app and reads nothing', async () => {
  const { h, run, trace } = fixture('elevate', 403);
  const disable = enable(h, [], 'email_otp');
  try {
    await expect(run()).resolves.toBeDefined();
    expect(trace).toEqual([START, COMMIT]);
    expectUpgradeWire(h, APP, true);
    expect(h.wire(INFO)).toEqual([]);
    expect(h.session.state).toEqual({ status: 'loading' });
  } finally {
    disable();
  }
});

test.each(successRows)(
  'REQ-12 under a parent $surface does not repeat a request answered $status',
  async ({ surface, status }) => {
    const { h, run, trace } = fixture(surface, status);
    const prompts: unknown[] = [];
    const disable = enable(h, prompts, 'email_otp');
    try {
      expect(await rejected(run())).toBeInstanceOf(UpgradeSessionChangedError);
      expect(prompts).toEqual([]);
      expect(trace).toEqual([ACCOUNT]);
      expect(h.session.state).toEqual({ status: 'loading' });
    } finally {
      disable();
    }
  },
);

test('REQ-12 step-up scopes requests to the effective origin when no server URL was configured', async () => {
  const { h, run, trace } = fixture('withAuth', 401, null);
  await h.session.refresh();
  const disable = enable(h, []);
  try {
    expect(((await run()) as Response).status).toBe(200);
    expect(trace).toEqual([ACCOUNT, COMMIT, INFO, ACCOUNT]);
    expectUpgradeWire(h, SESSION_APP);
  } finally {
    disable();
  }
});

const changedRows = (['core axios', 'withAuth', 'attachAuth', 'elevate'] as const).flatMap((surface) =>
  ['500', 'different subject'].map((reason) => ({ surface, reason })),
);
test.each(changedRows)('REQ-12 $surface rejects on $reason after commit', async ({ surface, reason }) => {
  const { h, run, trace } = fixture(surface);
  await h.session.refresh();
  trace.length = 0;
  h.reply(INFO, () => {
    trace.push(INFO);
    return reason === '500' ? failure(500) : { ...INFO_BODY, sub: 'a-different-person', acr: '2' };
  });
  const disable = enable(h, []);
  try {
    const error = (await rejected(run())) as UpgradeSessionChangedError;
    expect(error).toBeInstanceOf(UpgradeSessionChangedError);
    expect(error.code).toBe('upgrade_session_changed');
    if (reason === '500') {
      expect(h.session.state.status).toBe('error');
      if (h.session.state.status === 'error') expect(error.cause).toBe(h.session.state.error);
    } else {
      expect(error.cause).toBeUndefined();
      expect(h.session.state).toMatchObject({ status: 'signed-in', session: { sub: 'a-different-person' } });
    }
    expect(trace).toEqual(surface === 'elevate' ? [COMMIT, INFO] : [ACCOUNT, COMMIT, INFO]);
  } finally {
    disable();
  }
});

test.each(['core axios', 'withAuth'] as const)(
  'REQ-12 %s does not open a second step-up if the replay is challenged',
  async (surface) => {
    const { h, run, trace } = fixture(surface, 403, SERVER, true);
    await h.session.refresh();
    trace.length = 0;
    const prompts: unknown[] = [];
    const disable = enable(h, prompts);
    try {
      if (surface === 'withAuth') {
        const response = (await run()) as Response;
        expect(response.status).toBe(403);
        expect(await response.json()).toEqual(challengeBody(403));
      } else await expect(run()).rejects.toBeDefined();
      expect(trace).toEqual([ACCOUNT, COMMIT, INFO, ACCOUNT]);
      expect(prompts).toHaveLength(1);
    } finally {
      disable();
    }
  },
);

test.each([START, COMMIT])('REQ-10 REQ-12 missing hosted session at %s ends the flight', async (path) => {
  const { h, run } = fixture('elevate');
  await h.session.refresh();
  h.reply(path, failure(401, REQUIRED));
  const disable = enable(h, [], path === START ? 'email_otp' : 'totp');
  try {
    const error = await rejected(run());
    if (path === START) expect(error).toBeInstanceOf(UpgradeSessionChangedError);
    expect(h.session.state).toEqual({ status: 'signed-out' });
    expect(h.paths()).toEqual(path === START ? [INFO, START] : [INFO, COMMIT]);
  } finally {
    disable();
  }
});

test('REQ-12 a wrong code does not end the session', async () => {
  const { h, run } = fixture('elevate');
  const before = await h.session.refresh();
  h.reply(COMMIT, failure(401, 'error.api.request.2fa_code.invalid'));
  const prompts: unknown[] = [];
  const disable = enable(h, prompts);
  try {
    await rejected(run());
    expect(h.session.state).toBe(before);
    expect(h.paths()).toEqual([INFO, COMMIT]);
  } finally {
    disable();
  }
});

test.each(['different subject', 'signed-out'])('REQ-12 %s drops an open step-up before any commit', async (change) => {
  const { h, run, trace } = fixture('withAuth');
  await h.session.refresh();
  trace.length = 0;
  const open = deferred<{ type: 'submit'; factor: 'totp'; code: string }>();
  let prompting = false;
  const disable = h.sdk.upgrade.enable({
    factors: [totpFactor],
    prompt(request) {
      request.onFactorSelected('totp');
      prompting = true;
      return open.promise;
    },
  });
  try {
    const result = rejected(run());
    await until(() => prompting);
    h.reply(INFO, change === 'signed-out' ? failure(401, REQUIRED) : { ...INFO_BODY, sub: 'another-person' });
    await h.session.refresh();
    open.resolve({ type: 'submit', factor: 'totp', code: '123456' });
    expect(await result).toBeInstanceOf(UpgradeSessionChangedError);
    expect(h.wire(COMMIT)).toEqual([]);
    expect(trace.filter((path) => path === ACCOUNT)).toEqual([ACCOUNT]);
  } finally {
    disable();
  }
});

test('REQ-12 withAuth handles a step-up inside the configured server path prefix', async () => {
  const { h, run, trace } = fixture('withAuth', 401, SERVER + '/prefix');
  await h.session.refresh();
  const disable = enable(h, []);
  try {
    expect(((await run()) as Response).status).toBe(200);
    expect(trace).toEqual([ACCOUNT, COMMIT, INFO, ACCOUNT]);
    expectUpgradeWire(h, SESSION_APP);
  } finally {
    disable();
  }
});

test('REQ-12 a higher acr satisfies imperative elevation without moving authTime', async () => {
  const { h } = fixture('elevate');
  await h.session.refresh();
  const disable = enable(h, []);
  try {
    await expect(h.sdk.upgrade({ acrValues: '2', maxAge: 5 })).resolves.toMatchObject({ status: 'elevated' });
    expect(h.session.state).toMatchObject({
      status: 'signed-in',
      session: { acr: '2', authTime: INFO_BODY.auth_time },
    });
    expect(h.paths()).toEqual([INFO, COMMIT, INFO]);
  } finally {
    disable();
  }
});

test('REQ-12 a person known when the step-up began is checked even while a read is pending', async () => {
  const { h, run } = fixture('elevate');
  await h.session.refresh();
  const open = deferred<{ type: 'submit'; factor: 'totp'; code: string }>();
  let prompting = false;
  const disable = h.sdk.upgrade.enable({
    factors: [totpFactor],
    prompt(request) {
      request.onFactorSelected('totp');
      prompting = true;
      return open.promise;
    },
  });
  try {
    const result = rejected(run());
    await until(() => prompting);
    h.reply(INFO, failure(500));
    await h.session.refresh();
    const pending = deferred<unknown>();
    h.queue(INFO, () => pending.promise);
    h.reply(INFO, { ...INFO_BODY, sub: 'another-person' });
    const reading = h.session.refresh();
    await until(() => h.wire(INFO).length === 3);
    expect(h.session.state).toEqual({ status: 'loading' });
    open.resolve({ type: 'submit', factor: 'totp', code: '123456' });
    await until(() => h.wire(COMMIT).length === 1);
    pending.resolve({ ...INFO_BODY, sub: 'another-person' });
    expect(await result).toBeInstanceOf(UpgradeSessionChangedError);
    await reading;
  } finally {
    disable();
  }
});
