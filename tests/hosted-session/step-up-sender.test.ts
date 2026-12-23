// @vitest-environment node
// First: it installs the storage the shared helpers read when they load.
import './harness';
import { expect, test } from 'vitest';
import { isUpgradeUnavailable, PassflowEvent, totpFactor, UpgradeSessionChangedError } from '../../lib';
import { deferred, rejected, until } from '../helpers/pkce-harness';
import {
  ACCOUNT,
  accountCall,
  errorBody,
  failure,
  fetchWire,
  hosted,
  INFO,
  INFO_BODY,
  REQUIRED,
  SERVER,
  upgradeHeader,
} from './harness';

/** With the option on, a step-up repeats a request only for the person who sent it. */

const COMMIT = '/auth/session/upgrade';
const CHALLENGE = { status: 401, acrValues: '2', requiredLevel: 2 };
const ANSWER = { type: 'submit', factor: 'totp', code: '123456' } as const;
const OTHER = { ...INFO_BODY, sub: 'another-person' };
const surfaces = ['core axios', 'withAuth', 'attachAuth', 'createClient'] as const;

/** One account request is challenged once; `gate` holds that answer back. */
function fixture(gate: Promise<unknown> = Promise.resolve()) {
  const h = hosted();
  h.reply(COMMIT, {});
  const body = errorBody('error.upgrade.required', 401);
  const headers = { 'www-authenticate': upgradeHeader };
  const refuse = h.httpError(401, body, headers);
  let calls = 0;
  const wire = fetchWire([SERVER + ACCOUNT], async () => {
    calls += 1;
    if (calls > 1) return Response.json({ enabled: true });
    await gate;
    return Response.json(body, { status: 401, headers });
  });
  h.reply(ACCOUNT, async (request: Parameters<typeof refuse>[0]) => {
    calls += 1;
    if (calls > 1) return { enabled: true };
    await gate;
    return refuse(request);
  });
  return {
    h,
    sent: () => calls,
    call: (surface: (typeof surfaces)[number]) => accountCall(h, surface, wire),
  };
}

/** Installs a prompt; `answer` holds the user's code back. */
function enable(h: ReturnType<typeof hosted>, answer: Promise<typeof ANSWER> = Promise.resolve(ANSWER)) {
  let prompts = 0;
  const disable = h.sdk.upgrade.enable({
    factors: [totpFactor],
    prompt(request) {
      prompts += 1;
      request.onFactorSelected('totp');
      return answer;
    },
  });
  return { disable, prompts: () => prompts };
}

test.each(surfaces)('%s: another person signed in while the request was on its way', async (surface) => {
  const gate = deferred<void>();
  const { h, call, sent } = fixture(gate.promise);
  await h.session.refresh();
  const { disable, prompts } = enable(h);
  try {
    const result = rejected(call(surface));
    await until(() => sent() === 1);
    h.reply(INFO, OTHER);
    await h.session.refresh();
    gate.resolve();
    expect(await result).toBeInstanceOf(UpgradeSessionChangedError);
    expect(prompts()).toBe(0);
    expect(h.wire(COMMIT)).toEqual([]);
    expect(sent()).toBe(1);
  } finally {
    disable();
  }
});

test.each(surfaces)('%s: the first read finished while the request was on its way', async (surface) => {
  const gate = deferred<void>();
  const { h, call, sent } = fixture(gate.promise);
  const { disable, prompts } = enable(h);
  try {
    const result = rejected(call(surface));
    await until(() => sent() === 1);
    await h.session.refresh();
    gate.resolve();
    expect(await result).toBeInstanceOf(UpgradeSessionChangedError);
    expect(prompts()).toBe(0);
    expect(h.wire(COMMIT)).toEqual([]);
    expect(sent()).toBe(1);
  } finally {
    disable();
  }
});

test.each(surfaces)('%s: with step-up not enabled the caller gets the usual answer', async (surface) => {
  const { h, call, sent } = fixture();
  if (surface === 'withAuth') {
    const response = (await call(surface)) as Response;
    expect(response.status).toBe(401);
    expect(isUpgradeUnavailable(response)).toBe(true);
  } else {
    const error = await rejected(call(surface));
    expect(error).toMatchObject(surface === 'core axios' ? { id: 'error.upgrade.required' } : { code: 'upgrade_unavailable' });
  }
  expect(sent()).toBe(1);
  expect(h.wire(COMMIT)).toEqual([]);
});

test('elevate() begun while loading resolves; a request that joins it is refused', async () => {
  const answer = deferred<typeof ANSWER>();
  const { h, call, sent } = fixture();
  const { disable, prompts } = enable(h, answer.promise);
  try {
    const elevation = h.sdk.upgrade.elevate(CHALLENGE);
    await until(() => prompts() === 1);
    expect(await rejected(call('withAuth'))).toBeInstanceOf(UpgradeSessionChangedError);
    answer.resolve(ANSWER);
    await expect(elevation).resolves.toBeDefined();
    expect(prompts()).toBe(1);
    expect(sent()).toBe(1);
    expect(h.wire(COMMIT)).toHaveLength(1);
    expect(h.wire(INFO)).toEqual([]);
  } finally {
    disable();
  }
});

test('a known person does not join a step-up that began before the first read finished', async () => {
  const answer = deferred<typeof ANSWER>();
  const { h, call, sent } = fixture();
  const { disable, prompts } = enable(h, answer.promise);
  try {
    const elevation = rejected(h.sdk.upgrade.elevate(CHALLENGE));
    await until(() => prompts() === 1);
    await h.session.refresh();
    // Refused at once: the prompt is still open.
    expect(await rejected(call('withAuth'))).toBeInstanceOf(UpgradeSessionChangedError);
    expect(h.wire(COMMIT)).toEqual([]);
    answer.resolve(ANSWER);
    expect(await elevation).toBeInstanceOf(UpgradeSessionChangedError);
    expect(sent()).toBe(1);
  } finally {
    disable();
  }
});

test('a step-up that began before the first read finished rejects after the commit', async () => {
  const answer = deferred<typeof ANSWER>();
  const { h } = fixture();
  const { disable, prompts } = enable(h, answer.promise);
  try {
    const elevation = rejected(h.sdk.upgrade.elevate(CHALLENGE));
    await until(() => prompts() === 1);
    await h.session.refresh();
    answer.resolve(ANSWER);
    expect(await elevation).toBeInstanceOf(UpgradeSessionChangedError);
    expect(h.wire(COMMIT)).toHaveLength(1);
  } finally {
    disable();
  }
});

test('the read after the commit names another person and a failing subscriber hides the change', async () => {
  const { h, call, sent } = fixture();
  await h.session.refresh();
  // The store stops at a subscriber that throws, so the step-up never hears of the change.
  h.sdk.subscribe(
    {
      onAuthChange() {
        throw new Error('subscriber failure');
      },
    },
    [PassflowEvent.HostedSessionChanged],
  );
  const { disable } = enable(h);
  try {
    h.reply(INFO, OTHER);
    expect(await rejected(call('withAuth'))).toBeInstanceOf(UpgradeSessionChangedError);
    expect(h.wire(COMMIT)).toHaveLength(1);
    expect(sent()).toBe(1);
  } finally {
    disable();
  }
});

test('the person signed out and in again while the commit was on its way', async () => {
  const { h, call, sent } = fixture();
  await h.session.refresh();
  h.reply(COMMIT, async () => {
    h.reply(INFO, failure(401, REQUIRED));
    await h.session.refresh();
    h.reply(INFO, INFO_BODY);
    await h.session.refresh();
    return {};
  });
  const { disable } = enable(h);
  try {
    expect(await rejected(call('withAuth'))).toBeInstanceOf(UpgradeSessionChangedError);
    expect(h.session.state).toMatchObject({ status: 'signed-in', session: { sub: INFO_BODY.sub } });
    expect(sent()).toBe(1);
  } finally {
    disable();
  }
});
