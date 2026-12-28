// Covers cookie and BFF delivery, including deferred commit through timers and foreground/tab coordination.
import { expect, test } from 'vitest';
import { PassflowEvent } from '../../lib';
import {
  cookie,
  deferred,
  EXCHANGE,
  expectCookie,
  jwt,
  LOGIN,
  observe,
  ok,
  PAGE,
  PASSWORD,
  pair,
  REFRESH,
  STATUS,
  until,
  world,
} from './wire';

const CONFIRM = '/auth/2fa/setup/confirm';
const VERIFY = '/auth/2fa/verify';
const CALLBACK = new URL('/bff/confirm-callback', PAGE).href;
const AUTHZ_CODE = 'bff-confirm-authorization-code';
const OTP = '628194';
const CODES = ['BFFA-CDEF-GHJK', 'BFFL-MNPQ-RSTV'];
const PENDING = { tfa_token: 'cookie.tfa.token', challenge_id: 'cookie-factor', requires_2fa: true };
const FINISHED = { enabled: true, recovery_codes: CODES, login_completed: true, success: true } as const;
const E = PassflowEvent;
const sequence = [E.TwoFactorEnabled, E.TwoFactorVerified, E.SignIn];
type World = ReturnType<typeof world>;
type Tab = ReturnType<World['open']>;

async function pending(h: World, tab: Tab) {
  h.reply(LOGIN, ok(PENDING));
  await tab.sdk.signIn(PASSWORD);
  expect(tab.sdk.isTwoFactorVerificationRequired()).toBe(true);
  tab.events.length = 0;
}

function completionEvents(tab: Tab) {
  return tab.events.filter(({ event }) => sequence.includes(event)).map(({ event }) => event);
}

function noSession(h: World, tab: Tab, id: string) {
  expect(tab.sdk.isAuthenticated()).toBe(false);
  expect(tab.sdk.getCachedTokens()?.id_token).toBeUndefined();
  expect(tab.sdk.getCachedTokens()?.access_token).toBeUndefined();
  expect(tab.sdk.getCachedTokens()?.refresh_token).toBeUndefined();
  expect(h.writes.join(' ')).not.toContain(id);
  expect(tab.of(E.TwoFactorVerified)).toEqual([]);
  expect(tab.of(E.SignIn)).toEqual([]);
}

function assertOnlyIdStored(h: World, tab: Tab, id: string, transient: string[] = []) {
  const persisted = [...h.storage.items.values()].join(' ');
  expect(persisted).toContain(id);
  expect(tab.sdk.getCachedTokens()).toMatchObject({ id_token: id });
  for (const token of transient) {
    expect(h.writes.join(' ')).not.toContain(token);
    expect(persisted).not.toContain(token);
  }
  expect(tab.of(E.TwoFactorEnabled)).toEqual([expect.objectContaining({ recoveryCodes: CODES })]);
  const otherOutputs = JSON.stringify([h.writes, tab.sdk.getCachedTokens(), tab.of(E.TwoFactorVerified), tab.of(E.SignIn)]);
  for (const code of CODES) expect(otherOutputs).not.toContain(code);
  expect(completionEvents(tab)).toEqual(sequence);
  expect(tab.sdk.isTwoFactorVerificationRequired()).toBe(false);
}

test.each([{ callback: false }, { callback: true }])('commits only the ID token (callback=$callback)', async ({ callback }) => {
  const h = world();
  const tab = h.open();
  const id = jwt({ jti: 'confirmed-cookie' });
  await pending(h, tab);
  h.reply(CONFIRM, ok(cookie(id, FINISHED)));
  const gate = deferred<void>();
  const callbacks: unknown[] = [];
  const storedAtEvent: Array<[PassflowEvent, boolean]> = [];
  tab.sdk.subscribe({
    onAuthChange: (event) => {
      if (sequence.includes(event)) storedAtEvent.push([event, h.writes.join(' ').includes(id)]);
    },
  });
  const request = tab.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    ...(callback
      ? {
          beforeSignIn(answer: { recovery_codes: string[] }) {
            callbacks.push(answer);
            return gate.promise;
          },
        }
      : {}),
  });
  const state = observe(request);
  if (callback) {
    try {
      await until(() => callbacks.length > 0 || state.state !== 'pending', 'callback reached');
      expect(callbacks).toEqual([{ recovery_codes: CODES }]);
      await h.advance(1000);
      expect(state.state).toBe('pending');
      noSession(h, tab, id);
    } finally {
      gate.resolve();
    }
  }

  const result = await request;

  expect(result).toMatchObject({ ...FINISHED, id_token: id });
  expect(result.access_token).toBeUndefined();
  expect(result.refresh_token).toBeUndefined();
  expect(h.wire(CONFIRM)).toHaveLength(1);
  expect(h.wire(CONFIRM)[0]).toMatchObject({
    body: { code: OTP, complete_login: true },
    method: 'POST',
    credentials: 'include',
  });
  expect(h.wire(CONFIRM)[0]?.headers.get('Authorization')).toBe(`Bearer ${PENDING.tfa_token}`);
  expect(h.jar).toEqual(new Set(['access', 'refresh']));
  expect(tab.sdk.isAuthenticated()).toBe(true);
  assertOnlyIdStored(h, tab, id);
  expect(tab.sdk.getCachedTokens()?.access_token).toBeUndefined();
  expect(tab.sdk.getCachedTokens()?.refresh_token).toBeUndefined();
  expect(storedAtEvent).toEqual([
    [E.TwoFactorEnabled, false],
    [E.TwoFactorVerified, true],
    [E.SignIn, true],
  ]);
  await tab.sdk.getTwoFactorStatus();
  expectCookie(h.wire(STATUS).at(-1));
});

test.each([
  { form: 'tokens', pkce: false },
  { form: 'PKCE code', pkce: true },
])('forwards $form only after beforeSignIn releases', async ({ pkce }) => {
  const h = world({ pkce, coordinated: true });
  h.reply(CALLBACK, ok({ authenticated: false }));
  const tab = h.open({ tokenExchange: { enabled: true, callbackUrl: CALLBACK } });
  const peer = h.open({ tokenExchange: { enabled: true, callbackUrl: CALLBACK } });
  const tokens = pair();
  await pending(h, tab);
  h.reply(CONFIRM, ok({ ...FINISHED, ...(pkce ? { code: AUTHZ_CODE } : tokens) }));
  h.reply(EXCHANGE, ok(tokens));
  const callbackCount = h.wire(CALLBACK).length;
  const refreshCount = h.wire(REFRESH).length;
  const gate = deferred<void>();
  const callbacks: unknown[] = [];
  const request = tab.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: (answer) => {
      callbacks.push(answer);
      return gate.promise;
    },
  });
  const state = observe(request);
  try {
    await until(() => callbacks.length > 0 || state.state !== 'pending', 'callback reached');
    expect(callbacks).toEqual([{ recovery_codes: CODES }]);
    expect(h.wire(EXCHANGE)).toHaveLength(pkce ? 1 : 0);
    if (pkce) {
      expect(h.wire(EXCHANGE)[0]).toMatchObject({
        method: 'POST',
        body: { authz_code: AUTHZ_CODE, verifier: expect.any(String) },
      });
    }
    await h.advance(61_000);
    tab.wake();
    peer.wake();
    await h.advance();
    expect(state.state).toBe('pending');
    expect(h.wire(CALLBACK)).toHaveLength(callbackCount);
    expect(h.wire(REFRESH)).toHaveLength(refreshCount);
    for (const client of [tab, peer]) noSession(h, client, tokens.id_token);
    for (const secret of [...CODES, tokens.access_token, tokens.refresh_token])
      expect(h.writes.join(' ')).not.toContain(secret);
  } finally {
    gate.resolve();
  }

  const result = await request;

  expect(result).toMatchObject(FINISHED);
  const forwards = h
    .wire(CALLBACK)
    .slice(callbackCount)
    .filter(({ method }) => method === 'POST');
  expect(forwards).toHaveLength(1);
  expect(forwards[0]?.body).toMatchObject({ access_token: tokens.access_token, refresh_token: tokens.refresh_token });
  for (const code of CODES) expect(JSON.stringify(forwards[0]?.body)).not.toContain(code);
  assertOnlyIdStored(h, tab, tokens.id_token, [tokens.access_token, tokens.refresh_token]);
});

test.each([
  { mode: 'cookie', bff: false },
  { mode: 'BFF', bff: true },
])('$mode delivery leaves the same state as verifyTwoFactor', async ({ bff }) => {
  const h = world();
  h.reply(CALLBACK, ok({ authenticated: false }));
  const answer = bff ? pair() : cookie(jwt({ jti: 'same-state' }));
  h.reply(CONFIRM, ok({ ...answer, ...FINISHED }));
  h.reply(VERIFY, ok({ ...answer, success: true }));
  const finish = async (complete: (sdk: Tab['sdk']) => Promise<unknown>) => {
    const tab = h.open(bff ? { tokenExchange: { enabled: true, callbackUrl: CALLBACK } } : {});
    await pending(h, tab);
    await complete(tab.sdk);
    const state = {
      stored: Object.fromEntries(h.storage.items),
      cached: tab.sdk.getCachedTokens(),
      authenticated: tab.sdk.isAuthenticated(),
      signIns: tab.of(E.SignIn),
    };
    tab.close();
    return state;
  };

  const verified = await finish((sdk) => sdk.verifyTwoFactor(OTP));
  const confirmed = await finish((sdk) => sdk.confirmTwoFactorEnrollment(OTP, { completeLogin: true }));

  expect(confirmed).toEqual(verified);
  expect(confirmed.authenticated).toBe(true);
});

test('a cookie app reloaded while beforeSignIn waits is signed out', async () => {
  const h = world();
  const tab = h.open();
  await pending(h, tab);
  h.reply(CONFIRM, ok(cookie(jwt({ jti: 'reloaded' }), FINISHED)));
  let waiting = false;
  tab.sdk.confirmTwoFactorEnrollment(OTP, {
    completeLogin: true,
    beforeSignIn: () => {
      waiting = true;
      return new Promise(() => undefined);
    },
  });
  await until(() => waiting, 'callback reached');
  tab.close();

  const reloaded = h.open();

  expect(h.jar).toEqual(new Set(['access', 'refresh']));
  expect(reloaded.sdk.isAuthenticated()).toBe(false);
  await expect(reloaded.sdk.restoreSession()).resolves.toBe(false);
  expect(reloaded.sdk.isAuthenticated()).toBe(false);
  expect(reloaded.of(E.SignIn)).toEqual([]);
});
