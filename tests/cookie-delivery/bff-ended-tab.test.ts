// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { type PassflowConfig, PassflowEvent } from '../../lib';
import { expectNoEnd, fault, INVALID, jwt, LOGIN, LOGOUT, observe, ok, PASSWORD, pair, REFRESH, STATUS, world } from './wire';

// Longer than the wait for another tab's message after the storage was emptied.
const SETTLED = 3000;
const OTHER = { sub: 'other-user', sid: 'other-session' };
const LOGOUT_URL = '/bff/logout';
const SESSION_URL = '/bff/session';
const ORDERS = '/orders';

const bff = (refreshUrl: boolean): Partial<PassflowConfig> => ({
  tokenExchange: {
    enabled: true,
    callbackUrl: '/bff/callback',
    logoutUrl: LOGOUT_URL,
    statusUrl: SESSION_URL,
    ...(refreshUrl ? { refreshUrl: '/bff/refresh' } : {}),
  },
});

const setups = [
  { coordinated: true, refreshUrl: true },
  { coordinated: true, refreshUrl: false },
  { coordinated: false, refreshUrl: true },
  { coordinated: false, refreshUrl: false },
];
type Setup = (typeof setups)[number];

function start(coordinated: boolean, config: Partial<PassflowConfig> = {}) {
  const h = world({ coordinated });
  h.reply('/bff/callback', ok({ status: 'ok' }));
  h.reply(LOGOUT_URL, ok({}));
  h.reply(SESSION_URL, ok({ authenticated: true }));
  h.reply(LOGOUT, ok({ status: 'ok' }));
  h.reply(ORDERS, ok({ orders: [] }));
  type Tab = ReturnType<typeof h.open>;

  const settled = async <T>(promise: Promise<T>) => {
    const done = observe(promise);
    for (let i = 0; i < 30 && done.state === 'pending'; i++) await h.advance(200);
    return done;
  };
  // Without coordination a tab listens to the window's own storage event.
  const storageChanged = async () => {
    if (!coordinated) window.dispatchEvent(new StorageEvent('storage', { key: null }));
    await h.advance(SETTLED);
  };
  const open = async () => {
    const tab = h.open(config);
    await h.advance(50);
    return tab;
  };
  const signIn = async (tab: Tab, { claims = {}, idToken = true }: { claims?: object; idToken?: boolean } = {}) => {
    const { id_token: _, ...tokens } = pair();
    const answer = {
      ...tokens,
      access_token: jwt({ type: 'access', ...claims }),
      refresh_token: jwt({ type: 'refresh', ...claims }),
      ...(idToken ? { id_token: jwt({ ...claims }) } : {}),
    };
    h.reply(LOGIN, ok(answer));
    expect((await settled(tab.sdk.signIn(PASSWORD))).state).toBe('fulfilled');
    await storageChanged();
  };
  const signOut = async (tab: Tab) => {
    expect((await settled(tab.sdk.logOut())).state).toBe('fulfilled');
    await storageChanged();
  };
  return { h, open, signIn, signOut, settled, storageChanged };
}

/** Tab `a` ended because another user signed in in tab `b`. */
async function endedByOtherUser({ coordinated, refreshUrl }: Setup) {
  const s = start(coordinated, bff(refreshUrl));
  const a = await s.open();
  await s.signIn(a);
  const b = await s.open();
  await s.signIn(b, { claims: OTHER });
  expect(a.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'identity_changed', origin: 'this-tab' }]);
  expect(b.sdk.isAuthenticated()).toBe(true);
  return { ...s, a, b };
}

const ENDED = 'BFF mode, a tab ended by another user signing in in another tab';
const SETUP = '(refreshUrl: $refreshUrl, coordinated: $coordinated)';

test.each(setups)(`${ENDED}: isAuthenticated() is false ${SETUP}`, async (setup) => {
  const { a } = await endedByOtherUser(setup);

  expect(a.sdk.isAuthenticated()).toBe(false);
});

test.each(setups)(`${ENDED}: getTokens() and getTokens(true) give undefined ${SETUP}`, async (setup) => {
  const { a, settled } = await endedByOtherUser(setup);

  const read = await settled(a.sdk.getTokens());
  const refreshed = await settled(a.sdk.getTokens(true));

  expect([read, refreshed]).toEqual(Array(2).fill({ state: 'fulfilled', value: undefined }));
});

test.each(setups)(`${ENDED}: a new subscriber puts no tokens in the cache ${SETUP}`, async (setup) => {
  const { a } = await endedByOtherUser(setup);

  a.sdk.subscribe({ onAuthChange: () => undefined });

  expect(a.sdk.getCachedTokens()).toBeUndefined();
});

test.each(setups)(`${ENDED}: an SDK call rejects and is not sent ${SETUP}`, async (setup) => {
  const { h, a, b, settled } = await endedByOtherUser(setup);
  const sent = h.requests.length;

  const call = await settled(a.sdk.getTwoFactorStatus());

  expect(call).toMatchObject({ state: 'rejected', error: { id: INVALID, status: 401 } });
  expect(h.requests).toHaveLength(sent);
  expect((await settled(b.sdk.getTwoFactorStatus())).state).toBe('fulfilled');
});

test.each(setups)(`${ENDED}: a withAuth request rejects and is not sent ${SETUP}`, async (setup) => {
  const { h, a, b, settled } = await endedByOtherUser(setup);

  const call = await settled(a.sdk.withAuth(h.fetch)(ORDERS));

  expect(call).toMatchObject({ state: 'rejected', error: { id: INVALID, status: 401 } });
  expect(h.wire(ORDERS)).toEqual([]);
  expect((await settled(b.sdk.withAuth(h.fetch)(ORDERS))).state).toBe('fulfilled');
});

test.each(setups)(`${ENDED}: restoreSession() gives false and sends nothing ${SETUP}`, async (setup) => {
  const { h, a, settled } = await endedByOtherUser(setup);
  const sent = h.requests.length;

  const restored = await settled(a.sdk.restoreSession());

  expect(restored).toEqual({ state: 'fulfilled', value: false });
  expect(h.requests).toHaveLength(sent);
  expect(a.of(PassflowEvent.SessionRestored)).toEqual([]);
});

test.each(setups)(`${ENDED}: a new sign-in there works, and ends the other tab ${SETUP}`, async (setup) => {
  const { h, a, b, signIn, settled } = await endedByOtherUser(setup);

  await signIn(a);

  expect(a.sdk.isAuthenticated()).toBe(true);
  expect(await a.sdk.getTokens()).toBeDefined();
  expect((await settled(a.sdk.getTwoFactorStatus())).state).toBe('fulfilled');
  expect((await settled(a.sdk.withAuth(h.fetch)(ORDERS))).state).toBe('fulfilled');
  expect((await settled(a.sdk.restoreSession())).value).toBe(true);
  expect(b.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'identity_changed', origin: 'this-tab' }]);
  expect(b.sdk.isAuthenticated()).toBe(false);
});

test.each(setups)(`${ENDED}: logOut() sends nothing and leaves the other tab signed in ${SETUP}`, async (setup) => {
  const { h, a, b, signOut } = await endedByOtherUser(setup);

  await signOut(a);

  expect(h.wire(LOGOUT_URL)).toEqual([]);
  expect(h.wire(LOGOUT)).toEqual([]);
  expectNoEnd(b);
  expect(b.sdk.isAuthenticated()).toBe(true);
  expect(await b.sdk.getTokens()).toBeDefined();
});

test.each(setups)(`${ENDED}: reset() leaves the other tab signed in ${SETUP}`, async (setup) => {
  const { a, b, storageChanged } = await endedByOtherUser(setup);

  a.sdk.reset();
  await storageChanged();

  expectNoEnd(b);
  expect(b.sdk.isAuthenticated()).toBe(true);
  expect(await b.sdk.getTokens()).toBeDefined();
});

// With refreshUrl and no coordination a tab does not notice a sign-out in another tab.
test.each(setups.filter(({ coordinated, refreshUrl }) => coordinated || !refreshUrl))(
  `BFF mode: a tab ended by a sign-out in another tab stays signed out when the same user signs in there again ${SETUP}`,
  async ({ coordinated, refreshUrl }) => {
    const { h, open, signIn, signOut, settled } = start(coordinated, bff(refreshUrl));
    const a = await open();
    await signIn(a);
    const b = await open();
    await signOut(b);
    expect(a.of(PassflowEvent.SignOut)).toMatchObject([{ origin: 'other-tab' }]);

    await signIn(b);
    const sent = h.requests.length;

    expect(b.sdk.isAuthenticated()).toBe(true);
    expect(a.sdk.isAuthenticated()).toBe(false);
    expect(await a.sdk.getTokens()).toBeUndefined();
    expect((await settled(a.sdk.restoreSession())).value).toBe(false);
    expect((await settled(a.sdk.getTwoFactorStatus())).state).toBe('rejected');
    expect(h.requests).toHaveLength(sent);

    await signIn(a);
    expect(a.sdk.isAuthenticated()).toBe(true);
  },
);

test.each([true, false])(
  'JSON mode: a tab where nobody signed in emits nothing when it comes to the foreground (coordinated: %s)',
  async (coordinated) => {
    const { h, open } = start(coordinated);
    const tab = await open();

    tab.wake();
    await h.advance(SETTLED);

    expect(tab.events).toEqual([]);
  },
);

test.each([true, false])(
  'JSON mode: a tab that came to the foreground signed out follows a sign-in in another tab (coordinated: %s)',
  async (coordinated) => {
    const { h, open, signIn } = start(coordinated);
    const a = await open();
    a.wake();
    await h.advance(SETTLED);
    const b = await open();

    await signIn(b);

    expect(a.of(PassflowEvent.SignIn)).toMatchObject([{ origin: 'other-tab' }]);
    expect(a.sdk.isAuthenticated()).toBe(true);
  },
);

test.each([true, false])(
  'JSON mode: a sign-out in another tab gives one SignOut in a signed-in tab (coordinated: %s)',
  async (coordinated) => {
    const { h, open, signIn, signOut } = start(coordinated);
    const a = await open();
    const b = await open();
    await signIn(b);
    expect(a.sdk.isAuthenticated()).toBe(true);

    await signOut(b);
    a.wake();
    await h.advance(SETTLED);

    expect(a.of(PassflowEvent.SignOut)).toMatchObject([{ origin: 'other-tab' }]);
    expect(a.sdk.isAuthenticated()).toBe(false);
  },
);

const NO_ID_TOKEN = 'BFF mode without refreshUrl, signed in without an ID token';

test.each([true, false])(`${NO_ID_TOKEN}: coming to the foreground ends no session (coordinated: %s)`, async (coordinated) => {
  const { h, open, signIn } = start(coordinated, bff(false));
  const tab = await open();
  await signIn(tab, { idToken: false });

  tab.wake();
  await h.advance(SETTLED);

  expectNoEnd(tab);
});

test.each([true, false])(
  `${NO_ID_TOKEN}: each 401 is repeated once and ends no session (coordinated: %s)`,
  async (coordinated) => {
    const { h, open, signIn, settled } = start(coordinated, bff(false));
    const tab = await open();
    await signIn(tab, { idToken: false });
    const outcomes: { state: string; sent: number }[] = [];

    for (let i = 0; i < 3; i++) {
      const before = h.wire(STATUS).length;
      h.queue(STATUS, fault(401, INVALID));
      const { state } = await settled(tab.sdk.getTwoFactorStatus());
      await h.advance(SETTLED);
      outcomes.push({ state, sent: h.wire(STATUS).length - before });
    }

    expectNoEnd(tab);
    expect(outcomes).toEqual(Array(3).fill({ state: 'fulfilled', sent: 2 }));
    expect(h.wire(REFRESH)).toEqual([]);
  },
);

test(`${NO_ID_TOKEN}: with tab coordination a sign-out in another tab ends this tab once`, async () => {
  const { open, signIn, signOut } = start(true, bff(false));
  const a = await open();
  await signIn(a, { idToken: false });
  const b = await open();
  await signIn(b, { idToken: false });
  expectNoEnd(a);

  await signOut(b);

  expect(a.of(PassflowEvent.SignOut)).toMatchObject([{ origin: 'other-tab' }]);
  expect(a.sdk.isAuthenticated()).toBe(false);
  expect(await a.sdk.getTokens()).toBeUndefined();
});

test.each([true, false])(
  `${NO_ID_TOKEN}: another user signing in with an ID token in another tab ends this tab (coordinated: %s)`,
  async (coordinated) => {
    const { open, signIn } = start(coordinated, bff(false));
    const a = await open();
    await signIn(a, { idToken: false });
    const b = await open();

    await signIn(b, { claims: OTHER });

    expect(a.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'identity_changed', origin: 'this-tab' }]);
    expect(a.of(PassflowEvent.SignOut)).toEqual([]);
  },
);
