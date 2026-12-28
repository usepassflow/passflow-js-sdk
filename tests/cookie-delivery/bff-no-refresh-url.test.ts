// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowEvent } from '../../lib';
import {
  expectNoEnd,
  fault,
  INVALID,
  jwt,
  LOGIN,
  LOGOUT,
  observe,
  ok,
  PASSWORD,
  pair,
  REFRESH,
  STATUS,
  until,
  world,
} from './wire';

const BFF = { tokenExchange: { enabled: true, callbackUrl: '/bff/callback' } };
// Longer than the wait for another tab's message after the storage was emptied.
const SETTLED = 3000;

async function signedIn(coordinated: boolean) {
  const h = world({ coordinated });
  h.reply('/bff/callback', ok({ status: 'ok' }));
  h.reply(LOGOUT, ok({ status: 'ok' }));

  const open = async () => {
    const tab = h.open(BFF);
    await h.advance();
    return tab;
  };
  const signIn = async (tab: ReturnType<typeof h.open>, idToken = jwt()) => {
    h.reply(LOGIN, ok({ ...pair(), id_token: idToken }));
    const done = observe(tab.sdk.signIn(PASSWORD));
    await until(() => done.state !== 'pending', 'the sign-in settles');
    expect(done.state).toBe('fulfilled');
    await h.advance();
  };
  // Without coordination a tab listens to the window's own storage event.
  const storageChanged = async () => {
    if (!coordinated) window.dispatchEvent(new StorageEvent('storage', { key: null }));
    await h.advance(SETTLED);
  };

  const a = await open();
  await signIn(a);
  expectNoEnd(a);
  return { h, a, open, signIn, storageChanged };
}

test.each([true, false])('BFF mode without refreshUrl: a 401 ends no session (coordinated: %s)', async (coordinated) => {
  const { h, a } = await signedIn(coordinated);
  h.queue(STATUS, fault(401, INVALID));

  const call = observe(a.sdk.getTwoFactorStatus());
  await h.advance(SETTLED);

  expect(call.state).toBe('fulfilled');
  expect(h.wire(STATUS)).toHaveLength(2);
  expect(h.wire(REFRESH)).toEqual([]);
  expectNoEnd(a);
  expect(a.sdk.isAuthenticated()).toBe(true);
});

test.each([true, false])(
  'BFF mode without refreshUrl: a later 401 is handled the same way as the first (coordinated: %s)',
  async (coordinated) => {
    const { h, a } = await signedIn(coordinated);
    const outcomes: { state: string; sent: number }[] = [];

    for (let i = 0; i < 3; i++) {
      const before = h.wire(STATUS).length;
      h.queue(STATUS, fault(401, INVALID));
      const call = observe(a.sdk.getTwoFactorStatus());
      await h.advance(SETTLED);
      outcomes.push({ state: call.state, sent: h.wire(STATUS).length - before });
    }

    expect(outcomes).toEqual(Array(3).fill({ state: 'fulfilled', sent: 2 }));
    expect(h.wire(REFRESH)).toEqual([]);
  },
);

test.each([true, false])(
  'BFF mode without refreshUrl: on a page opened with a stored ID token a 401 rejects the call and ends no session (coordinated: %s)',
  async (coordinated) => {
    const { h, a, open } = await signedIn(coordinated);
    a.close();
    const tab = await open();
    h.queue(STATUS, fault(401, INVALID));

    const call = observe(tab.sdk.getTwoFactorStatus());
    await h.advance(SETTLED);

    expect(call).toMatchObject({ state: 'rejected', error: { id: INVALID, status: 401 } });
    expect(h.wire(STATUS)).toHaveLength(1);
    expect(h.wire(REFRESH)).toEqual([]);
    expectNoEnd(tab);
    expect(tab.sdk.isAuthenticated()).toBe(true);

    // The 401 is kept in the stored session state, which the next page load reads.
    tab.close();
    const next = await open();
    expect(next.sdk.isAuthenticated()).toBe(false);
    expectNoEnd(next);
  },
);

test.each([
  { page: 'signed in on this page', coordinated: true },
  { page: 'signed in on this page', coordinated: false },
  { page: 'opened with a stored ID token', coordinated: true },
  { page: 'opened with a stored ID token', coordinated: false },
])(
  'BFF mode without refreshUrl: coming to the foreground ends no session ($page, coordinated: $coordinated)',
  async ({ page, coordinated }) => {
    const { h, a, open } = await signedIn(coordinated);
    let tab = a;
    if (page === 'opened with a stored ID token') {
      a.close();
      tab = await open();
    }
    expect(tab.sdk.isAuthenticated()).toBe(true);

    tab.wake();
    await h.advance(SETTLED);

    expect(h.wire(REFRESH)).toEqual([]);
    expectNoEnd(tab);
    expect(tab.sdk.isAuthenticated()).toBe(true);
  },
);

test.each([true, false])(
  'BFF mode without refreshUrl: the same user signing in in another tab ends no session (coordinated: %s)',
  async (coordinated) => {
    const { a, open, signIn, storageChanged } = await signedIn(coordinated);
    const b = await open();

    await signIn(b, jwt({ jti: 'second' }));
    await storageChanged();

    expectNoEnd(a);
    expect(a.sdk.isAuthenticated()).toBe(true);
  },
);

test.each([true, false])(
  'BFF mode without refreshUrl: a sign-out in another tab ends this tab once (coordinated: %s)',
  async (coordinated) => {
    const { h, a, open, storageChanged } = await signedIn(coordinated);
    const b = await open();

    const out = observe(b.sdk.logOut());
    for (let i = 0; i < 20 && out.state === 'pending'; i++) await h.advance(500);
    expect(out.state).toBe('fulfilled');
    await storageChanged();

    expect(a.of(PassflowEvent.SignOut)).toMatchObject([{ origin: 'other-tab' }]);
    expect(a.sdk.isAuthenticated()).toBe(false);
  },
);

test.each([true, false])(
  'BFF mode without refreshUrl: another user signing in in another tab ends this tab with identity_changed (coordinated: %s)',
  async (coordinated) => {
    const { a, open, signIn, storageChanged } = await signedIn(coordinated);
    const b = await open();

    await signIn(b, jwt({ sub: 'other-user', sid: 'other-session' }));
    await storageChanged();

    expect(a.of(PassflowEvent.SessionExpired)).toEqual([{ reason: 'identity_changed', origin: 'this-tab' }]);
    expect(a.of(PassflowEvent.SignOut)).toEqual([]);
  },
);
