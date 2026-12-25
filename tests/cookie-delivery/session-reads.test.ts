// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, expect, test, vi } from 'vitest';
import type { Passflow } from '../../lib';
import { StorageManager } from '../../lib/storage';
import { APP, INVALID, jwt, LOGOUT, ok, world } from './wire';

// Every public function that reads the tokens from the storage the tabs share. In a tab whose session has
// ended they may be another user's, so each read is guarded or has its reason here. A function that starts
// to read them fails this test until it is listed.
const READS: Record<string, string> = {
  getTokens: 'guarded',
  isAuthenticated: 'guarded',
  session: 'guarded: through getTokens()',
  restoreSession: 'guarded',
  refreshToken: 'guarded: the refresh is refused',
  getToken: 'reads the JSON tokens only, and a cookie app has none',
  logOut: 'compares the stored user with its own to decide what to end, and answers with its own',
  reset: 'compares the stored user with its own to decide what to delete',
  revokeSession: 'compares the stored session id with the given one; the request is refused',
  joinInvitation: 'reads the scopes; the request is refused',
  createTenant: 'reads the JSON access token only, and a cookie app has none',
  'tenant.createTenant': 'reads the JSON access token only, and a cookie app has none',
  'tenant.getTenantDetails': 'reads the JSON access token only, and a cookie app has none',
  'tenant.getTenantUserMembership': 'reads the JSON access token only, and a cookie app has none',
  'tenant.getUserTenantMembership': 'reads the JSON access token only, and a cookie app has none',
};

/** The public members of a class in `lib`, by the source: at run time private ones look the same. */
const members = (path: string, name: string): string[] => {
  const source = readFileSync(join(process.cwd(), 'lib', path), 'utf8');
  return [
    ...source
      .slice(source.indexOf(`export class ${name} `))
      .matchAll(/^ {2}(?:async |get |public |readonly )*(\w+)(?:<[^>]*>)?[(?:]/gm),
  ]
    .map(([, member]) => member as string)
    .filter((member) => member !== 'constructor');
};
const SERVICES = ['tenant', 'twoFactor', 'bankLock', 'upgrade'];
const PUBLIC = [
  ...members('passflow.ts', 'Passflow').filter((name) => !SERVICES.includes(name)),
  ...members('services/tenant-service.ts', 'TenantService').map((name) => `tenant.${name}`),
  ...members('services/two-factor-service.ts', 'TwoFactorService').map((name) => `twoFactor.${name}`),
  ...members('services/bank-lock-service.ts', 'BankLockService').map((name) => `bankLock.${name}`),
  ...['enable', 'elevate', 'withAuth', 'attachAuth'].map((name) => `upgrade.${name}`),
];

const OTHER = jwt({ sub: 'other-user', sid: 'other-session' });

afterEach(() => vi.restoreAllMocks());

type World = ReturnType<typeof world>;

async function openTab(how: 'signed in' | 'another user signed in' | 'signed out before') {
  const h = world({ coordinated: true });
  h.reply(LOGOUT, ok({}));
  const a = h.open();
  await h.signIn(a);
  if (how === 'signed in') return { h, sdk: a.sdk as unknown as Record<string, unknown> };
  if (how === 'signed out before') {
    const signedOut = a.sdk.logOut();
    await h.advance();
    await signedOut;
  }
  const b = h.open();
  await h.advance(500);
  await h.signIn(b, OTHER);
  await h.advance();
  return { h, sdk: a.sdk as unknown as Record<string, unknown> };
}

async function call(h: World, owner: Record<string, unknown>, name: string, argument: unknown): Promise<unknown> {
  try {
    const member = owner[name];
    if (typeof member !== 'function') return name === 'hostedUpgrade' ? undefined : member;
    let settled: unknown;
    const answer: unknown = member.call(owner, argument);
    if (answer instanceof Promise) {
      answer.then(
        (value) => (settled = value),
        (error) => (settled = error),
      );
      await h.advance(100);
      return settled;
    }
    return answer;
  } catch (error) {
    return error;
  }
}

function text(value: unknown): string {
  const seen = new Set<unknown>();
  const plain = (_key: string, item: unknown) => {
    if (item && typeof item === 'object') {
      if (seen.has(item)) return undefined;
      seen.add(item);
    }
    return item;
  };
  return `${JSON.stringify(value, plain)} ${value instanceof Error ? value.message : ''}`;
}

/** What the page can see afterwards: the tokens, the claims and whether somebody is signed in. */
const visible = async (sdk: Passflow) => [
  sdk.isAuthenticated() ? 'signed in' : 'signed out',
  sdk.getCachedTokens(),
  sdk.getParsedTokens(),
  sdk.getMembership(),
  await sdk.getTokens(),
];

const ARGUMENTS: Record<string, (seen: unknown[]) => unknown> = {
  setAppId: () => APP,
  setTokens: () => ({ access_token: jwt() }),
  session: (seen) => ({ createSession: async (session: unknown) => seen.push(session) }),
};

/** Calls one public function in a tab of its own: whether it read the stored tokens, and whether an answer names the other user. */
async function visit(path: string, how: Parameters<typeof openTab>[0]) {
  const { h, sdk } = await openTab(how);
  const [name, service] = path.split('.').reverse() as [string, string | undefined];
  const spies = (['getToken', 'getTokens', 'getIdToken'] as const).map((read) => vi.spyOn(StorageManager.prototype, read));
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  const seen: unknown[] = [];
  (sdk as unknown as Passflow).subscribe({ onAuthChange: (event, payload) => seen.push([event, payload]) });
  for (const spy of spies) spy.mockClear();
  const argument = ARGUMENTS[name]?.(seen) ?? 'id_token';
  seen.push(await call(h, (service ? sdk[service] : sdk) as Record<string, unknown>, name, argument));
  const reads = spies.some((spy) => spy.mock.calls.length > 0);
  seen.push(await visible(sdk as unknown as Passflow));
  const answer = seen.map(text).join(' ');
  const leaks =
    /other-user|other-session/.test(answer) ||
    answer.includes(OTHER) ||
    (how !== 'signed in' && answer.includes('"signed in"'));
  vi.restoreAllMocks();
  return { reads, leaks };
}

// One test per function: a single test over all of them needs so many turns of the event loop that a busy
// machine does not finish it within the time limit.
test.each(PUBLIC)(
  '%s is listed if it reads the stored tokens, and never answers with another user in an ended tab',
  async (path) => {
    const live = await visit(path, 'signed in');
    const ended = await visit(path, 'another user signed in');
    const signedOut = await visit(path, 'signed out before');

    expect({ ended: ended.leaks, signedOut: signedOut.leaks }).toEqual({ ended: false, signedOut: false });
    expect(live.reads || ended.reads || signedOut.reads, 'reads the stored tokens').toBe(Object.hasOwn(READS, path));
  },
);

test('every listed function is a public one', () => {
  expect(Object.keys(READS).filter((path) => !PUBLIC.includes(path))).toEqual([]);
});

test('setTokens() with no ID token does not take over the other user in an ended tab, and with one starts a session', async () => {
  const { sdk } = await openTab('another user signed in');
  const tab = sdk as unknown as Passflow;

  expect(() => tab.setTokens({ access_token: jwt() })).toThrow(expect.objectContaining({ id: INVALID, status: 401 }));
  expect(tab.isAuthenticated()).toBe(false);
  await expect(tab.getTokens()).resolves.toBeUndefined();

  tab.setTokens({ id_token: jwt() });
  expect(tab.isAuthenticated()).toBe(true);
});
