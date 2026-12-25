import { describe, expect, test } from 'vitest';
import { Providers } from '../../lib/api/model';
import { type FederatedSignInMode, NativeSignInError } from '../../lib/index';
import { apiError, BOT_FRIENDLY, harness, NO_BOT_MODE, until } from '../anti-bot/harness';
import { VALID_TOKENS } from '../helpers/fixtures';
import { CHALLENGE, COMPLETE, GOOGLE, GOOGLE_TOKEN, START } from '../helpers/google-native';

const START_REFUSED = 'error.request.challenge.unsupported.by.app';
const COMPLETE_REFUSED = 'error.federated.native.start_again';
const TOKEN_INVALID = 'error.federated.idtoken.invalid';

const NO_TOKEN = ['dismissed', 'unsupported', 'provider'] as const;
const REFUSED = ['start refused', 'complete refused'] as const;
const ABORTED = ['aborted at start', 'aborted with the picker open', 'aborted as the token arrives'] as const;
type End = 'signed in' | 'token invalid' | (typeof NO_TOKEN)[number] | (typeof REFUSED)[number] | (typeof ABORTED)[number];

const configOf = (mode?: FederatedSignInMode) => (mode ? { federatedSignInMode: mode } : {});

function setup(mode?: FederatedSignInMode) {
  const picker = { opened: 0, pick: async (): Promise<string> => GOOGLE_TOKEN };
  const get = () => {
    picker.opened++;
    return picker.pick();
  };
  const h = harness(
    { ...BOT_FRIENDLY, pkce_enabled: false, google: { ...GOOGLE } },
    { config: { keyStoragePrefix: '', ...configOf(mode) }, platform: { identityCredentials: { get } } },
  );
  return { ...h, picker };
}

/** Runs one attempt that ends as named and returns its answer, or what the call rejected with. */
function attempt(h: ReturnType<typeof setup>, end: End, mode: 'active' | 'passive' = 'active') {
  const controller = new AbortController();
  h.reply(START, { ...CHALLENGE });
  h.reply(COMPLETE, { ...VALID_TOKENS });
  h.picker.pick = async () => {
    if (end === 'dismissed' || end === 'unsupported' || end === 'provider') throw new NativeSignInError(end);
    if (end === 'aborted with the picker open') {
      controller.abort();
      throw new NativeSignInError('dismissed');
    }
    if (end === 'aborted as the token arrives') controller.abort();
    return GOOGLE_TOKEN;
  };
  if (end === 'start refused') h.reply(START, apiError(START_REFUSED, 400));
  if (end === 'complete refused') h.reply(COMPLETE, apiError(COMPLETE_REFUSED, 400));
  if (end === 'token invalid') h.reply(COMPLETE, apiError(TOKEN_INVALID, 400));
  if (end === 'aborted at start') {
    h.reply(START, () => {
      controller.abort();
      return { ...CHALLENGE };
    });
  }
  return h.sdk.googleNativeSignIn({ mode, signal: controller.signal }).catch((error: unknown) => error);
}

const MODES = [
  {
    name: 'native',
    mode: 'native',
    value: 'native',
    pageOpen: 'native',
    firstClick: 'native',
    afterNoToken: 'native',
    afterInvalidToken: 'redirect',
  },
  {
    name: 'unset',
    mode: undefined,
    value: 'native',
    pageOpen: 'native',
    firstClick: 'native',
    afterNoToken: 'native',
    afterInvalidToken: 'redirect',
  },
  {
    name: 'redirect',
    mode: 'redirect',
    value: 'redirect',
    pageOpen: 'none',
    firstClick: 'redirect',
    afterNoToken: 'redirect',
    afterInvalidToken: 'redirect',
  },
  {
    name: 'native-then-redirect',
    mode: 'native-then-redirect',
    value: 'native-then-redirect',
    pageOpen: 'native',
    firstClick: 'native',
    afterNoToken: 'redirect',
    afterInvalidToken: 'redirect',
  },
] as const;

describe.each(MODES)('Google mode $name', ({ mode, value, pageOpen, firstClick, afterNoToken, afterInvalidToken }) => {
  test('is readable, and decides the first click and the page open', () => {
    const h = setup(mode);
    expect(h.sdk.federatedSignInMode).toBe(value);
    expect(h.sdk.googleSignInMethod('click')).toBe(firstClick);
    expect(h.sdk.googleSignInMethod('page-open')).toBe(pageOpen);
    expect(h.picker.opened).toBe(0);
    expect(h.navigations).toEqual([]);
  });

  test.each(NO_TOKEN)('decides every click after a click whose picker ended with %s', async (reason) => {
    const h = setup(mode);
    expect(await attempt(h, reason)).toMatchObject({ reason });
    expect(h.sdk.googleSignInMethod('click')).toBe(afterNoToken);
    expect(await attempt(h, reason)).toMatchObject({ reason });
    expect(h.sdk.googleSignInMethod('click')).toBe(afterNoToken);
  });

  test.each([
    ['start refused', START_REFUSED],
    ['complete refused', COMPLETE_REFUSED],
  ] as const)('ignores a server refusal when deciding the next click: %s', async (end, id) => {
    const h = setup(mode);
    expect(await attempt(h, end)).toMatchObject({ id });
    expect(h.sdk.googleSignInMethod('click')).toBe(firstClick);
  });

  test.each(REFUSED)('keeps the decision of an earlier closed picker after: %s', async (end) => {
    const h = setup(mode);
    await attempt(h, 'dismissed');
    await attempt(h, end);
    expect(h.sdk.googleSignInMethod('click')).toBe(afterNoToken);
  });

  test('redirects the clicks after the server found the Google token invalid', async () => {
    const h = setup(mode);
    expect(await attempt(h, 'token invalid')).toMatchObject({ id: TOKEN_INVALID });
    expect(h.sdk.googleSignInMethod('click')).toBe(afterInvalidToken);
    expect(h.sdk.googleSignInMethod('click')).toBe(afterInvalidToken);
  });

  test.each([...NO_TOKEN, ...REFUSED, 'token invalid'] as const)('keeps the page-open answer after: %s', async (end) => {
    const h = setup(mode);
    await attempt(h, end);
    expect(h.sdk.googleSignInMethod('page-open')).toBe(pageOpen);
  });

  test.each(ABORTED)('ignores a click that was %s', async (end) => {
    const h = setup(mode);
    const error = await attempt(h, end);
    expect(h.wire(START)).toHaveLength(1);
    expect(h.wire(COMPLETE)).toEqual([]);
    expect(h.sdk.googleSignInNeedsRedirect(error)).toBe(false);
    expect(h.sdk.googleSignInMethod('click')).toBe(firstClick);
  });

  test('decides a click after a successful one like the first', async () => {
    const h = setup(mode);
    expect(await attempt(h, 'signed in')).toMatchObject({ access_token: VALID_TOKENS.access_token });
    expect(h.sdk.googleSignInMethod('click')).toBe(firstClick);
  });

  test.each([
    ['dismissed', { reason: 'dismissed' }],
    ['unsupported', { reason: 'unsupported' }],
    ['provider', { reason: 'provider' }],
    ['start refused', { id: START_REFUSED }],
    ['complete refused', { id: COMPLETE_REFUSED }],
    ['token invalid', { id: TOKEN_INVALID }],
  ] as const)('ignores a page-open attempt that ended with: %s', async (end, error) => {
    const h = setup(mode);
    expect(await attempt(h, end, 'passive')).toMatchObject(error);
    expect(h.navigations).toEqual([]);
    expect(h.sdk.googleSignInMethod('click')).toBe(firstClick);
  });

  test.each([
    ['dismissed', false],
    ['unsupported', true],
    ['provider', true],
    ['start refused', false],
    ['complete refused', false],
    ['token invalid', false],
  ] as const)('after a click ended with %s, the same click needs a redirect: %s', async (end, expected) => {
    const h = setup(mode);
    const error = await attempt(h, end);
    expect(h.sdk.googleSignInNeedsRedirect(error)).toBe(expected);
    expect(h.navigations).toEqual([]);
  });

  test.each(['dismissed', 'token invalid'] as const)('starts again in a new instance after: %s', async (end) => {
    const first = setup(mode);
    await attempt(first, end);
    first.sdk.dispose();
    expect(setup(mode).sdk.googleSignInMethod('click')).toBe(firstClick);
  });

  test.each([...NO_TOKEN, ...REFUSED, 'token invalid'] as const)(
    'googleNativeSignIn opens the picker, also after: %s',
    async (end) => {
      const h = setup(mode);
      await attempt(h, end);
      const before = h.picker.opened;
      expect(await attempt(h, 'signed in')).toMatchObject({ access_token: VALID_TOKENS.access_token });
      expect(h.picker.opened).toBe(before + 1);
      expect(h.navigations).toEqual([]);
    },
  );

  test.each(['active', 'passive'] as const)('googleNativeSignIn (%s) rejects with the picker’s error', async (trigger) => {
    const h = setup(mode);
    const refused = new NativeSignInError('provider');
    h.reply(START, { ...CHALLENGE });
    h.picker.pick = async () => {
      throw refused;
    };
    await expect(h.sdk.googleNativeSignIn({ mode: trigger })).rejects.toBe(refused);
  });

  test('federatedAuthWithRedirect redirects', async () => {
    const h = harness({ ...NO_BOT_MODE, pkce_enabled: true }, { config: configOf(mode) });
    h.sdk.federatedAuthWithRedirect({ provider: Providers.google, redirect_url: 'https://app.example/callback' });
    await until(() => h.navigations.length > 0);
    expect(h.navigations.map((url) => new URL(url).pathname)).toEqual(['/auth/federated/start/google']);
  });
});
