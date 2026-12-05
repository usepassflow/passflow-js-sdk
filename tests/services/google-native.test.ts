import { createHash } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { type IdentityCredentialRequest, NativeSignInError, PassflowEvent } from '../../lib/index';
import { StorageManager } from '../../lib/storage';
import { apiError, BOT_FRIENDLY, type Harness, harness, outcome } from '../anti-bot/harness';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';
import { CHALLENGE, COMPLETE, GOOGLE, GOOGLE_TOKEN, START } from '../helpers/google-native';

const EXCHANGE = '/auth/pkce_exchange';
const MODES = ['active', 'passive'] as const;
type Picker = (input: IdentityCredentialRequest) => Promise<string>;

function setup(pick: Picker = async () => GOOGLE_TOKEN, pkce = false) {
  const pickerRequests: IdentityCredentialRequest[] = [];
  const get = async (input: IdentityCredentialRequest) => {
    pickerRequests.push(input);
    const token = await pick(input);
    h.timeline.push('picker:token');
    return token;
  };
  const h: Harness = harness(
    { ...BOT_FRIENDLY, pkce_enabled: pkce, google: { ...GOOGLE } },
    {
      config: { keyStoragePrefix: '' },
      platform: { identityCredentials: { get } },
    },
  );
  h.reply(START, { ...CHALLENGE });
  h.reply(COMPLETE, { ...VALID_TOKENS });
  return { ...h, pickerRequests };
}

const stored = () => new StorageManager({ storage: localStorage, prefix: '', appId: TEST_CONFIG.appId }).getTokens();
function noSession(h: Harness) {
  expect(h.sdk.getCachedTokens()?.access_token).toBeUndefined();
  expect(stored()).toBeUndefined();
  expect(h.of(PassflowEvent.SignIn)).toEqual([]);
}
function signedIn(h: Harness) {
  expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
  expect(stored()).toMatchObject({ access_token: VALID_TOKENS.access_token, refresh_token: VALID_TOKENS.refresh_token });
  expect(h.of(PassflowEvent.SignIn)).toEqual([
    expect.objectContaining({ tokens: expect.objectContaining({ access_token: VALID_TOKENS.access_token }) }),
  ]);
}
function silentBeforeToken(h: Harness) {
  noSession(h);
  expect(h.events).toEqual([]);
  expect(h.wire(COMPLETE)).toEqual([]);
}

describe('Google native sign-in results', () => {
  test.each(MODES)('TEST-5 REQ-5 routes the %s challenge to the matching picker, then establishes a session', async (mode) => {
    const h = setup();
    const { signal } = new AbortController();
    const answer = await h.sdk.googleNativeSignIn({ mode, signal });

    expect(h.wire(START).map((r) => r.data)).toEqual([expect.objectContaining({ mode })]);
    expect(h.pickerRequests).toEqual([
      {
        mode,
        signal,
        nonce: CHALLENGE.nonce,
        clientId: GOOGLE.client_id,
        configURL: mode === 'active' ? GOOGLE.fedcm_active_config_url : GOOGLE.fedcm_passive_config_url,
      },
    ]);
    expect(h.pickerRequests[0].signal).toBe(signal);
    expect(h.of(PassflowEvent.SignInStart)).toEqual([{ provider: 'google' }]);
    const before = h.timeline.indexOf(`event:${PassflowEvent.SignInStart}`);
    expect(before).toBeGreaterThan(h.timeline.indexOf('picker:token'));
    expect(before).toBeLessThan(h.timeline.indexOf(`request:${COMPLETE}`));
    expect(answer.access_token).toBe(VALID_TOKENS.access_token);
    signedIn(h);
    expect(h.of(PassflowEvent.Error)).toEqual([]);
  });

  test('TEST-6 REQ-6 redeems the authorization code using the verifier that matches start', async () => {
    const h = setup(undefined, true);
    h.reply(COMPLETE, { code: 'authz-code' });
    const answer = await h.sdk.googleNativeSignIn({ mode: 'active' });

    expect(h.wire(EXCHANGE)).toHaveLength(1);
    const exchanged = h.wire(EXCHANGE)[0].data as { authz_code: string; verifier: string };
    expect(exchanged.authz_code).toBe('authz-code');
    expect(exchanged.verifier).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
    expect(h.wire(START)[0].data).toMatchObject({
      code_challenge_method: 'S256',
      code_challenge: createHash('sha256').update(exchanged.verifier).digest('base64url'),
    });
    expect(answer).not.toHaveProperty('code');
    expect(answer.access_token).toBe(VALID_TOKENS.access_token);
    signedIn(h);
  });

  test('TEST-7 REQ-7 leaves a required second factor pending instead of signing in', async () => {
    const h = setup();
    const step = { tfa_token: 'tfa.jwt.token', challenge_id: 'factor-challenge', requires_2fa: true };
    h.reply(COMPLETE, step);
    await expect(h.sdk.googleNativeSignIn({ mode: 'active' })).resolves.toMatchObject(step);

    expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
    expect(h.of(PassflowEvent.TwoFactorRequired)).toEqual([expect.objectContaining({ tfaToken: step.tfa_token })]);
    expect(h.wire(EXCHANGE)).toEqual([]);
    noSession(h);
  });

  test('TEST-8 REQ-8 returns the email-code step and lets verifyEmailCode finish the same sign-in', async () => {
    const h = setup();
    const step = { email_verification_required: true, challenge_id: 'mail-step', message: 'Check your email.' };
    h.reply(COMPLETE, step);
    await expect(h.sdk.googleNativeSignIn({ mode: 'active' })).resolves.toEqual(step);
    expect(h.of(PassflowEvent.EmailVerificationRequired)).toEqual([
      expect.objectContaining({ operation: 'sign-in', challengeId: step.challenge_id }),
    ]);
    expect(h.wire(EXCHANGE)).toEqual([]);
    noSession(h);

    const otp = { challenge_id: step.challenge_id, otp: '123456' };
    await expect(h.sdk.verifyEmailCode(otp)).resolves.toMatchObject({ access_token: VALID_TOKENS.access_token });
    expect(h.wire('/auth/validate').map((r) => r.data)).toEqual([otp]);
    signedIn(h);
  });

  test.each([
    ['redirect success', { redirect_url: 'https://rp.example/return?code=c&state=s', sign_in_method: 'google' }],
    [
      'form post success',
      { form_post: { action: 'https://rp.example/return', fields: { code: 'c', state: 's' } }, sign_in_method: 'google' },
    ],
    ['redirect refusal', { redirect_url: 'https://rp.example/return?error=consent_required&state=s' }],
    [
      'form post refusal',
      { form_post: { action: 'https://rp.example/return', fields: { error: 'consent_required', state: 's' } } },
    ],
  ] as const)('TEST-9 REQ-9 returns the server’s OIDC %s unchanged', async (_name, continuation) => {
    const h = setup();
    h.reply(COMPLETE, continuation);
    await expect(h.sdk.googleNativeSignIn({ mode: 'active', parent_challenge_id: 'parent-7' })).resolves.toStrictEqual(
      continuation,
    );
    expect(h.wire(EXCHANGE)).toEqual([]);
    noSession(h);
  });
});

describe.each(MODES)('%s error policy', (mode) => {
  test.each(['unsupported', 'provider', 'dismissed'] as const)(
    'TEST-10 REQ-10 rethrows %s silently before the token',
    async (reason) => {
      const refused = new NativeSignInError(reason);
      const h = setup(async () => {
        throw refused;
      });
      await expect(h.sdk.googleNativeSignIn({ mode })).rejects.toBe(refused);
      silentBeforeToken(h);
    },
  );

  test('TEST-11 REQ-10 normalizes an ordinary picker rejection to a silent dismissal', async () => {
    const h = setup(async () => {
      throw new Error('custom adapter closed');
    });
    const error = await outcome(h.sdk.googleNativeSignIn({ mode }));
    expect(error).toBeInstanceOf(NativeSignInError);
    expect(error).toMatchObject({ reason: 'dismissed' });
    silentBeforeToken(h);
  });

  test('TEST-12 REQ-11 reports a refused start only for an active attempt', async () => {
    const h = setup();
    const id = 'error.request.challenge.unsupported.by.app';
    h.reply(START, apiError(id, 400));
    await expect(h.sdk.googleNativeSignIn({ mode })).rejects.toMatchObject({ id });
    expect(h.of(PassflowEvent.Error)).toEqual(
      mode === 'active' ? [expect.objectContaining({ operation: 'federated.native' })] : [],
    );
    expect(h.of(PassflowEvent.SignInStart)).toEqual([]);
    expect(h.pickerRequests).toEqual([]);
    expect(h.wire(COMPLETE)).toEqual([]);
    noSession(h);
  });

  test('TEST-13 REQ-11 reports a refused complete once after the Google start event', async () => {
    const h = setup();
    const id = 'error.federated.native.start_again';
    h.reply(COMPLETE, apiError(id, 400));
    await expect(h.sdk.googleNativeSignIn({ mode })).rejects.toMatchObject({ id });
    expect(h.of(PassflowEvent.SignInStart)).toEqual([{ provider: 'google' }]);
    expect(h.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation: 'federated.native' })]);
    expect(h.timeline.indexOf(`event:${PassflowEvent.Error}`)).toBeGreaterThan(
      h.timeline.indexOf(`event:${PassflowEvent.SignInStart}`),
    );
    noSession(h);
  });
});

describe.each(MODES)('%s abort cut point', (mode) => {
  test.each(['start', 'picker'] as const)(
    'TEST-14 TEST-15 REQ-12 drops the attempt when aborted as %s resolves',
    async (boundary) => {
      const controller = new AbortController();
      const { signal } = controller;
      let tokenCallbacks = 0;
      const h = setup(async () => {
        if (boundary === 'picker') controller.abort();
        return GOOGLE_TOKEN;
      });
      h.reply(START, () => {
        if (boundary === 'start') controller.abort();
        return { ...CHALLENGE };
      });
      await outcome(
        h.sdk.googleNativeSignIn({
          mode,
          signal,
          onToken: () => {
            tokenCallbacks++;
          },
        }),
      );

      expect(signal.aborted).toBe(true);
      expect(h.wire(START)).toHaveLength(1);
      expect(h.wire(START)[0].signal).toBe(signal);
      expect(h.pickerRequests).toHaveLength(boundary === 'start' ? 0 : 1);
      if (boundary === 'picker') expect(h.pickerRequests[0].signal).toBe(signal);
      expect(tokenCallbacks).toBe(0);
      silentBeforeToken(h);
    },
  );

  test('TEST-16 REQ-12 aborting from onToken cannot cancel complete or suppress session storage', async () => {
    const controller = new AbortController();
    const h = setup();
    const result = await h.sdk.googleNativeSignIn({
      mode,
      signal: controller.signal,
      onToken: () => {
        h.timeline.push('onToken');
        controller.abort();
      },
    });
    expect(h.timeline.filter((step) => ['picker:token', 'onToken', `request:${COMPLETE}`].includes(step))).toEqual([
      'picker:token',
      'onToken',
      `request:${COMPLETE}`,
    ]);
    expect(h.wire(COMPLETE)[0].signal).toBeUndefined();
    expect(result.access_token).toBe(VALID_TOKENS.access_token);
    signedIn(h);
  });
});

describe('native availability', () => {
  test.each([
    ['same-origin cookie', 'cookie', true, true, true],
    ['other-origin cookie', 'cookie', false, true, false],
    ['other-origin JSON', 'json_body', false, true, true],
    ['missing Google settings', undefined, true, true, false],
    ['no platform capability', 'cookie', true, false, false],
  ] as const)(
    'TEST-17 REQ-13 %s answers from capability, google.token_delivery and the two origins',
    async (_name, delivery, sameOrigin, capable, expected) => {
      const page = new URL('/login', window.location.origin);
      const other = new URL(page);
      other.port = '8443';
      const h = harness(
        { ...BOT_FRIENDLY, ...(delivery ? { google: { ...GOOGLE, token_delivery: delivery } } : {}) },
        {
          config: { url: `${sameOrigin ? page.origin : other.origin}/` },
          platform: {
            getCurrentUrl: () => page,
            ...(capable ? { identityCredentials: { get: async () => GOOGLE_TOKEN } } : {}),
          },
        },
      );
      await expect(h.sdk.googleNativeAvailable()).resolves.toBe(expected);
      expect(h.wire(START)).toEqual([]);
    },
  );

  test('TEST-18 REQ-13 a settings failure answers false without attempting sign-in', async () => {
    let pickerOpened = false;
    const h = harness(apiError('error.app.missing', 404), {
      platform: {
        identityCredentials: {
          get: async () => {
            pickerOpened = true;
            return GOOGLE_TOKEN;
          },
        },
      },
    });
    await expect(h.sdk.googleNativeAvailable()).resolves.toBe(false);
    expect(pickerOpened).toBe(false);
    expect(h.wire(START)).toEqual([]);
  });
});
