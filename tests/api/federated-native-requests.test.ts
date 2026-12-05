import axios from 'axios';
import { describe, expect, test } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import {
  bench,
  CHALLENGE_PATH,
  DEVICE_ID_HEADER,
  decodeProof,
  fault,
  networkDown,
  pairAt,
  proofOf,
  seedKey,
  verifyProof,
} from '../device-key/harness';
import { CHALLENGE, COMPLETE, GOOGLE, GOOGLE_TOKEN, START } from '../helpers/google-native';
import { createMockPlatform } from '../helpers/mock-platform';

function setup(settings = {}, deviceKey = false) {
  const platform = {
    ...createMockPlatform({ storage: localStorage }),
    getCurrentUrl: () => new URL('/login', window.location.origin),
    identityCredentials: { get: async () => GOOGLE_TOKEN },
  };
  const h = bench({ deviceKey, config: { platform, url: window.location.origin } });
  h.reply('/app/settings', { google: { ...GOOGLE }, pkce_enabled: false, ...settings });
  h.reply(START, { ...CHALLENGE });
  h.reply(COMPLETE, pairAt(1_700_000_001));
  return h;
}

describe('native federated HTTP requests', () => {
  test('TEST-1 REQ-1 sends credentialed JSON POSTs with distinct start and complete bodies', async () => {
    const h = setup();
    const payload = {
      mode: 'active' as const,
      redirect_url: 'https://rp.example/return',
      scopes: ['openid', 'email'],
      create_tenant: false,
      invite_token: 'invite-1',
      parent_challenge_id: 'oidc-1',
    };
    await h.sdk.googleNativeSignIn(payload);

    expect(h.requests.filter((r) => r.path.startsWith('/auth/federated/')).map((r) => r.path)).toEqual([START, COMPLETE]);
    const [start] = h.wire(START);
    const [complete] = h.wire(COMPLETE);
    for (const r of [start, complete]) {
      expect(r.method).toBe('POST');
      expect(r.headers['content-type']).toMatch(/^application\/json(?:\s*;|$)/i);
      expect(r.withCredentials).toBe(true);
    }
    expect(start.data).toEqual({ ...payload, device: expect.stringMatching(/\S/) });
    expect(complete.data).toEqual({ challenge_id: CHALLENGE.challenge_id, id_token: GOOGLE_TOKEN });
  });

  test('TEST-2 REQ-2 asks for federated.start protection once and sends it only on start', async () => {
    const h = setup({ bot_mode: 'human_only', anti_bot: { provider: 'turnstile', site_key: 'site' } });
    const operations: string[] = [];
    h.sdk.setAntiBotTokenProvider(async ({ operation }) => {
      operations.push(operation);
      return 'test-provider-answer';
    });
    await h.sdk.googleNativeSignIn({ mode: 'active' });

    expect(operations).toEqual(['federated.start']);
    expect(h.wire(START).map((r) => r.headers['x-passflow-anti-bot'])).toEqual(['test-provider-answer']);
    expect(h.wire(COMPLETE).map((r) => r.headers['x-passflow-anti-bot'])).toEqual([undefined]);
  });

  test.each([true, false])(
    'TEST-3 REQ-3 sends a sign-in proof on complete only with an enrolled key (enrolled: %s)',
    async (enrolled) => {
      if (enrolled) await seedKey({ enrolled: true });
      const h = setup({}, true);
      await h.sdk.googleNativeSignIn({ mode: 'active' });

      expect(h.wire(START).map(proofOf)).toEqual([undefined]);
      expect(h.wire(COMPLETE)).toHaveLength(1);
      const [complete] = h.wire(COMPLETE);
      const proof = proofOf(complete);
      if (!enrolled) {
        expect(proof).toBeUndefined();
        expect(h.wire(CHALLENGE_PATH)).toHaveLength(0);
        return;
      }
      expect(h.wire(CHALLENGE_PATH)).toHaveLength(1);
      expect(proof).toEqual(expect.any(String));
      expect(decodeProof(proof!).payload).toMatchObject({
        use: 'sign_in',
        jti: 'challenge-1',
        did: complete.headers[DEVICE_ID_HEADER],
      });
      expect(await verifyProof(proof!)).toBe(true);
    },
  );

  test.each([
    ['network failure', networkDown],
    ['untyped 429', fault(429)],
  ] as const)('TEST-4 REQ-4 does not expose the complete transport or its ID token after a %s', async (_label, failure) => {
    const h = setup();
    h.reply(COMPLETE, failure);
    const error = await h.sdk.googleNativeSignIn({ mode: 'active' }).then(
      () => undefined,
      (reason: unknown) => reason,
    );

    expect(h.wire(COMPLETE).map((r) => r.data)).toEqual([{ challenge_id: CHALLENGE.challenge_id, id_token: GOOGLE_TOKEN }]);
    expect(error).toBeInstanceOf(Error);
    expect(axios.isAxiosError(error)).toBe(false);
    expect(h.of(PassflowEvent.Error)).toHaveLength(1);
    // Include non-enumerable Error properties (notably cause); JSON.stringify(Error) misses them.
    const seen = new Set<object>();
    function checkPlain(value: unknown) {
      if (!value || typeof value !== 'object') {
        if (typeof value === 'string') expect(value).not.toContain(GOOGLE_TOKEN);
        return;
      }
      if (seen.has(value)) return;
      seen.add(value);
      for (const [key, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
        if (descriptor.value !== undefined) expect(['config', 'request', 'response']).not.toContain(key);
        checkPlain(descriptor.value);
      }
    }
    checkPlain(error);
    checkPlain(h.of(PassflowEvent.Error));
  });
});
