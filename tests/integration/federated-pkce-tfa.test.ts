/**
 * A federated sign-in on a PKCE app that owes a second factor lands with `#tfa_token=` instead of
 * `?code=`, by redirect or in the popup. The sign-in's verifier is kept for the second factor: its
 * completion answers a code, which is exchanged with that verifier before SignIn fires.
 */
import { webcrypto } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { PassflowEndpointPaths, PassflowEvent } from '../../lib/index';
import { federatedPayload, type Harness, harness, until } from '../anti-bot/harness';
import { VALID_TOKENS } from '../helpers/fixtures';

const TFA_TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJ0eXBlIjoiMmZhIn0.sig';
const PKCE_APP = { pkce_enabled: true, bot_mode: 'bot_friendly' };
const FEDERATED_SLOT = 'passflow_federated_pkce';
const TFA_PKCE = 'passflow_2fa_pkce';

const originalLocation = window.location;

const landOn = (search: string, hash: string) => {
  Object.defineProperty(window, 'location', {
    value: {
      origin: 'https://app.example.com',
      hostname: 'app.example.com',
      pathname: '/callback',
      search,
      hash,
      href: `https://app.example.com/callback${search ? `?${search}` : ''}${hash}`,
      replace: vi.fn(),
      reload: vi.fn(),
      assign: vi.fn(),
    },
    writable: true,
  });
};

const base64url = (bytes: ArrayBuffer) =>
  Buffer.from(new Uint8Array(bytes)).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const s256 = async (verifier: string) =>
  base64url(await webcrypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));

/** The second factor's completion answers a code instead of tokens. */
const answerSecondFactorWithCode = (h: Harness, code: string) =>
  vi.spyOn(h.sdk.twoFactor['twoFactorApi'], 'verify').mockResolvedValue({ code } as never);

const exchangePath = () => PassflowEndpointPaths.pkceExchange as string;

beforeEach(() => {
  window.history.replaceState = vi.fn();
});
afterEach(() => {
  Object.defineProperty(window, 'location', { value: originalLocation, writable: true });
});

describe('federated PKCE sign-in landing with #tfa_token', () => {
  test('REQ-R3.1 redirect: TwoFactorRequired, the slot is consumed, its verifier waits for the second factor', async () => {
    const h = harness(PKCE_APP);
    h.reply(exchangePath(), { ...VALID_TOKENS });
    h.sdk.federatedAuthWithRedirect(federatedPayload() as never);
    await until(() => h.navigations.length > 0);
    const slot = sessionStorage.getItem(FEDERATED_SLOT);
    expect(slot, 'the federated start stores its verifier').toBeTruthy();

    landOn('user_state=xyz', `#tfa_token=${TFA_TOKEN}`);
    vi.mocked(h.platform.getCurrentUrl).mockReturnValue({
      origin: 'https://app.example.com',
      pathname: '/callback',
      search: '?user_state=xyz',
      hash: `#tfa_token=${TFA_TOKEN}`,
      href: `https://app.example.com/callback?user_state=xyz#tfa_token=${TFA_TOKEN}`,
    } as never);
    h.clear();
    const tokens = h.sdk.handleTokensRedirect();

    expect(tokens).toBeUndefined();
    await until(() => h.of(PassflowEvent.TwoFactorRequired).length > 0);
    expect(h.of(PassflowEvent.SignIn)).toEqual([]);
    expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
    expect(sessionStorage.getItem(FEDERATED_SLOT)).toBeNull();
    const pending = sessionStorage.getItem(TFA_PKCE);
    expect(pending, 'the 2FA PKCE sign-in is stored').toBeTruthy();
    expect(h.wire(exchangePath())).toHaveLength(0);

    // The verifier held for the 2FA completion is the federated sign-in's verifier.
    const verify = answerSecondFactorWithCode(h, 'c1');
    await h.sdk.verifyTwoFactor('123456');
    await until(() => h.of(PassflowEvent.SignIn).length > 0);

    expect(verify).toHaveBeenCalledTimes(1);
    expect(verify.mock.calls[0][0]).toMatchObject({ code: '123456', tfa_token: TFA_TOKEN });
    const exchanges = h.wire(exchangePath());
    expect(exchanges).toHaveLength(1);
    expect(exchanges[0].method).toBe('POST');
    const body = exchanges[0].data as { authz_code?: string; verifier?: string };
    expect(body.authz_code).toBe('c1');
    expect(typeof body.verifier).toBe('string');
    expect(body.verifier!.length).toBeGreaterThanOrEqual(43);
    expect(slot).toContain(body.verifier!);
    expect(pending).toContain(body.verifier!);

    // REQ-R3.3 the completion issues tokens.
    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
    expect(h.of(PassflowEvent.SignIn)).toHaveLength(1);
  });

  test('REQ-R3.2 popup: the #tfa_token result keeps the popup verifier; the 2FA code is exchanged with it', async () => {
    const urls: string[] = [];
    const h = harness(PKCE_APP, {
      platform: {
        openPendingAuthUrl: async (url: Promise<string>) => {
          urls.push(await url);
          return { callbackSearch: '', callbackHash: `#tfa_token=${TFA_TOKEN}` };
        },
      },
    });
    h.reply(exchangePath(), { ...VALID_TOKENS });

    h.sdk.federatedAuthWithPopup(federatedPayload() as never);
    await until(() => h.of(PassflowEvent.TwoFactorRequired).length > 0);

    expect(urls).toHaveLength(1);
    const challenge = new URL(urls[0]).searchParams.get('code_challenge');
    expect(challenge, 'the popup start carries the PKCE challenge').toBeTruthy();
    expect(h.of(PassflowEvent.SignIn)).toEqual([]);
    expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
    expect(h.wire(exchangePath())).toHaveLength(0);

    const verify = answerSecondFactorWithCode(h, 'c2');
    await h.sdk.verifyTwoFactor('654321');
    await until(() => h.of(PassflowEvent.SignIn).length > 0);

    expect(verify).toHaveBeenCalledTimes(1);
    const exchanges = h.wire(exchangePath());
    expect(exchanges).toHaveLength(1);
    const body = exchanges[0].data as { authz_code?: string; verifier?: string };
    expect(body.authz_code).toBe('c2');
    expect(typeof body.verifier).toBe('string');
    // The exchanged verifier is the one whose challenge the popup's start sent.
    expect(await s256(body.verifier!)).toBe(challenge);

    expect(h.sdk.getCachedTokens()?.access_token).toBe(VALID_TOKENS.access_token);
    expect(h.of(PassflowEvent.SignIn)).toHaveLength(1);
  });
});
