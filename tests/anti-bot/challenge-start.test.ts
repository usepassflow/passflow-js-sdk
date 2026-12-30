/**
 * attack_protection.challenge in the app settings makes the federated start a POST on a bot_friendly
 * app, so a forced challenge on it can be passed. Any other value keeps the GET navigation.
 */
import { describe, expect, test, vi } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import {
  ANTI_BOT,
  apiError,
  BOT_FRIENDLY,
  CHALLENGE_PATH,
  EMAIL,
  fault,
  federatedPayload,
  type Harness,
  HUMAN_BUILTIN,
  harness,
  header,
  until,
} from './harness';

const CHALLENGE = { pkce_enabled: false, bot_mode: 'bot_friendly', attack_protection: { challenge: true } };
const AUTH_URL = 'https://accounts.example/authorize?x=1';
const START = '/auth/federated/start/google';
const SSO = '/auth/sso/start';
const SSO_URL = 'https://api.example/auth/sso/continue/c1?s=2';
const LOGIN = '/auth/login';
const REQUIRED = 'error.api.anti_bot.required';
const TURNSTILE = { provider: 'turnstile', site_key: '0x4AAA' };
const RISK_HEADERS = ['x-passflow-fingerprint-event', 'x-passflow-stytch-telemetry'];

const forced = (id: string, antiBot: Record<string, unknown>) =>
  fault(403, {
    error: { id, message: 'Verification required', status: 403, time: '2026-12-05T00:00:00Z' },
    anti_bot: antiBot,
  });

const redirect = async (h: Harness, payload: object = federatedPayload()) => {
  h.sdk.federatedAuthWithRedirect(payload as never);
  await until(() => h.navigations.length > 0);
};

const ssoRedirect = async (h: Harness) => {
  h.sdk.ssoWithRedirect({ connection_id: 'acme', redirect_url: 'https://app.example/callback' });
  await until(() => h.navigations.length > 0);
};

describe('federated start on a bot_friendly app with attack_protection.challenge: true', () => {
  test('R2 redirect: POST start with no anti-bot header, then navigates to auth_url; no GET navigation', async () => {
    const h = harness(CHALLENGE);
    await redirect(h);

    const starts = h.wire(START);
    expect(starts).toHaveLength(1);
    expect(starts[0].method).toBe('POST');
    expect(header(starts[0], ANTI_BOT)).toBeUndefined();
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(0);
    expect(h.navigations).toEqual([AUTH_URL]);
  });

  test('R2 popup: POST start, then the window opens auth_url', async () => {
    const h = harness(CHALLENGE);
    h.sdk.federatedAuthWithPopup(federatedPayload() as never);
    await until(() => h.opened.length > 0);

    const starts = h.wire(START);
    expect(starts).toHaveLength(1);
    expect(starts[0].method).toBe('POST');
    expect(h.opened).toEqual([AUTH_URL]);
    expect(h.navigations).toEqual([]);
  });

  test('R2 challenge beside fingerprint: still a POST start', async () => {
    const h = harness({
      ...CHALLENGE,
      attack_protection: { challenge: true, fingerprint: { public_key: 'fp-key', region: 'us' } },
    });
    await redirect(h);

    expect(h.wire(START)).toHaveLength(1);
    expect(h.wire(START)[0].method).toBe('POST');
    expect(h.navigations).toEqual([AUTH_URL]);
  });
});

describe('forced challenge on the POST starts of a challenge app', () => {
  test('R3 federated start: 403 turnstile reaches the token function and the start is resent once with the token, then navigates', async () => {
    const h = harness(CHALLENGE);
    h.queue(START, forced(REQUIRED, TURNSTILE), { auth_url: AUTH_URL });
    const contexts: unknown[] = [];
    h.sdk.setAntiBotTokenProvider(async (ctx) => {
      contexts.push(ctx);
      return 'turnstile-token';
    });

    await redirect(h);

    expect(contexts).toEqual([
      { action: 'passflow_auth', operation: 'federated.start', provider: 'turnstile', siteKey: '0x4AAA' },
    ]);
    const starts = h.wire(START);
    expect(starts).toHaveLength(2);
    expect(starts.map((s) => s.method)).toEqual(['POST', 'POST']);
    expect(header(starts[0], ANTI_BOT)).toBeUndefined();
    expect(header(starts[1], ANTI_BOT)).toBe('turnstile-token');
    expect(starts[1].data).toEqual(starts[0].data);
    expect(h.navigations).toEqual([AUTH_URL]);
  });

  test('R3 SSO start: 403 turnstile reaches the token function and the start is resent once with the token, then navigates', async () => {
    const h = harness(CHALLENGE);
    h.queue(SSO, forced(REQUIRED, TURNSTILE), { auth_url: SSO_URL });
    const contexts: unknown[] = [];
    h.sdk.setAntiBotTokenProvider(async (ctx) => {
      contexts.push(ctx);
      return 'sso-token';
    });

    await ssoRedirect(h);

    expect(contexts).toEqual([{ action: 'passflow_auth', operation: 'sso.start', provider: 'turnstile', siteKey: '0x4AAA' }]);
    const starts = h.wire(SSO);
    expect(starts).toHaveLength(2);
    expect(starts.map((s) => s.method)).toEqual(['POST', 'POST']);
    expect(header(starts[0], ANTI_BOT)).toBeUndefined();
    expect(header(starts[1], ANTI_BOT)).toBe('sso-token');
    expect(starts[1].data).toEqual(starts[0].data);
    expect(h.navigations).toEqual([SSO_URL]);
    expect(h.of(PassflowEvent.Error)).toHaveLength(0);
  });
});

test('the POST start of a social provider never sends login_hint', async () => {
  const h = harness(HUMAN_BUILTIN);
  // JavaScript callers can pass a field the type does not have.
  await redirect(h, { ...federatedPayload(), login_hint: 'jane@acme.example' });

  const starts = h.wire(START);
  expect(starts).toHaveLength(1);
  expect(starts[0].method).toBe('POST');
  expect(starts[0].data).toHaveProperty('redirect_url');
  expect(starts[0].data).not.toHaveProperty('login_hint');
});

describe('SSO start', () => {
  test.each([
    { name: 'a challenge app', settings: CHALLENGE },
    { name: 'a bot_friendly app', settings: BOT_FRIENDLY },
  ])('R2 $name: POST /auth/sso/start with no anti-bot header, then navigates to its auth_url', async ({ settings }) => {
    const h = harness(settings);
    h.reply(SSO, { auth_url: SSO_URL });
    await ssoRedirect(h);

    const starts = h.wire(SSO);
    expect(starts).toHaveLength(1);
    expect(starts[0].method).toBe('POST');
    expect(header(starts[0], ANTI_BOT)).toBeUndefined();
    expect(h.navigations).toEqual([SSO_URL]);
  });

  test.each([
    [REQUIRED, 403, 1],
    ['error.api.anti_bot.failed', 403, 2],
    ['error.api.anti_bot.unavailable', 503, 1],
  ] as const)('a human_only app reports %s once, after the allowed attempts', async (id, status, attempts) => {
    const h = harness(HUMAN_BUILTIN);
    h.reply(SSO, apiError(id, status));
    h.sdk.ssoWithRedirect({ connection_id: 'acme', redirect_url: 'https://app.example/callback' });
    await until(() => h.of(PassflowEvent.Error).length > 0);

    expect(h.wire(SSO)).toHaveLength(attempts);
    expect(h.challenges()).toHaveLength(attempts);
    expect(h.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation: 'sso.redirect', code: id })]);
    expect(h.navigations).toEqual([]);
  });
});

describe('navigation kept on a bot_friendly app without a true challenge flag', () => {
  const CASES: Array<{ name: string; settings: unknown }> = [
    { name: 'no attack_protection', settings: BOT_FRIENDLY },
    { name: 'attack_protection {}', settings: { ...BOT_FRIENDLY, attack_protection: {} } },
    { name: 'challenge: false', settings: { ...BOT_FRIENDLY, attack_protection: { challenge: false } } },
    { name: "challenge: 'true' (a string)", settings: { ...BOT_FRIENDLY, attack_protection: { challenge: 'true' } } },
    {
      name: 'fingerprint only',
      settings: { ...BOT_FRIENDLY, attack_protection: { fingerprint: { public_key: 'fp-key', region: 'us' } } },
    },
    { name: 'a failed settings read (500)', settings: fault(500, { message: 'boom' }) },
  ];

  test.each(CASES)('R4 $name: redirect navigates to the GET start URL, no POST start', async ({ settings }) => {
    const h = harness(settings);
    await redirect(h);

    expect(h.wire(START)).toHaveLength(0);
    expect(h.navigations).toHaveLength(1);
    expect(new URL(h.navigations[0]).pathname).toContain(START);
    expect(h.navigations[0]).not.toBe(AUTH_URL);
  });

  test.each(CASES.slice(0, 5))('R4 $name: popup follows the GET start URL, no POST start', async ({ settings }) => {
    const h = harness(settings);
    h.sdk.federatedAuthWithPopup(federatedPayload() as never);
    await until(() => h.opened.length > 0);

    expect(h.wire(START)).toHaveLength(0);
    expect(new URL(h.opened[0]).pathname).toContain(START);
  });
});

describe('risk provider ids with a challenge-only block', () => {
  test('R5 signIn sends no risk id headers and logs no warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness(CHALLENGE);

    await h.sdk.signIn({ email: EMAIL, password: 'Password123!' } as never);

    const logins = h.wire(LOGIN);
    expect(logins).toHaveLength(1);
    for (const name of RISK_HEADERS) expect(header(logins[0], name), name).toBeUndefined();
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });
});
