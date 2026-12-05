/**
 * Forced challenge: the server answers a covered request with 403 and an `anti_bot` object naming
 * the check to pass, also on an app that is not human_only. The SDK produces a value for that check
 * and sends the request once more; a second 403 that names a check rejects with
 * PassflowAntiBotChallengeError.
 */
import { describe, expect, test } from 'vitest';
import {
  ANTI_BOT_FAILED_ERROR_ID,
  ANTI_BOT_PROVIDER_FAILED_ERROR_ID,
  ANTI_BOT_PROVIDER_MISSING_ERROR_ID,
  ANTI_BOT_REQUIRED_ERROR_ID,
  PassflowAntiBotChallengeError,
  PassflowError,
  PassflowEvent,
} from '../../lib/index';
import { VALID_TOKENS } from '../helpers/fixtures';
import {
  ANTI_BOT,
  apiError,
  BOT_FRIENDLY,
  CHALLENGE_PATH,
  EMAIL,
  fault,
  HUMAN_BUILTIN,
  harness,
  header,
  NO_BOT_MODE,
  outcome,
  passwordlessPayload,
  VECTOR_A,
  VECTOR_A_HEADER,
  VECTOR_B,
} from './harness';

const REQUIRED = 'error.api.anti_bot.required';
const FAILED = 'error.api.anti_bot.failed';
const LOGIN = '/auth/login';
const TURNSTILE = { provider: 'turnstile', site_key: '0x4AAA' };
const BUILTIN = { provider: 'builtin' };

/** The server's forced-challenge answer: 403, an anti-bot error id, and the check to pass. */
const forced = (id: string, antiBot: Record<string, unknown>) =>
  fault(403, {
    error: { id, message: 'Verification required', status: 403, time: '2026-12-05T00:00:00Z' },
    anti_bot: antiBot,
  });

const signIn = (h: ReturnType<typeof harness>) => h.sdk.signIn({ email: EMAIL, password: 'Password123!' } as never);

const MODES = [
  { name: 'bot_friendly', settings: BOT_FRIENDLY },
  { name: 'settings without bot_mode', settings: NO_BOT_MODE },
];

describe.each(MODES)('forced challenge on $name', ({ settings }) => {
  test('REQ-R1.1 builtin: one challenge, the login is sent again with the solved value, and succeeds', async () => {
    const h = harness(settings);
    h.queue(LOGIN, forced(REQUIRED, BUILTIN), { ...VALID_TOKENS });

    await expect(signIn(h)).resolves.toBeDefined();

    const logins = h.wire(LOGIN);
    expect(logins).toHaveLength(2);
    expect(header(logins[0], ANTI_BOT)).toBeUndefined();
    expect(header(logins[1], ANTI_BOT)).toBe(VECTOR_A_HEADER);
    expect(logins[1].data).toEqual(logins[0].data);
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(1);
    expect(h.requests.filter((r) => r.path === CHALLENGE_PATH || r.path === LOGIN).map((r) => r.path)).toEqual([
      LOGIN,
      CHALLENGE_PATH,
      LOGIN,
    ]);
    expect(h.of(PassflowEvent.Error)).toHaveLength(0);
  });

  test('REQ-R1.5 builtin: AntiBotSolving and AntiBotSolved fire once each with provider builtin', async () => {
    const h = harness(settings);
    h.queue(LOGIN, forced(REQUIRED, BUILTIN), { ...VALID_TOKENS });

    await signIn(h);

    expect(h.antiBotEvents()).toEqual([
      { event: PassflowEvent.AntiBotSolving, payload: { operation: 'sign-in', provider: 'builtin' } },
      { event: PassflowEvent.AntiBotSolved, payload: { operation: 'sign-in', provider: 'builtin' } },
    ]);
  });

  test('REQ-R1.1 own provider: the token function gets the provider and site key from the 403, and the resend carries its token', async () => {
    const h = harness(settings);
    h.queue(LOGIN, forced(FAILED, TURNSTILE), { ...VALID_TOKENS });
    const contexts: unknown[] = [];
    h.sdk.setAntiBotTokenProvider(async (ctx) => {
      contexts.push(ctx);
      return 'turnstile-token';
    });

    await expect(signIn(h)).resolves.toBeDefined();

    expect(contexts).toEqual([{ action: 'passflow_auth', operation: 'sign-in', provider: 'turnstile', siteKey: '0x4AAA' }]);
    const logins = h.wire(LOGIN);
    expect(logins).toHaveLength(2);
    expect(header(logins[0], ANTI_BOT)).toBeUndefined();
    expect(header(logins[1], ANTI_BOT)).toBe('turnstile-token');
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(0);
  });

  test('REQ-R1.5 own provider: one AntiBotSolving/AntiBotSolved pair naming the provider', async () => {
    const h = harness(settings);
    h.queue(LOGIN, forced(FAILED, TURNSTILE), { ...VALID_TOKENS });
    h.sdk.setAntiBotTokenProvider(async () => 'turnstile-token');

    await signIn(h);

    expect(h.antiBotEvents()).toEqual([
      { event: PassflowEvent.AntiBotSolving, payload: { operation: 'sign-in', provider: 'turnstile' } },
      { event: PassflowEvent.AntiBotSolved, payload: { operation: 'sign-in', provider: 'turnstile' } },
    ]);
  });

  test('REQ-R1.1 own provider with no token function: rejects provider_missing, the login is sent once', async () => {
    const h = harness(settings);
    h.queue(LOGIN, forced(REQUIRED, TURNSTILE), { ...VALID_TOKENS });

    const error = await outcome(signIn(h));

    expect((error as { id?: string }).id).toBe(ANTI_BOT_PROVIDER_MISSING_ERROR_ID);
    expect(h.wire(LOGIN)).toHaveLength(1);
    const errors = h.of(PassflowEvent.Error) as Array<{ operation?: string; code?: string }>;
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ operation: 'sign-in', code: ANTI_BOT_PROVIDER_MISSING_ERROR_ID });
  });

  test.each([
    ['rejects', () => Promise.reject(new Error('widget closed'))],
    ["resolves ''", async () => ''],
  ])('REQ-R1.1 own provider function %s: rejects provider_failed, the login is sent once', async (_name, fn) => {
    const h = harness(settings);
    h.queue(LOGIN, forced(REQUIRED, TURNSTILE), { ...VALID_TOKENS });
    h.sdk.setAntiBotTokenProvider(fn);

    const error = await outcome(signIn(h));

    expect((error as { id?: string }).id).toBe(ANTI_BOT_PROVIDER_FAILED_ERROR_ID);
    expect(h.wire(LOGIN)).toHaveLength(1);
  });

  test('REQ-R1.3 REQ-R1.7 a second 403 naming a check rejects PassflowAntiBotChallengeError with the body anti_bot; exactly two logins', async () => {
    const h = harness(settings);
    const second = { provider: 'hcaptcha', site_key: 'hc-key' };
    h.queue(LOGIN, forced(REQUIRED, TURNSTILE), forced(FAILED, second), { ...VALID_TOKENS });
    h.sdk.setAntiBotTokenProvider(async () => 'tok');

    const error = await outcome(signIn(h));

    expect(error).toBeInstanceOf(PassflowAntiBotChallengeError);
    expect(error).toBeInstanceOf(PassflowError);
    expect((error as PassflowAntiBotChallengeError).id).toBe(FAILED);
    expect((error as PassflowAntiBotChallengeError).antiBot).toEqual(second);
    expect(h.wire(LOGIN)).toHaveLength(2);
  });

  test('REQ-R1.3 builtin: a second failed 403 is surfaced, no third send', async () => {
    const h = harness(settings);
    h.queue(CHALLENGE_PATH, VECTOR_A, VECTOR_B, VECTOR_A);
    h.reply(LOGIN, forced(FAILED, BUILTIN));

    const error = await outcome(signIn(h));

    expect(error).toBeInstanceOf(PassflowAntiBotChallengeError);
    expect(error).toBeInstanceOf(PassflowError);
    expect((error as PassflowAntiBotChallengeError).id).toBe(ANTI_BOT_FAILED_ERROR_ID);
    expect((error as PassflowAntiBotChallengeError).antiBot).toEqual(BUILTIN);
    expect(h.wire(LOGIN)).toHaveLength(2);
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(1);
  });

  test('REQ-R1.3 the final failure fires one Error event with the call operation and the error id', async () => {
    const h = harness(settings);
    h.reply(LOGIN, forced(REQUIRED, BUILTIN));

    await outcome(signIn(h));

    const errors = h.of(PassflowEvent.Error) as Array<{ operation?: string; code?: string }>;
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ operation: 'sign-in', code: ANTI_BOT_REQUIRED_ERROR_ID });
  });

  test('REQ-R1.4 a 403 required with no anti_bot stays a plain PassflowError: one login, no challenge, no anti-bot event', async () => {
    const h = harness(settings);
    h.reply(LOGIN, apiError(REQUIRED, 403));

    const error = await outcome(signIn(h));

    expect(error).toBeInstanceOf(PassflowError);
    expect(error).not.toBeInstanceOf(PassflowAntiBotChallengeError);
    expect((error as PassflowError).id).toBe(ANTI_BOT_REQUIRED_ERROR_ID);
    expect(h.wire(LOGIN)).toHaveLength(1);
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(0);
    expect(h.antiBotEvents()).toEqual([]);
  });

  test('REQ-R1.1 another covered call (passwordlessSignIn) is forced and resent the same way', async () => {
    const h = harness(settings);
    const route = '/auth/passwordless/start';
    h.queue(route, forced(REQUIRED, TURNSTILE), {
      challenge_id: 'pl-2',
      expires_at: new Date(Date.now() + 60_000).toISOString(),
    });
    h.sdk.setAntiBotTokenProvider(async () => 'pl-token');

    await expect(h.sdk.passwordlessSignIn(passwordlessPayload() as never)).resolves.toBeDefined();

    const starts = h.wire(route);
    expect(starts).toHaveLength(2);
    expect(header(starts[0], ANTI_BOT)).toBeUndefined();
    expect(header(starts[1], ANTI_BOT)).toBe('pl-token');
  });

  test('REQ-R1.1 another covered call (signUp) with a forced builtin check is resent with the solved value', async () => {
    const h = harness(settings);
    h.queue('/auth/register', forced(REQUIRED, BUILTIN), { ...VALID_TOKENS });

    await h.sdk.signUp({ user: { email: EMAIL, password: 'Password123!' } } as never);

    const registers = h.wire('/auth/register');
    expect(registers).toHaveLength(2);
    expect(header(registers[1], ANTI_BOT)).toBe(VECTOR_A_HEADER);
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(1);
  });
});

describe('forced challenge on a human_only builtin app', () => {
  test('REQ-R1.4 a forced failed 403 after the built-in value still sends the login at most twice', async () => {
    const h = harness(HUMAN_BUILTIN);
    h.queue(CHALLENGE_PATH, VECTOR_A, VECTOR_B, VECTOR_A);
    h.reply(LOGIN, forced(FAILED, BUILTIN));

    const error = await outcome(signIn(h));

    expect((error as { id?: string }).id).toBe(FAILED);
    expect(error).toBeInstanceOf(PassflowAntiBotChallengeError);
    expect(h.wire(LOGIN)).toHaveLength(2);
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(2);
  });
});

describe('requests the SDK does not send (antiBotToken with the 403 check)', () => {
  test('REQ-R1.6 own provider from the 403: the function gets provider and siteKey, its token is returned', async () => {
    const h = harness(BOT_FRIENDLY);
    const seen: unknown[] = [];
    h.sdk.setAntiBotTokenProvider(async (ctx) => {
      seen.push(ctx);
      return 'exchange-token';
    });

    const value = await h.sdk.antiBotToken({
      operation: 'session.exchange',
      settings: { bot_mode: 'human_only', anti_bot: TURNSTILE } as never,
    });

    expect(value).toBe('exchange-token');
    expect(seen).toEqual([
      { action: 'passflow_auth', operation: 'session.exchange', provider: 'turnstile', siteKey: '0x4AAA' },
    ]);
  });

  test('REQ-R1.6 builtin from the 403 on a bot_friendly app: one challenge, the solved value is returned', async () => {
    const h = harness(BOT_FRIENDLY);

    const value = await h.sdk.antiBotToken({
      operation: 'session.exchange',
      settings: { bot_mode: 'human_only', anti_bot: BUILTIN } as never,
    });

    expect(value).toBe(VECTOR_A_HEADER);
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(1);
  });
});
