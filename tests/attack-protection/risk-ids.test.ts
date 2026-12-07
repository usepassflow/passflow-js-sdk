/**
 * Browser risk provider ids: with `attack_protection` in /app/settings, signIn and signUp carry
 * X-Passflow-Fingerprint-Event and/or X-Passflow-Stytch-Telemetry from the caller's
 * setRiskIdProvider function, fresh per request. Nothing else carries them, and a missing id never
 * stops the sign-in.
 */
import { describe, expect, test, vi } from 'vitest';
import { FINGERPRINT_EVENT_HEADER_KEY, type RiskIdContext, STYTCH_TELEMETRY_HEADER_KEY } from '../../lib/index';
import {
  attempt,
  BOT_FRIENDLY,
  COVERED,
  EMAIL,
  fault,
  type Harness,
  harness,
  header,
  SETTINGS_PATH,
} from '../anti-bot/harness';
import { VALID_TOKENS } from '../helpers/fixtures';

const FP = 'X-Passflow-Fingerprint-Event';
const STYTCH = 'X-Passflow-Stytch-Telemetry';
const LOGIN = '/auth/login';
const REGISTER = '/auth/register';

const FINGERPRINT_SETTINGS = { public_key: 'pk_test_123', region: 'eu' };
const STYTCH_SETTINGS = { public_token: 'public-token-test-abc' };
const BOTH = {
  ...BOT_FRIENDLY,
  attack_protection: { fingerprint: FINGERPRINT_SETTINGS, stytch: STYTCH_SETTINGS },
};
const FINGERPRINT_ONLY = { ...BOT_FRIENDLY, attack_protection: { fingerprint: FINGERPRINT_SETTINGS } };

const signIn = (h: Harness) => h.sdk.signIn({ email: EMAIL, password: 'Password123!' } as never);
const signUp = (h: Harness) => h.sdk.signUp({ user: { email: EMAIL, password: 'Password123!' } } as never);

/** A provider function that records its contexts and answers `<provider>-id`. */
const recordingProvider = (h: Harness) => {
  const contexts: RiskIdContext[] = [];
  h.sdk.setRiskIdProvider(async (context: RiskIdContext) => {
    contexts.push(context);
    return `${(context as { provider: string }).provider}-id`;
  });
  return contexts;
};

const noRiskHeaders = (h: Harness) => {
  for (const r of h.requests) {
    expect(header(r, FP), `${r.method} ${r.path}`).toBeUndefined();
    expect(header(r, STYTCH), `${r.method} ${r.path}`).toBeUndefined();
  }
};

describe('header names', () => {
  test('REQ-R2.2 the constants name the two headers', () => {
    expect(FINGERPRINT_EVENT_HEADER_KEY).toBe(FP);
    expect(STYTCH_TELEMETRY_HEADER_KEY).toBe(STYTCH);
  });
});

describe('both providers on', () => {
  test('REQ-R2.2 REQ-R2.3 signIn sends both headers; the function gets each provider public values and operation sign-in', async () => {
    const h = harness(BOTH);
    const contexts = recordingProvider(h);

    await signIn(h);

    const [login] = h.wire(LOGIN);
    expect(header(login, FP)).toBe('fingerprint-id');
    expect(header(login, STYTCH)).toBe('stytch-id');
    expect(contexts).toHaveLength(2);
    expect(contexts).toEqual(
      expect.arrayContaining([
        { provider: 'fingerprint', publicKey: 'pk_test_123', region: 'eu', operation: 'sign-in' },
        { provider: 'stytch', publicToken: 'public-token-test-abc', operation: 'sign-in' },
      ]),
    );
  });

  test('REQ-R2.2 signUp sends both headers with operation sign-up', async () => {
    const h = harness(BOTH);
    const contexts = recordingProvider(h);

    await signUp(h);

    const [register] = h.wire(REGISTER);
    expect(header(register, FP)).toBe('fingerprint-id');
    expect(header(register, STYTCH)).toBe('stytch-id');
    expect(contexts).toHaveLength(2);
    for (const c of contexts) expect((c as { operation: string }).operation).toBe('sign-up');
  });

  test('REQ-R2.2 only one provider on: only its header is sent and the function is asked once', async () => {
    const h = harness(FINGERPRINT_ONLY);
    const contexts = recordingProvider(h);

    await signIn(h);

    const [login] = h.wire(LOGIN);
    expect(header(login, FP)).toBe('fingerprint-id');
    expect(header(login, STYTCH)).toBeUndefined();
    expect(contexts).toEqual([{ provider: 'fingerprint', publicKey: 'pk_test_123', region: 'eu', operation: 'sign-in' }]);
  });

  test.each(COVERED.filter((c) => c.route !== LOGIN && c.route !== REGISTER))(
    'REQ-R2.5 $name: no provider-id header and the function is not called',
    async (c) => {
      const h = harness(BOTH);
      const contexts = recordingProvider(h);

      await attempt(c.run(h));

      expect(contexts).toEqual([]);
      noRiskHeaders(h);
    },
  );

  test('REQ-R2.5 security-key sign-up and sign-in carry no provider-id header and never call the function', async () => {
    const h = harness(BOTH);
    const contexts = recordingProvider(h);

    await h.sdk.securityKeyRegister({
      email: EMAIL,
      relying_party_id: 'rp',
      redirect_url: 'https://app.example',
      scopes: ['id'],
    });
    await h.sdk.securityKeyAuthenticate({ email: EMAIL, relying_party_id: 'rp' });

    expect(h.wire('/auth/webauthn/register/start')).toHaveLength(1);
    expect(h.wire('/auth/webauthn/authenticate/start')).toHaveLength(1);
    expect(contexts).toEqual([]);
    noRiskHeaders(h);
  });

  test('REQ-R2.5 GET /app/settings and every other request after sign-in carry no provider-id header', async () => {
    const h = harness(BOTH);
    recordingProvider(h);

    await signIn(h);
    await attempt(h.sdk.refreshToken());

    expect(h.wire(SETTINGS_PATH).length).toBeGreaterThanOrEqual(1);
    for (const r of h.requests.filter((r) => r.path !== LOGIN)) {
      expect(header(r, FP), `${r.method} ${r.path}`).toBeUndefined();
      expect(header(r, STYTCH), `${r.method} ${r.path}`).toBeUndefined();
    }
  });
});

describe('no provider on', () => {
  test('REQ-R2.5 settings without attack_protection: no header, the function is not called', async () => {
    const h = harness(BOT_FRIENDLY);
    const contexts = recordingProvider(h);

    await signIn(h);

    expect(h.wire(LOGIN)).toHaveLength(1);
    expect(contexts).toEqual([]);
    noRiskHeaders(h);
  });

  test('REQ-R2.5 the settings read fails: no header, the function is not called, the sign-in is sent', async () => {
    const h = harness(fault(500, { message: 'boom' }));
    const contexts = recordingProvider(h);

    await attempt(signIn(h));

    expect(h.wire(LOGIN)).toHaveLength(1);
    expect(contexts).toEqual([]);
    noRiskHeaders(h);
  });
});

describe('when there is no id', () => {
  test('REQ-R2.4 no function set: no header, a warning is logged, the sign-in succeeds', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness(BOTH);

    await expect(signIn(h)).resolves.toBeDefined();

    expect(h.wire(LOGIN)).toHaveLength(1);
    noRiskHeaders(h);
    expect(warn).toHaveBeenCalled();
  });

  test('REQ-R2.4 the function rejects for fingerprint and resolves for stytch: only the stytch header, a warning, the sign-in succeeds', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness(BOTH);
    h.sdk.setRiskIdProvider(async (context: RiskIdContext) => {
      if ((context as { provider: string }).provider === 'fingerprint') throw new Error('agent blocked');
      return 'stytch-id';
    });

    await expect(signIn(h)).resolves.toBeDefined();

    const [login] = h.wire(LOGIN);
    expect(header(login, FP)).toBeUndefined();
    expect(header(login, STYTCH)).toBe('stytch-id');
    expect(warn).toHaveBeenCalled();
  });

  test("REQ-R2.4 the function resolves '' for a provider: no header for that provider, the other is sent", async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness(BOTH);
    h.sdk.setRiskIdProvider(async (context: RiskIdContext) =>
      (context as { provider: string }).provider === 'stytch' ? '' : 'fingerprint-id',
    );

    await expect(signIn(h)).resolves.toBeDefined();

    const [login] = h.wire(LOGIN);
    expect(header(login, FP)).toBe('fingerprint-id');
    expect(header(login, STYTCH)).toBeUndefined();
  });

  test('REQ-R2.3 setRiskIdProvider(undefined) removes the function', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness(BOTH);
    const contexts = recordingProvider(h);
    h.sdk.setRiskIdProvider(undefined);

    await expect(signIn(h)).resolves.toBeDefined();

    expect(contexts).toEqual([]);
    noRiskHeaders(h);
  });
});

describe('fresh per request', () => {
  test('REQ-R2.2 REQ-R1.2 a forced-challenge resend carries new ids', async () => {
    const h = harness(BOTH);
    let n = 0;
    h.sdk.setRiskIdProvider(async (context: RiskIdContext) => {
      n += 1;
      return `${(context as { provider: string }).provider}-${n}`;
    });
    h.queue(
      LOGIN,
      fault(403, {
        error: { id: 'error.api.anti_bot.required', message: 'Verification required', status: 403 },
        anti_bot: { provider: 'builtin' },
      }),
      { ...VALID_TOKENS },
    );

    await expect(signIn(h)).resolves.toBeDefined();

    const logins = h.wire(LOGIN);
    expect(logins).toHaveLength(2);
    for (const name of [FP, STYTCH]) {
      expect(header(logins[0], name)).toBeTruthy();
      expect(header(logins[1], name)).toBeTruthy();
      expect(header(logins[1], name)).not.toBe(header(logins[0], name));
    }
    expect(n).toBe(4);
  });

  test('REQ-R2.2 two sign-ins ask the function again each time', async () => {
    const h = harness(FINGERPRINT_ONLY);
    let n = 0;
    h.sdk.setRiskIdProvider(async () => `fp-${++n}`);

    await signIn(h);
    await signIn(h);

    const logins = h.wire(LOGIN);
    expect(logins.map((r) => header(r, FP))).toEqual(['fp-1', 'fp-2']);
  });
});
