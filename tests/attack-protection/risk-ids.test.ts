/**
 * Browser risk provider ids: with `attack_protection` in /app/settings, signIn and signUp carry
 * X-Passflow-Fingerprint-Event, X-Passflow-Stytch-Telemetry and/or X-Passflow-Castle-Token from the caller's
 * setRiskIdProvider function, fresh per request. Nothing else carries them, and a missing id never
 * stops the sign-in.
 */
import { describe, expect, test, vi } from 'vitest';
import {
  CASTLE_REQUEST_TOKEN_HEADER_KEY,
  FINGERPRINT_EVENT_HEADER_KEY,
  type RiskIdContext,
  STYTCH_TELEMETRY_HEADER_KEY,
} from '../../lib/index';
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
const CASTLE = 'X-Passflow-Castle-Token';
const LOGIN = '/auth/login';
const REGISTER = '/auth/register';

const FINGERPRINT_SETTINGS = { public_key: 'pk_test_123', region: 'eu' };
const STYTCH_SETTINGS = { public_token: 'public-token-test-abc' };
const BOTH = {
  ...BOT_FRIENDLY,
  attack_protection: { fingerprint: FINGERPRINT_SETTINGS, stytch: STYTCH_SETTINGS },
};
const FINGERPRINT_ONLY = { ...BOT_FRIENDLY, attack_protection: { fingerprint: FINGERPRINT_SETTINGS } };
const CASTLE_SETTINGS = { publishable_key: 'pk_castle_test' };
const CASTLE_ONLY = { ...BOT_FRIENDLY, attack_protection: { castle: CASTLE_SETTINGS } };
const ALL_THREE = {
  ...BOT_FRIENDLY,
  attack_protection: { fingerprint: FINGERPRINT_SETTINGS, stytch: STYTCH_SETTINGS, castle: CASTLE_SETTINGS },
};
const CASTLE_CONTEXT = { provider: 'castle', publishableKey: 'pk_castle_test', operation: 'sign-in' };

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
    expect(header(r, CASTLE), `${r.method} ${r.path}`).toBeUndefined();
  }
};

describe('header names', () => {
  test('REQ-R2.2 the constants name the three headers', () => {
    expect(FINGERPRINT_EVENT_HEADER_KEY).toBe(FP);
    expect(STYTCH_TELEMETRY_HEADER_KEY).toBe(STYTCH);
    expect(CASTLE_REQUEST_TOKEN_HEADER_KEY).toBe(CASTLE);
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
      expect(header(r, CASTLE), `${r.method} ${r.path}`).toBeUndefined();
    }
  });
});

describe('castle on', () => {
  test('castle only: signIn sends the Castle token and no other provider header', async () => {
    const h = harness(CASTLE_ONLY);
    const contexts = recordingProvider(h);

    await signIn(h);

    const [login] = h.wire(LOGIN);
    expect(header(login, CASTLE)).toBe('castle-id');
    expect(header(login, FP)).toBeUndefined();
    expect(header(login, STYTCH)).toBeUndefined();
    expect(contexts).toEqual([CASTLE_CONTEXT]);
  });

  test('castle only: signUp sends the Castle token with operation sign-up', async () => {
    const h = harness(CASTLE_ONLY);
    const contexts = recordingProvider(h);

    await signUp(h);

    const [register] = h.wire(REGISTER);
    expect(header(register, CASTLE)).toBe('castle-id');
    expect(contexts).toEqual([{ ...CASTLE_CONTEXT, operation: 'sign-up' }]);
  });

  test('all three on: one sign-in carries all three headers and the function is asked once per provider', async () => {
    const h = harness(ALL_THREE);
    const contexts = recordingProvider(h);

    await signIn(h);

    const [login] = h.wire(LOGIN);
    expect(header(login, FP)).toBe('fingerprint-id');
    expect(header(login, STYTCH)).toBe('stytch-id');
    expect(header(login, CASTLE)).toBe('castle-id');
    expect(contexts).toHaveLength(3);
    expect(contexts).toEqual(
      expect.arrayContaining([
        { provider: 'fingerprint', publicKey: 'pk_test_123', region: 'eu', operation: 'sign-in' },
        { provider: 'stytch', publicToken: 'public-token-test-abc', operation: 'sign-in' },
        CASTLE_CONTEXT,
      ]),
    );
  });

  test('all three on: the function is asked for every provider before any answer', async () => {
    const h = harness(ALL_THREE);
    const asked: string[] = [];
    const releases: (() => void)[] = [];
    h.sdk.setRiskIdProvider((context: RiskIdContext) => {
      const name = (context as { provider: string }).provider;
      asked.push(name);
      return new Promise<string>((resolve) => releases.push(() => resolve(`${name}-id`)));
    });

    const pending = signIn(h);
    await vi.waitFor(() => expect(asked).toHaveLength(3));
    expect(h.wire(LOGIN)).toHaveLength(0);
    for (const release of releases) release();
    await pending;

    const [login] = h.wire(LOGIN);
    expect(header(login, CASTLE)).toBe('castle-id');
    expect(asked.sort()).toEqual(['castle', 'fingerprint', 'stytch']);
  });

  test('the function rejects for castle: no Castle header, the others are sent, a warning, the sign-in succeeds', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness(ALL_THREE);
    h.sdk.setRiskIdProvider(async (context: RiskIdContext) => {
      const name = (context as { provider: string }).provider;
      if (name === 'castle') throw new Error('castle blocked');
      return `${name}-id`;
    });

    await expect(signIn(h)).resolves.toBeDefined();

    const [login] = h.wire(LOGIN);
    expect(header(login, CASTLE)).toBeUndefined();
    expect(header(login, FP)).toBe('fingerprint-id');
    expect(header(login, STYTCH)).toBe('stytch-id');
    expect(warn).toHaveBeenCalled();
  });

  test("the function resolves '' for castle: no Castle header, the others are sent", async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness(ALL_THREE);
    h.sdk.setRiskIdProvider(async (context: RiskIdContext) => {
      const name = (context as { provider: string }).provider;
      return name === 'castle' ? '' : `${name}-id`;
    });

    await expect(signIn(h)).resolves.toBeDefined();

    const [login] = h.wire(LOGIN);
    expect(header(login, CASTLE)).toBeUndefined();
    expect(header(login, FP)).toBe('fingerprint-id');
    expect(header(login, STYTCH)).toBe('stytch-id');
    expect(warn).toHaveBeenCalled();
  });

  test.each(COVERED.filter((c) => c.route !== LOGIN && c.route !== REGISTER))(
    'castle only, $name: no Castle header and the function is not called',
    async (c) => {
      const h = harness(CASTLE_ONLY);
      const contexts = recordingProvider(h);

      await attempt(c.run(h));

      expect(contexts).toEqual([]);
      noRiskHeaders(h);
    },
  );

  test('castle only: security-key sign-up and sign-in carry no Castle header and never call the function', async () => {
    const h = harness(CASTLE_ONLY);
    const contexts = recordingProvider(h);

    await h.sdk.securityKeyRegister({
      email: EMAIL,
      relying_party_id: 'rp',
      redirect_url: 'https://app.example',
      scopes: ['id'],
    });
    await h.sdk.securityKeyAuthenticate({ email: EMAIL, relying_party_id: 'rp' });

    expect(contexts).toEqual([]);
    noRiskHeaders(h);
  });

  test('castle only, no function set: no header, a warning is logged, the sign-in succeeds', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness(CASTLE_ONLY);

    await expect(signIn(h)).resolves.toBeDefined();

    expect(h.wire(LOGIN)).toHaveLength(1);
    noRiskHeaders(h);
    expect(warn).toHaveBeenCalled();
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

  test('a block with only challenge: no header, no warning, the function is not called', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const h = harness({ ...BOT_FRIENDLY, attack_protection: { challenge: true } });
    const contexts = recordingProvider(h);

    await signIn(h);

    expect(h.wire(LOGIN)).toHaveLength(1);
    expect(contexts).toEqual([]);
    noRiskHeaders(h);
    expect(warn).not.toHaveBeenCalled();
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
    const h = harness(ALL_THREE);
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
    for (const name of [FP, STYTCH, CASTLE]) {
      expect(header(logins[0], name)).toBeTruthy();
      expect(header(logins[1], name)).toBeTruthy();
      expect(header(logins[1], name)).not.toBe(header(logins[0], name));
    }
    expect(n).toBe(6);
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
