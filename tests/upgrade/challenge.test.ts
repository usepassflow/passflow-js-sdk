/// <reference types="vitest" />

import { describe, expect, expectTypeOf, test } from 'vitest';
import {
  parseChallengeBody,
  parseChallengeHeader,
  parseUpgradeChallenge,
  readUpgradeChallenge,
  type UpgradeChallenge,
} from '../../lib/upgrade/challenge';

/** Convenience: builds the header getter `parseUpgradeChallenge` expects. */
const headers = (map: Record<string, string>) => (name: string) => map[name.toLowerCase()];

describe('parseChallengeHeader', () => {
  test('parses the acr_values challenge RequireAuthLevel emits', () => {
    const challenge = parseChallengeHeader('Bearer error="insufficient_user_authentication", acr_values="2"', 401);

    expect(challenge).toMatchObject({ acrValues: '2', maxAge: undefined, status: 401 });
  });

  test('parses the max_age challenge RequireFreshAuth emits', () => {
    const challenge = parseChallengeHeader('Bearer error="insufficient_user_authentication", max_age=300', 401);

    expect(challenge).toMatchObject({ acrValues: undefined, maxAge: 300, status: 401 });
  });

  test('parses both parameters together', () => {
    const challenge = parseChallengeHeader('Bearer error="insufficient_user_authentication", acr_values="3", max_age=60', 401);

    expect(challenge).toMatchObject({ acrValues: '3', maxAge: 60, status: 401 });
  });

  test('accepts a space-separated acr_values list', () => {
    const challenge = parseChallengeHeader('Bearer error="insufficient_user_authentication", acr_values="2 3"', 401);

    expect(challenge?.acrValues).toBe('2 3');
  });

  // The whole point of the module: an ordinary 401 must NOT read as a upgrade,
  // or the SDK elevates when it should be re-authenticating.
  test('a bare Bearer challenge is not a upgrade', () => {
    expect(parseChallengeHeader('Bearer', 401)).toBeUndefined();
    expect(parseChallengeHeader('Bearer realm="api"', 401)).toBeUndefined();
  });

  test('a different Bearer error is not a upgrade', () => {
    expect(parseChallengeHeader('Bearer error="invalid_token"', 401)).toBeUndefined();
    expect(parseChallengeHeader('Bearer error="insufficient_scope", scope="admin"', 401)).toBeUndefined();
  });

  test('a non-Bearer scheme is ignored', () => {
    expect(parseChallengeHeader('Basic realm="api"', 401)).toBeUndefined();
  });

  test('missing or empty headers are ignored', () => {
    expect(parseChallengeHeader(undefined, 401)).toBeUndefined();
    expect(parseChallengeHeader(null, 401)).toBeUndefined();
    expect(parseChallengeHeader('', 401)).toBeUndefined();
  });

  test('is case-insensitive on the scheme and parameter names', () => {
    const challenge = parseChallengeHeader('bearer ERROR="insufficient_user_authentication", ACR_VALUES="2"', 401);

    expect(challenge?.acrValues).toBe('2');
  });

  test('ignores a non-numeric or non-positive max_age', () => {
    expect(parseChallengeHeader('Bearer error="insufficient_user_authentication", max_age=abc', 401)?.maxAge).toBeUndefined();
    expect(parseChallengeHeader('Bearer error="insufficient_user_authentication", max_age=0', 401)?.maxAge).toBeUndefined();
    expect(parseChallengeHeader('Bearer error="insufficient_user_authentication", max_age=-5', 401)?.maxAge).toBeUndefined();
  });

  // Repeated parsing must not be affected by the module-level regex's lastIndex.
  test('is stable across repeated calls', () => {
    const header = 'Bearer error="insufficient_user_authentication", acr_values="2"';

    expect(parseChallengeHeader(header, 401)).toEqual(parseChallengeHeader(header, 401));
  });
});

describe('UpgradeChallenge', () => {
  test('exposes totpDigits as an optional number', () => {
    expectTypeOf<Pick<UpgradeChallenge, 'totpDigits'>>().toEqualTypeOf<{ totpDigits?: number }>();
  });
});

describe('parseChallengeBody', () => {
  test.each([8, 6, 1])('copies the positive integer %i from totp_digits', (digits) => {
    const challenge = parseChallengeBody({ error: 'upgrade_required', available_factors: ['totp'], totp_digits: digits }, 403);

    expect(challenge?.totpDigits).toBe(digits);
  });

  test('omits the totpDigits key when the body does not include totp_digits', () => {
    const challenge = parseChallengeBody({ error: 'upgrade_required', available_factors: ['totp'] }, 403);

    expect(challenge).toBeDefined();
    expect(challenge).not.toHaveProperty('totpDigits');
  });

  test.each(['6', 0, -6, 6.5, null, true])('omits the totpDigits key for invalid totp_digits %j', (digits) => {
    const challenge = parseChallengeBody({ error: 'upgrade_required', available_factors: ['totp'], totp_digits: digits }, 403);

    expect(challenge).toBeDefined();
    expect(challenge).not.toHaveProperty('totpDigits');
  });

  test('parses the ADR-2 403 upgrade_required body', () => {
    const challenge = parseChallengeBody({ error: 'upgrade_required', acr_values: '2', max_age: 300 }, 403);

    expect(challenge).toMatchObject({ acrValues: '2', maxAge: 300, status: 403 });
  });

  test('parses a body carrying only the error code', () => {
    const challenge = parseChallengeBody({ error: 'upgrade_required' }, 403);

    expect(challenge).toMatchObject({ acrValues: undefined, maxAge: undefined, status: 403 });
  });

  test('reads available_factors in the order the server lists them', () => {
    const challenge = parseChallengeBody(
      { error: 'upgrade_required', acr_values: '2', available_factors: ['totp', 'recovery_codes'] },
      403,
    );

    expect(challenge?.availableFactors).toEqual(['totp', 'recovery_codes']);
  });

  test('drops non-string entries of available_factors and ignores a non-array value', () => {
    expect(
      parseChallengeBody({ error: 'upgrade_required', available_factors: ['totp', 7, null, 'passkey'] }, 403)?.availableFactors,
    ).toEqual(['totp', 'passkey']);
    expect(parseChallengeBody({ error: 'upgrade_required', available_factors: 'totp' }, 403)).not.toHaveProperty(
      'availableFactors',
    );
    expect(parseChallengeBody({ error: 'upgrade_required' }, 403)).not.toHaveProperty('availableFactors');
  });

  test('reads sign_in_required when it is a boolean, and leaves it out otherwise', () => {
    expect(parseChallengeBody({ error: 'upgrade_required', sign_in_required: true }, 403)?.signInRequired).toBe(true);
    expect(parseChallengeBody({ error: 'upgrade_required', sign_in_required: false }, 403)?.signInRequired).toBe(false);
    expect(parseChallengeBody({ error: 'upgrade_required', sign_in_required: 'yes' }, 403)).not.toHaveProperty(
      'signInRequired',
    );
    expect(
      parseUpgradeChallenge(403, () => undefined, { error: 'upgrade_required', available_factors: [], sign_in_required: false })
        ?.signInRequired,
    ).toBe(false);
  });

  test('parseUpgradeChallenge carries available_factors from the 403 body', () => {
    const challenge = parseUpgradeChallenge(403, () => undefined, {
      error: 'upgrade_required',
      acr_values: '2',
      available_factors: ['totp', 'recovery_codes'],
    });

    expect(challenge?.availableFactors).toEqual(['totp', 'recovery_codes']);
  });

  test('ignores unrelated bodies', () => {
    expect(parseChallengeBody({ error: 'access_denied' }, 403)).toBeUndefined();
    expect(parseChallengeBody({}, 403)).toBeUndefined();
    expect(parseChallengeBody(undefined, 403)).toBeUndefined();
    expect(parseChallengeBody('upgrade_required', 403)).toBeUndefined();
  });
});

describe('readUpgradeChallenge', () => {
  test('carries totpDigits from the body when there is no step-up header', () => {
    const { challenge } = readUpgradeChallenge({
      status: 403,
      getHeader: () => undefined,
      body: { error: 'upgrade_required', available_factors: ['totp'], totp_digits: 8 },
    });

    expect(challenge?.totpDigits).toBe(8);
  });

  test('leaves out the body digit count when a step-up header is required', () => {
    const { challenge } = readUpgradeChallenge(
      {
        status: 403,
        getHeader: headers({ 'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="2"' }),
        body: { error: 'upgrade_required', available_factors: ['totp'], totp_digits: 8 },
      },
      { requireChallengeChannel: 'header' },
    );

    expect(challenge).toBeDefined();
    expect(challenge).not.toHaveProperty('totpDigits');
  });

  test('leaves out totpDigits when only a step-up header is present', () => {
    const { challenge } = readUpgradeChallenge({
      status: 401,
      getHeader: headers({ 'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="2"' }),
    });

    expect(challenge).toBeDefined();
    expect(challenge).not.toHaveProperty('totpDigits');
  });
});

describe('parseUpgradeChallenge', () => {
  test('retains the body digit count even with a stronger step-up header', () => {
    const challenge = parseUpgradeChallenge(
      403,
      headers({ 'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="3"' }),
      { error: 'upgrade_required', acr_values: '2', available_factors: ['totp'], totp_digits: 8 },
    );

    expect(challenge?.totpDigits).toBe(8);
  });

  test('REQ-C19 keeps the stronger header when both are present', () => {
    const challenge = parseUpgradeChallenge(
      403,
      headers({ 'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="3"' }),
      { error: 'upgrade_required', acr_values: '2' },
    );

    expect(challenge?.acrValues).toBe('3');
  });

  test('REQ-C19 accepts the stronger body even when a weaker header is present', () => {
    const challenge = parseUpgradeChallenge(
      403,
      headers({ 'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="1"' }),
      { error: 'upgrade_required', acr_values: '2' },
    );

    expect(challenge).toEqual({
      acrValues: '2',
      requiredLevel: 2,
      maxAge: undefined,
      status: 403,
      channels: ['header', 'body'],
    });
  });

  test('only 401 and 403 can carry a challenge', () => {
    const header = headers({ 'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="2"' });

    expect(parseUpgradeChallenge(401, header)).toBeDefined();
    expect(parseUpgradeChallenge(403, header)).toBeDefined();
    expect(parseUpgradeChallenge(200, header)).toBeUndefined();
    expect(parseUpgradeChallenge(500, header)).toBeUndefined();
  });
});
