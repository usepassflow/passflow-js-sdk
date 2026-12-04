import { describe, expect, test } from 'vitest';
import { PassflowEndpointPaths, PassflowError } from '../../lib/index';
import { apiError, bench, CREDENTIALS, LOGIN_PATH, PENDING_2FA, pairAt } from '../device-key/harness';

const STATUS_PATH = '/v2/auth/2fa/push/status';
const CHALLENGE_PATH = '/v2/auth/2fa/challenge';
const VERIFY_PATH = '/v2/auth/2fa/verify';
const CHALLENGE_ID = 'c-9';
const PENDING_BEARER = `Bearer ${PENDING_2FA.tfa_token}`;

async function pendingSignIn() {
  const b = bench();
  b.reply(LOGIN_PATH, { ...PENDING_2FA });
  await b.sdk.signIn(CREDENTIALS);
  expect(b.sdk.isTwoFactorVerificationRequired()).toBe(true);
  b.clear();
  return b;
}

describe('twoFactor.pushStatus', () => {
  test.each([
    {
      label: 'pending with expiry',
      answer: { status: 'pending', expires_in_seconds: 37 },
      expected: { status: 'pending', expires_in_seconds: 37 },
    },
    {
      label: 'pending with expiry omitted',
      answer: { status: 'pending' },
      expected: { status: 'pending', expires_in_seconds: 0 },
    },
    { label: 'approved', answer: { status: 'approved' }, expected: { status: 'approved' } },
  ])('REQ-7 polls with the pending Bearer and normalizes $label', async ({ answer, expected }) => {
    const b = await pendingSignIn();
    b.reply(STATUS_PATH, answer);

    await expect(b.sdk.twoFactor.pushStatus(CHALLENGE_ID)).resolves.toStrictEqual(expected);

    expect(PassflowEndpointPaths.TwoFactorPushStatus).toBe(STATUS_PATH);
    const sent = b.wire(STATUS_PATH);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.method).toBe('POST');
    expect(sent[0]?.headers.authorization).toBe(PENDING_BEARER);
    expect(sent[0]?.data).toStrictEqual({ challenge_id: CHALLENGE_ID });
  });

  test.each([
    { id: 'error.2fa.push.denied', status: 403 },
    { id: 'error.2fa.push.expired', status: 401 },
    { id: 'error.2fa.push.not_configured', status: 501 },
  ])('REQ-8 surfaces $status $id as a PassflowError and one Error event', async ({ id, status }) => {
    const b = await pendingSignIn();
    b.reply(STATUS_PATH, apiError(id, status));

    const result = b.sdk.twoFactor.pushStatus(CHALLENGE_ID);

    await expect(result).rejects.toBeInstanceOf(PassflowError);
    await expect(result).rejects.toMatchObject({ id, status });
    expect(b.errors()).toHaveLength(1);
    expect(b.errors()[0]).toMatchObject({ operation: '2fa.push.status', code: id });
  });
});

describe('twoFactor.requestChallenge', () => {
  test.each([
    { method: 'push_webpush', metadata: { number_match: '42', expires_in_seconds: 90 } },
    { method: 'totp', metadata: {} },
  ])('REQ-9 preserves the optional metadata of a $method challenge', async ({ method, metadata }) => {
    const b = await pendingSignIn();
    const answer = { challenge_id: CHALLENGE_ID, method, expires_at: '2099-01-01T00:05:00Z', ...metadata };
    b.reply(CHALLENGE_PATH, answer);

    const result = await b.sdk.twoFactor.requestChallenge({});

    expect(result).toMatchObject(answer);
    expect(result.number_match).toBe(metadata.number_match);
    expect(result.expires_in_seconds).toBe(metadata.expires_in_seconds);
  });
});

describe('twoFactor.verifyV2', () => {
  test.each([
    { label: 'omitted', trust: {} },
    { label: 'false', trust: { trust_device: false } },
    { label: 'true', trust: { trust_device: true } },
  ])('REQ-10 completes push without a response when trust_device is $label', async ({ trust }) => {
    const b = await pendingSignIn();
    const tokens = pairAt(1_700_000_000);
    b.reply(VERIFY_PATH, { success: true, ...tokens });
    const push = { challenge_id: CHALLENGE_ID, method: 'push_webpush' } as const;

    const result = await b.sdk.twoFactor.verifyV2({ ...push, ...trust });

    const sent = b.wire(VERIFY_PATH);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.method).toBe('POST');
    expect(sent[0]?.withCredentials).toBe(true);
    expect(sent[0]?.headers.authorization).toBe(PENDING_BEARER);
    expect(sent[0]?.data).toStrictEqual(trust.trust_device ? { ...push, trust_device: true } : push);
    expect(sent[0]?.data).not.toHaveProperty('response');
    expect(result).toMatchObject(tokens);
    expect(b.sdk.getCachedTokens()?.access_token).toBe(tokens.access_token);
    expect(b.sdk.getCachedTokens()?.refresh_token).toBe(tokens.refresh_token);
  });

  test('REQ-10 still sends the TOTP response', async () => {
    const b = await pendingSignIn();
    b.reply(VERIFY_PATH, { success: true, ...pairAt(1_700_000_000) });
    const request = { challenge_id: CHALLENGE_ID, method: 'totp', response: '123456' } as const;

    await b.sdk.twoFactor.verifyV2(request);

    const sent = b.wire(VERIFY_PATH);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.data).toStrictEqual(request);
  });
});
