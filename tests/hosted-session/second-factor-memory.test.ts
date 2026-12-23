import { expect, test, vi } from 'vitest';
import { PassflowEvent } from '../../lib';
import { OTP, TFA } from '../helpers/pkce-harness';
import { ACCOUNT, CREDENTIALS, HOSTED, hosted, INFO, LOGIN, recordWrites } from './harness';
import { FACTOR, PAGE } from './sign-in-paths';

const CHALLENGE_SLOT = 'passflow_2fa_challenge';

test('REQ-8 keeps the step off disk and lets a second instance finish it', async () => {
  const h = hosted();
  const writes = recordWrites(h);
  h.reply(LOGIN, TFA);
  await h.sdk.signIn(CREDENTIALS);
  expect(sessionStorage.getItem(CHALLENGE_SLOT)).toBeNull();
  expect(writes().map(({ key }) => key)).not.toContain(CHALLENGE_SLOT);
  const { sdk: other } = h.client();
  expect(other.isTwoFactorVerificationRequired()).toBe(true);
  h.reply(ACCOUNT, { enabled: true });
  await other.getTwoFactorStatus();
  expect(h.wire(ACCOUNT)[0]?.headers.get('Authorization')).toBeUndefined();

  h.reply(FACTOR, { success: true, ...HOSTED });
  await other.verifyTwoFactor(OTP);
  expect(h.wire(FACTOR)[0]?.headers.get('Authorization')).toBe('Bearer ' + TFA.tfa_token);
  expect(h.wire(INFO)[0]?.headers.get('Authorization')).toBeUndefined();
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
});

test('REQ-8 a clear in another instance is immediately visible', async () => {
  const h = hosted();
  h.reply(LOGIN, TFA);
  await h.sdk.signIn(CREDENTIALS);
  const { sdk: other } = h.client();
  expect(other.isTwoFactorVerificationRequired()).toBe(true);
  other.twoFactor.clearPartialAuthState();
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
});

test('REQ-8 a new page cannot resume a step from browser storage', async () => {
  const h = hosted();
  h.reply(LOGIN, TFA);
  await h.sdk.signIn(CREDENTIALS);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  vi.resetModules();
  const { Passflow } = await import('../../lib');
  const reloaded = new Passflow({ appId: 'test-app-id', hostedSession: true, platform: h.platform });
  try {
    expect(reloaded.isTwoFactorVerificationRequired()).toBe(false);
    expect(sessionStorage.getItem(CHALLENGE_SLOT)).toBeNull();
  } finally {
    reloaded.twoFactor.clearPartialAuthState();
    reloaded.dispose();
  }
});

test('REQ-8 the factor fragment is stripped and resumes in memory only after explicit landing', () => {
  const h = hosted({ url: PAGE + '#tfa_token=' + TFA.tfa_token });
  const { sdk, events } = h.client({ parseQueryParams: true });
  expect(sdk.isTwoFactorVerificationRequired()).toBe(false);
  expect(sdk.completeFederatedLanding()).toBe(true);
  expect(h.url().hash).toBe('');
  expect(sessionStorage.getItem(CHALLENGE_SLOT)).toBeNull();
  expect(h.client().sdk.isTwoFactorVerificationRequired()).toBe(true);
  expect(events.filter((e) => e.event === PassflowEvent.TwoFactorRequired)).toHaveLength(1);
  expect(h.requests).toEqual([]);
});

test('REQ-8 the setup link credential is confined to status, begin and confirm', async () => {
  const h = hosted();
  const token = 'setup.session.token';
  const setup = '/user/2fa/setup';
  const link = '/auth/2fa-setup/setup-link-token';
  h.reply(link, { valid: true, user_id: 'user-1', session_token: token, expires_in: 3600 });
  h.reply(ACCOUNT, { enabled: false });
  h.reply(setup + '/begin', { secret: 'fixture-secret', qr_code: 'fixture-qr' });
  h.reply(setup + '/confirm', { success: true, recovery_codes: [] });
  await expect(h.sdk.validateTwoFactorSetupMagicLink('setup-link-token')).resolves.toMatchObject({ success: true });
  await h.sdk.getTwoFactorStatus();
  await h.sdk.beginTwoFactorSetup();
  await h.session.refresh();
  await h.sdk.confirmTwoFactorSetup(OTP);
  for (const path of [ACCOUNT, setup + '/begin', setup + '/confirm']) {
    expect(h.wire(path)[0]?.headers.get('Authorization')).toBe('Bearer ' + token);
  }
  expect(h.wire(link)[0]?.headers.get('Authorization')).toBeUndefined();
  expect(h.wire(INFO)[0]?.headers.get('Authorization')).toBeUndefined();
});
