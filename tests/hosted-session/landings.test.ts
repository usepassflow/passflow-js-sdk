import { expect, test, vi } from 'vitest';
import { PassflowEvent } from '../../lib';
import { CODE, FED_SLOT, PATH, TFA, until } from '../helpers/pkce-harness';
import { HOSTED, hosted, INFO, recordWrites } from './harness';
import { EMAIL_OTP, LANDING, PAGE, prepareLanding, VALIDATE } from './sign-in-paths';

test('REQ-1 REQ-15 construction leaves a live code for explicit completion', async () => {
  const h = hosted({ pkce: true });
  await prepareLanding(h);
  h.land(LANDING);
  const { sdk, events } = h.client({ parseQueryParams: true });
  expect(h.requests).toEqual([]);
  expect(h.url().searchParams.get('code')).toBe(CODE);
  expect(sdk.completeFederatedLanding()).toBe(true);
  await until(() => events.some((e) => e.event === PassflowEvent.SignIn));
  expect(h.paths()).toEqual([PATH.exchange, INFO]);
  expect(h.wire(PATH.exchange)[0]?.withCredentials).toBe(true);
  expect(h.url().searchParams.has('code')).toBe(false);
  expect(sessionStorage.getItem('passflow_oidc_pkce')).toBeNull();
});

test('REQ-15 a code that exchanges for a step emits TwoFactorRequired without reading info', async () => {
  const h = hosted({ pkce: true });
  await prepareLanding(h);
  h.reply(PATH.exchange, TFA);
  h.land(LANDING + '#tfa_token=other-factor-token');
  expect(h.sdk.completeFederatedLanding()).toBe(true);
  await until(() => h.events.some((e) => e.event === PassflowEvent.TwoFactorRequired));
  expect(h.paths()).toEqual([PATH.exchange]);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
});

const emailRows = [false, true].flatMap((pkce) => [false, true].map((alreadySignedIn) => ({ pkce, alreadySignedIn })));

test.each(emailRows)(
  'REQ-15 e-mail challenge on landing (PKCE $pkce, live session $alreadySignedIn)',
  async ({ pkce, alreadySignedIn }) => {
    const h = hosted({ pkce });
    if (alreadySignedIn) await h.session.refresh();
    if (pkce) await prepareLanding(h);
    h.requests.length = 0;
    h.events.length = 0;
    const writes = recordWrites(h);
    h.land(PAGE + '?user_state=qa&keep=1#challenge_id=ch-1&email_verification_required=true');
    expect(h.sdk.completeFederatedLanding()).toBe(true);
    expect(h.url().search).toBe('?keep=1');
    expect(h.url().hash).toBe('');
    expect(h.requests).toEqual([]);
    expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
    expect(h.events.filter((e) => e.event === PassflowEvent.EmailVerificationRequired)).toEqual([
      expect.objectContaining({ payload: expect.objectContaining({ challengeId: 'ch-1', operation: 'sign-in' }) }),
    ]);
    expect(writes().some(({ value }) => String(value).includes(EMAIL_OTP.challenge_id))).toBe(false);
    expect(h.client().sdk.completeFederatedLanding()).toBe(false);
    h.reply(VALIDATE, pkce ? { code: CODE } : HOSTED);
    await expect(h.sdk.verifyEmailCode(EMAIL_OTP)).resolves.toMatchObject(HOSTED);
    expect(h.paths()).toEqual(pkce ? [VALIDATE, PATH.exchange, INFO] : [VALIDATE, INFO]);
    expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toHaveLength(1);
  },
);

test.each([true, false])('REQ-15 unclaimed code reports once (live verifier: %s)', async (liveVerifier) => {
  const h = hosted({ pkce: true });
  if (liveVerifier) await prepareLanding(h);
  else expect(sessionStorage.getItem(FED_SLOT)).toBeNull();
  h.land(PAGE + '?code=' + CODE + (liveVerifier ? '' : '&user_state=qa') + '&keep=1');
  expect(h.sdk.completeFederatedLanding()).toBe(true);
  await until(() => h.events.some((e) => e.event === PassflowEvent.Error));
  expect(h.url().search).toBe('?keep=1');
  expect(h.requests).toEqual([]);
  expect(h.events.filter((e) => e.event === PassflowEvent.Error)).toEqual([
    expect.objectContaining({ payload: expect.objectContaining({ operation: 'federated.redirect' }) }),
  ]);
});

test('REQ-15 without a known app a code waits and an empty landing is untouched', () => {
  const h = hosted({ pkce: true, config: { appId: '' } });
  h.land(LANDING);
  expect(h.sdk.completeFederatedLanding()).toBe(false);
  expect(h.url().href).toBe(LANDING);
  h.land(PAGE + '?keep=1#tab=settings');
  expect(h.sdk.completeFederatedLanding()).toBe(false);
  expect(h.url().href).toBe(PAGE + '?keep=1#tab=settings');
  expect(h.requests).toEqual([]);
  expect(h.events.filter((e) => e.event === PassflowEvent.Error)).toEqual([]);
});

test.each([{}, { redirect_url: PAGE }])('REQ-15 an exchange that ends in %j reports one failure', async (answer) => {
  const h = hosted({ pkce: true });
  await prepareLanding(h);
  h.reply(PATH.exchange, answer);
  h.land(LANDING);
  expect(h.sdk.completeFederatedLanding()).toBe(true);
  await until(() => h.wire(PATH.exchange).length === 1);
  await vi.advanceTimersByTimeAsync(0);
  expect(h.paths()).toEqual([PATH.exchange]);
  expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
  expect(h.events.filter((e) => e.event === PassflowEvent.Error)).toEqual([
    expect.objectContaining({ payload: expect.objectContaining({ operation: 'federated.redirect' }) }),
  ]);
});
