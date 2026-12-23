import { expect, test } from 'vitest';
import { PassflowEvent } from '../../lib';
import { CODE, PATH, PW_SLOT, startPayload, TFA } from '../helpers/pkce-harness';
import { CREDENTIALS, hosted, LOGIN } from './harness';
import { CODE_STEP, EMAIL_OTP, FORM_POST, NEXT, RESET, reset, VALIDATE } from './sign-in-paths';

test.each([
  ['parent redirect', { redirect_url: NEXT }],
  ['parent form post', { form_post: FORM_POST }],
  ['second factor', TFA],
  ['e-mail code', CODE_STEP],
] as const)('REQ-6 passes through %s without completing sign-in', async (_name, answer) => {
  const h = hosted({ pkce: true });
  h.reply(LOGIN, answer);
  const parent = 'redirect_url' in answer || 'form_post' in answer;
  const payload = { ...CREDENTIALS, ...(parent ? { parent_challenge_id: 'parent-1' } : {}) };
  await expect(h.sdk.signIn(payload)).resolves.toMatchObject(answer);
  expect(h.paths()).toEqual([LOGIN]);
  expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
});

test('REQ-6 passwordless start returns a continuation without completing sign-in', async () => {
  const h = hosted({ pkce: true });
  await expect(h.sdk.passwordlessSignIn(startPayload())).resolves.toMatchObject({ challenge_id: 'challenge-a' });
  expect(sessionStorage.getItem(PW_SLOT)).not.toBeNull();
  expect(h.paths()).toEqual([PATH.start]);
  expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
});

test.each([{ form_post: FORM_POST }, { redirect_url: NEXT }])(
  'REQ-6 a passwordless parent poll passes through %j',
  async (answer) => {
    const h = hosted({ pkce: true });
    const step = await h.sdk.passwordlessSignIn(startPayload());
    h.reply(PATH.status, answer);
    await expect(h.sdk.waitForPasswordlessSignIn(step.challenge_id)).resolves.toMatchObject({
      status: 'signed-in',
      tokens: answer,
    });
    expect(h.paths()).toEqual([PATH.start, PATH.status]);
    expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
  },
);

test.each([
  ['e-mailed code', VALIDATE],
  ['password reset', RESET],
])('REQ-6 a factor owed after the exchange of the %s names no absent redirect', async (_name, path) => {
  const h = hosted({ pkce: true });
  h.reply(LOGIN, CODE_STEP);
  h.reply(path, { code: CODE });
  h.reply(PATH.exchange, TFA);
  if (path === VALIDATE) await h.sdk.signIn(CREDENTIALS);
  const result = path === VALIDATE ? await h.sdk.verifyEmailCode(EMAIL_OTP) : await reset(h);
  expect(result).toMatchObject(TFA);
  expect(result).not.toHaveProperty('redirect_url');
});
