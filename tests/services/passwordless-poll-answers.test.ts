/**
 * What a magic-link wait does with an approved row that owes a second factor, or that ends an OIDC
 * parent with a form to post.
 */
import { expect, test, vi } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import { body, CODE, harness, noSession, OTP, PATH, PW_SLOT, proves, TFA } from '../helpers/pkce-harness';

test("the code a second factor answers with is exchanged with the wait's verifier", async () => {
  const h = harness();
  await h.start();
  const { code_challenge } = body(h.wire(PATH.start)[0]!);
  h.reply(PATH.status, TFA);
  await expect(h.sdk.waitForPasswordlessSignIn('challenge-a')).resolves.toEqual({ status: 'second-factor-required' });
  h.reply('/auth/2fa/verify', { success: true, code: CODE });

  await expect(h.sdk.verifyTwoFactor(OTP)).resolves.toMatchObject({ success: true });

  expect(h.wire(PATH.exchange)).toHaveLength(1);
  await proves(h, code_challenge);
  expect(h.of(PassflowEvent.SignIn)).toHaveLength(1);
  expect(h.sdk.isAuthenticated()).toBe(true);
});

test('a form_post answer ends the wait with the form', async () => {
  const h = harness();
  await h.start();
  const form_post = { action: 'https://rp.example/callback', fields: { code: 'parent-code', state: 'rp-state' } };
  h.reply(PATH.status, { form_post });
  const outcome: unknown[] = [];
  const abort = new AbortController();
  const wait = h.sdk.waitForPasswordlessSignIn('challenge-a', { signal: abort.signal }).then(
    (result) => outcome.push(result),
    () => undefined,
  );
  await vi.advanceTimersByTimeAsync(0);
  abort.abort();
  await wait;

  expect(outcome).toEqual([{ status: 'signed-in', tokens: { form_post } }]);
  expect(h.wire(PATH.status)).toHaveLength(1);
  expect(h.wire(PATH.exchange)).toEqual([]);
  expect(sessionStorage.getItem(PW_SLOT)).toBeNull();
  noSession(h);
});
