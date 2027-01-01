// @vitest-environment jsdom
/** Account recovery on the hosted login page: no recovery call, and no changed password, touches the hosted session. */
import { expect, test, vi } from 'vitest';
import { ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID, PassflowError, PassflowEvent } from '../../lib';
import { TFA } from '../helpers/pkce-harness';
import { CREDENTIALS, expectNoSecrets, failure, hosted, INFO, LOGIN, recordWrites } from './harness';
import { NEXT, PAGE, RESET, reset } from './sign-in-paths';

const SESSION = '2hosted.recovery-s3cr3t';
const PASSWORD = 'a-new-recovered-password';
const CODE = '12345678';

function setup(pkce = false, url?: string) {
  const h = hosted({ pkce, url });
  h.reply('/auth/recovery/start', { recovery_id: '2abc', expires_in: 600, code_length: 8 });
  h.reply('/auth/recovery/admin-request', { result: 'ok' });
  h.reply('/auth/recovery/verify', { recovery_session: SESSION, next: 'set_up', expires_in: 600, set_up: ['password'] });
  h.reply('/auth/recovery/second-factor/send', { challenge_id: 'ch', expires_in: 300, code_length: 6, sent_to: 'a**' });
  h.reply('/auth/recovery/second-factor/verify', {
    recovery_session: SESSION,
    next: 'set_up',
    expires_in: 600,
    set_up: ['passkey'],
  });
  h.reply('/auth/recovery/passkey/start', { challenge_id: 'pk', publicKey: { challenge: 'ch' } });
  h.reply('/auth/recovery/passkey/complete', { status: 'recovered', set_up: 'passkey', removed: [] });
  h.reply('/auth/recovery/password', { status: 'recovered', set_up: 'password', removed: [] });
  return h;
}

const calls: Array<{ name: string; path: string; run(h: ReturnType<typeof setup>): Promise<unknown> }> = [
  { name: 'start', path: 'start', run: (h) => h.sdk.recovery.start({ username: 'ann' }) },
  { name: 'requestAdmin', path: 'admin-request', run: (h) => h.sdk.recovery.requestAdmin({ username: 'ann' }) },
  {
    name: 'verify',
    path: 'verify',
    run: (h) => h.sdk.recovery.verify({ method: 'email_code', recovery_id: '2abc', code: CODE }),
  },
  { name: 'sendSecondFactor', path: 'second-factor/send', run: (h) => h.sdk.recovery.sendSecondFactor('email_otp') },
  {
    name: 'verifySecondFactor',
    path: 'second-factor/verify',
    run: (h) => h.sdk.recovery.verifySecondFactor({ method: 'totp', code: CODE }),
  },
  { name: 'addPasskey', path: 'passkey/start', run: (h) => h.sdk.recovery.addPasskey() },
  { name: 'addPasskey (complete)', path: 'passkey/complete', run: (h) => h.sdk.recovery.addPasskey() },
  { name: 'setPassword', path: 'password', run: (h) => h.sdk.recovery.setPassword(PASSWORD) },
];

test.each(calls.flatMap((call) => [200, 400, 401, 429, 500].map((status) => ({ ...call, status }))))(
  '$name answered $status leaves the hosted session as it was',
  async ({ path, run, status }) => {
    const h = setup();
    const before = await h.session.refresh();
    const writes = recordWrites(h);
    if (/second-factor|passkey|password/.test(path)) {
      await h.sdk.recovery.verify({ method: 'email_code', recovery_id: '2abc', code: CODE });
    }
    h.events.length = 0;
    if (status !== 200) h.reply('/auth/recovery/' + path, failure(status, 'error.recovery.proof.invalid'));

    const result: unknown = await run(h).catch((error: unknown) => error);

    expect(result instanceof PassflowError).toBe(status !== 200);
    expect(h.session.state).toEqual(before);
    expect(h.sdk.isAuthenticated()).toBe(true);
    expect(h.wire(INFO)).toHaveLength(1);
    expect(h.events.map(({ event }) => event)).toEqual(status === 200 ? [] : [PassflowEvent.Error]);
    expectNoSecrets(writes(), [SESSION, PASSWORD, CODE]);
  },
);

test.each([false, true])('a changed password signs nobody in on the hosted page (PKCE: %s)', async (pkce) => {
  const h = setup(pkce);
  const answer = { status: 'password_changed', redirect_url: NEXT };
  h.reply(RESET, answer);

  expect(await reset(h)).toEqual(answer);

  expect(h.wire(INFO)).toEqual([]);
  expect(h.session.state).toEqual({ status: 'loading' });
  expect(h.events.map(({ event }) => event)).toEqual([PassflowEvent.SignInStart]);
});

test('a changed password clears the pending second factor of every instance on the hosted page', async () => {
  const h = setup();
  h.reply(LOGIN, TFA);
  await h.sdk.signIn(CREDENTIALS);
  const { sdk: other } = h.client();
  expect(other.twoFactor.isVerificationRequired()).toBe(true);
  h.reply(RESET, { status: 'password_changed' });

  await reset(h);

  expect(h.sdk.twoFactor.isVerificationRequired()).toBe(false);
  expect(other.twoFactor.isVerificationRequired()).toBe(false);
});

test('a refused reset link leaves the hosted session as it was', async () => {
  const h = setup();
  const before = await h.session.refresh();
  h.reply(RESET, failure(401, 'error.api.request.token.invalid'));

  await expect(reset(h)).rejects.toBeInstanceOf(PassflowError);

  expect(h.session.state).toEqual(before);
});

const ADDRESS = PAGE + '?login_request=req-1&state=s-1';

/** The hosted session is signed in, a second sign-in waits for its second factor, and a recovery can finish. */
async function openPending() {
  const h = setup(false, ADDRESS);
  await h.session.refresh();
  h.reply(LOGIN, TFA);
  await h.sdk.signIn(CREDENTIALS);
  await h.sdk.recovery.verify({ method: 'email_code', recovery_id: '2abc', code: CODE });
  await h.sdk.recovery.verifySecondFactor({ method: 'totp', code: '123456' });
  const { sdk: other } = h.client();
  const pending = () => [h.sdk, other].map((sdk) => sdk.twoFactor.isVerificationRequired());
  expect(pending()).toEqual([true, true]);
  const before = { state: h.session.state, address: h.url().href, reads: h.wire(INFO).length };
  expect(before.state).toMatchObject({ status: 'signed-in' });
  expect(before.address).toBe(ADDRESS);
  h.events.length = 0;
  const expectUntouched = () => {
    expect({ state: h.session.state, address: h.url().href, reads: h.wire(INFO).length }).toEqual(before);
    expect(h.sdk.isAuthenticated()).toBe(true);
  };
  return { h, pending, expectUntouched };
}

const finishes = calls.filter(({ path }) => path === 'password' || path === 'passkey/complete');

test.each(finishes)('$name drops the pending second factor on the hosted page, and nothing else', async ({ run }) => {
  const { h, pending, expectUntouched } = await openPending();

  await run(h);

  expect(pending()).toEqual([false, false]);
  expectUntouched();
  expect(h.events).toEqual([]);
});

test.each(
  [
    { status: 400, id: 'error.qa.refused' },
    { status: 500, id: ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID },
  ].flatMap((refusal) => finishes.map((call) => ({ ...refusal, ...call }))),
)('$name refused with $status $id keeps the pending second factor on the hosted page', async ({ path, run, status, id }) => {
  const { h, pending, expectUntouched } = await openPending();
  h.reply('/auth/recovery/' + path, failure(status, id));

  await expect(run(h)).rejects.toMatchObject({ id, status });

  expect(pending()).toEqual([true, true]);
  expectUntouched();
});

test('a closed passkey prompt keeps the pending second factor on the hosted page', async () => {
  const { h, pending, expectUntouched } = await openPending();
  const closed = new DOMException('The operation was not allowed.', 'NotAllowedError');
  vi.spyOn(h.sdk['platform'].passkeys!, 'startRegistration').mockRejectedValueOnce(closed);

  await expect(h.sdk.recovery.addPasskey()).rejects.toBe(closed);

  expect(pending()).toEqual([true, true]);
  expectUntouched();
});
