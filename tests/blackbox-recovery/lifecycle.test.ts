import { expect, test, vi } from 'vitest';
import { PassflowError } from '../../lib';
import {
  arrangePendingSignIn,
  begin,
  ceremony,
  emailProof,
  ended,
  expectEnded,
  expectNoAuthEvents,
  expectNoSecrets,
  expectOneError,
  factor,
  factorProof,
  finish,
  network,
  ok,
  passkeyData,
  password,
  path,
  RP,
  refusal,
  rejected,
  sentCode,
  sessions,
  setup,
  tokens,
  type World,
  world,
} from './fixture';

async function needsSecondProof(h: World) {
  h.reply(path.verify, ok({ ...factor, recovery_session: sessions.first }));
  await expect(h.sdk.recovery.verify(emailProof)).resolves.toEqual(factor);
}

test.each([
  { method: 'sms_otp', sentTo: '+61*****12' },
  { method: 'email_otp', sentTo: 'p***@example.com' },
] as const)('replaces the bearer after an $method proof without touching the signed-in user', async ({ method, sentTo }) => {
  const h = world();
  const initial = tokens();
  h.sdk.setTokens(initial);
  expect(h.sdk.isAuthenticated()).toBe(true);
  const sessionKeys = h.platformWrites
    .filter(({ value }) =>
      [initial.access_token, initial.refresh_token, initial.id_token].some((token) => value.includes(token)),
    )
    .map(({ key }) => key);
  const readStoredSession = () => sessionKeys.map((key) => localStorage.getItem(key));
  const before = readStoredSession();
  expect(before.join('')).toContain(initial.refresh_token);
  h.events.length = 0;
  await needsSecondProof(h);
  const sent = { ...sentCode, sent_to: sentTo };
  h.reply(path.send, ok(sent));

  await expect(h.sdk.recovery.sendSecondFactor(method)).resolves.toEqual(sent);
  h.post(path.send, { method }, sessions.first);

  const proof = { method, code: '813902', challenge_id: sent.challenge_id };
  h.reply(path.prove, ok({ ...setup, recovery_session: sessions.second }));
  await expect(h.sdk.recovery.verifySecondFactor(proof)).resolves.toEqual(setup);
  h.post(path.prove, proof, sessions.first);

  h.reply(path.password, ok(finish('password')));
  await expect(h.sdk.recovery.setPassword(password)).resolves.toEqual(finish('password'));
  h.post(path.password, { password }, sessions.second);
  await expectEnded(h);

  expect(h.sdk.isAuthenticated()).toBe(true);
  expect(h.sdk.getCachedTokens()).toMatchObject(initial);
  expect(readStoredSession()).toEqual(before);
  expect(h.wire(path.refresh)).toEqual([]);
  expect(h.wire(path.me)).toEqual([]);
  expectNoAuthEvents(h);
});

test('keeps the first and replacement credentials in the original instance only', async () => {
  const localWrites = vi.spyOn(localStorage, 'setItem');
  const sessionWrites = vi.spyOn(Storage.prototype, 'setItem');
  const cookieWrites = vi.spyOn(Document.prototype, 'cookie', 'set');
  const h = world();
  await needsSecondProof(h);
  h.reply(path.prove, ok({ ...setup, recovery_session: sessions.second }));
  await expect(h.sdk.recovery.verifySecondFactor(factorProof)).resolves.toEqual(setup);
  h.post(path.prove, factorProof, sessions.first);

  const other = h.open();
  await expectEnded(h, () => other.sdk.recovery.sendSecondFactor('sms_otp'));

  h.reply(path.password, ok(finish('password')));
  await expect(h.sdk.recovery.setPassword(password)).resolves.toEqual(finish('password'));
  h.post(path.password, { password }, sessions.second);

  expectNoSecrets(
    [
      localWrites.mock.calls,
      sessionWrites.mock.calls,
      cookieWrites.mock.calls,
      h.platformWrites,
      document.cookie,
      Object.entries(sessionStorage),
      h.events,
      other.events,
    ],
    [sessions.first, sessions.second, emailProof.code, factorProof.code],
  );
});

test.each(['fresh instance', 'cancellation', 'first proof sends to admin', 'second proof sends to admin'] as const)(
  'rejects locally after %s without sending another request',
  async (cause) => {
    const h = world();
    switch (cause) {
      case 'fresh instance':
        break;
      case 'cancellation': {
        await begin(h);
        const count = h.requests.length;
        h.sdk.recovery.cancel();
        expect(h.requests).toHaveLength(count);
        break;
      }
      case 'first proof sends to admin':
        h.reply(path.verify, ok({ next: 'admin' }));
        await expect(h.sdk.recovery.verify(emailProof)).resolves.toEqual({ next: 'admin' });
        break;
      case 'second proof sends to admin':
        await needsSecondProof(h);
        h.reply(path.prove, ok({ next: 'admin' }));
        await expect(h.sdk.recovery.verifySecondFactor(factorProof)).resolves.toEqual({ next: 'admin' });
        break;
    }
    h.events.length = 0;

    await expectEnded(h);

    expectOneError(h, 'recovery.second-factor.send');
  },
);

test.each([
  { operation: 'recovery.second-factor.verify', invoke: (h: World) => h.sdk.recovery.verifySecondFactor(factorProof) },
  { operation: 'recovery.passkey.add', invoke: (h: World) => h.sdk.recovery.addPasskey() },
  { operation: 'recovery.password.set', invoke: (h: World) => h.sdk.recovery.setPassword(password) },
] as const)('$operation rejects locally when there is no recovery bearer', async ({ operation, invoke }) => {
  const h = world();

  await expectEnded(h, () => invoke(h));

  expectOneError(h, operation);
});

test('uses the recovery just before its deadline in seconds and not after it', async () => {
  const h = world();
  await needsSecondProof(h);
  h.reply(path.send, ok(sentCode));

  await vi.advanceTimersByTimeAsync(factor.expires_in * 1000 - 1);
  await expect(h.sdk.recovery.sendSecondFactor('sms_otp')).resolves.toEqual(sentCode);
  h.post(path.send, { method: 'sms_otp' }, sessions.first);

  await vi.advanceTimersByTimeAsync(2);
  await expectEnded(h);
});

test('forgets a session the server says has ended', async () => {
  const h = world();
  await needsSecondProof(h);
  h.reply(path.send, refusal(401, ended));

  const error = await rejected(h.sdk.recovery.sendSecondFactor('sms_otp'));
  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id: ended, status: 401 });
  h.post(path.send, { method: 'sms_otp' }, sessions.first);
  expectOneError(h, 'recovery.second-factor.send', ended);

  await expectEnded(h);
  expect(h.wire(path.send)).toHaveLength(1);
});

test('accepts another second proof after the server refuses a wrong code', async () => {
  const h = world();
  await needsSecondProof(h);
  const wrong = { method: 'totp', code: '470038' } as const;
  const id = 'error.recovery.proof.invalid';
  h.reply(path.prove, refusal(401, id));

  const error = await rejected(h.sdk.recovery.verifySecondFactor(wrong));
  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id, status: 401 });
  h.post(path.prove, wrong, sessions.first);
  expectOneError(h, 'recovery.second-factor.verify', id);
  expectNoSecrets([error, h.events], [wrong.code, sessions.first]);

  h.reply(path.prove, ok({ ...setup, recovery_session: sessions.second }));
  await expect(h.sdk.recovery.verifySecondFactor(factorProof)).resolves.toEqual(setup);
  h.post(path.prove, factorProof, sessions.first);
  expect(h.wire(path.prove)).toHaveLength(2);
});

test('finishes a passkey using the server options unchanged and clears the older sign-in step', async () => {
  const received: unknown[] = [];
  const h = world({
    register: async (options) => {
      received.push(options);
      return passkeyData;
    },
  });
  await arrangePendingSignIn(h);
  await begin(h);
  h.reply(path.passkeyStart, ok(structuredClone(ceremony)));
  h.reply(path.passkeyComplete, ok(finish('passkey')));

  await expect(h.sdk.recovery.addPasskey({ relyingPartyId: 'selected.example' })).resolves.toEqual(finish('passkey'));

  expect(received).toEqual([ceremony.publicKey]);
  h.post(path.passkeyStart, { relying_party_id: 'selected.example' }, sessions.first);
  h.post(path.passkeyComplete, { challenge_id: ceremony.challenge_id, passkey_data: passkeyData }, sessions.first);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
  expect(h.sdk.getCachedTokens()?.access_token).toBeUndefined();
  expectNoAuthEvents(h);
  await expectEnded(h);
});

test('a closed passkey prompt keeps both the recovery and the pending sign-in', async () => {
  const h = world({
    register: async () => {
      throw new DOMException('The person closed the prompt', 'NotAllowedError');
    },
  });
  await arrangePendingSignIn(h);
  await begin(h);
  h.reply(path.passkeyStart, ok(ceremony));

  await expect(h.sdk.recovery.addPasskey()).rejects.toBeDefined();
  h.post(path.passkeyStart, { relying_party_id: RP }, sessions.first);
  expect(h.wire(path.passkeyStart)).toHaveLength(1);
  expect(h.wire(path.passkeyComplete)).toEqual([]);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  expectNoAuthEvents(h);

  h.reply(path.password, ok(finish('password')));
  await expect(h.sdk.recovery.setPassword(password)).resolves.toEqual(finish('password'));
  h.post(path.password, { password }, sessions.first);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(false);
  expectNoAuthEvents(h);
});

test.each([
  { status: 400, id: 'error.recovery.passkey_not_verified', ended: false },
  { status: 500, id: 'error.recovery.incomplete', ended: true },
])('applies the recovery-session rule for a finish refused with $id', async ({ status, id, ended: isEnded }) => {
  const h = world();
  await arrangePendingSignIn(h);
  await begin(h);
  h.reply(path.passkeyStart, ok(ceremony));
  h.reply(path.passkeyComplete, refusal(status, id));

  const error = await rejected(h.sdk.recovery.addPasskey());
  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ status, id });
  expectOneError(h, 'recovery.passkey.add', id);
  expect(h.sdk.isTwoFactorVerificationRequired()).toBe(true);
  expectNoAuthEvents(h);

  if (isEnded) {
    await expectEnded(h);
  } else {
    h.reply(path.passkeyComplete, ok(finish('passkey')));
    await expect(h.sdk.recovery.addPasskey()).resolves.toEqual(finish('passkey'));
    h.post(path.passkeyComplete, { challenge_id: ceremony.challenge_id, passkey_data: passkeyData }, sessions.first);
  }
});

test('reuses the same recovery bearer when the person retries after a network failure', async () => {
  const h = world();
  await begin(h);
  h.reply(path.password, network);

  await expect(h.sdk.recovery.setPassword(password)).rejects.toBeDefined();
  h.post(path.password, { password }, sessions.first);
  expect(h.wire(path.password)).toHaveLength(1);

  h.reply(path.password, ok(finish('password')));
  await expect(h.sdk.recovery.setPassword(password)).resolves.toEqual(finish('password'));
  h.post(path.password, { password }, sessions.first);
  expect(h.wire(path.password)).toHaveLength(2);
});
