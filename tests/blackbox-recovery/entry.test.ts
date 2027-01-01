import { expect, test } from 'vitest';
import { type AccountRecoveryIdentifier, type AccountRecoveryProof, type AppSettingsRecovery, PassflowError } from '../../lib';
import { emailProof, factor, ok, path, refusal, rejected, sessions, setup, started, world } from './fixture';

const identifiers: { name: string; who: AccountRecoveryIdentifier }[] = [
  { name: 'email', who: { email: 'person@example.com' } },
  { name: 'phone', who: { phone: '+61412345678' } },
  { name: 'username', who: { username: 'fixtureperson' } },
];

test.each(identifiers)('sends only the $name and the required anti-bot header on both entry routes', async ({ who }) => {
  const h = world({
    settings: { bot_mode: 'human_only', anti_bot: { provider: 'turnstile', site_key: 'fixture-widget' } },
  });
  const antiBot = { start: 'fixture-check-start', admin: 'fixture-check-admin' };
  h.sdk.setAntiBotTokenProvider(async ({ operation }) =>
    operation === 'recovery.start' ? antiBot.start : operation === 'recovery.request-admin' ? antiBot.admin : '',
  );
  h.reply(path.start, ok(started));
  h.reply(path.admin, ok({ result: 'ok' }));

  await expect(h.sdk.recovery.start(who)).resolves.toEqual(started);
  await expect(h.sdk.recovery.requestAdmin(who)).resolves.toEqual({ result: 'ok' });

  expect(h.post(path.start, who).headers.get('x-passflow-anti-bot')).toBe(antiBot.start);
  expect(h.post(path.admin, who).headers.get('x-passflow-anti-bot')).toBe(antiBot.admin);
  expect(h.wire(path.start)).toHaveLength(1);
  expect(h.wire(path.admin)).toHaveLength(1);
});

test.each([
  { name: 'no identifier', input: {} },
  { name: 'two identifiers', input: { email: 'person@example.com', username: 'fixture-person' } },
])('forwards a body with $name on both entry routes and reports the server 400', async ({ input }) => {
  const h = world();
  // Simulate an untyped caller. The server, not the SDK, validates the body.
  const who = input as unknown as AccountRecoveryIdentifier;
  const id = 'error.fixture.invalid_identifier';
  h.reply(path.start, refusal(400, id));
  h.reply(path.admin, refusal(400, id));

  const startError = await rejected(h.sdk.recovery.start(who));
  const adminError = await rejected(h.sdk.recovery.requestAdmin(who));

  for (const error of [startError, adminError]) {
    expect(error).toBeInstanceOf(PassflowError);
    expect(error).toMatchObject({ id, status: 400 });
  }
  h.post(path.start, input);
  h.post(path.admin, input);
  expect(h.wire(path.start)).toHaveLength(1);
  expect(h.wire(path.admin)).toHaveLength(1);
});

const proofs: { proof: AccountRecoveryProof; step: { next: string }; recoverySession?: string }[] = [
  { proof: emailProof, step: factor, recoverySession: sessions.first },
  {
    proof: { method: 'recovery_code', email: 'person@example.com', code: 'ab cd ef gh' },
    step: setup,
    recoverySession: sessions.second,
  },
  { proof: { method: 'admin_token', user_id: 'fixture-person', code: 'jk lm np qr' }, step: { next: 'admin' } },
];

test.each(proofs)(
  'sends $proof.method and returns $step.next without a recovery credential',
  async ({ proof, step, recoverySession }) => {
    const h = world();
    h.reply(path.verify, ok(recoverySession ? { ...step, recovery_session: recoverySession } : step));

    await expect(h.sdk.recovery.verify(proof)).resolves.toEqual(step);

    expect(h.wire(path.verify)).toHaveLength(1);
    const { code, ...fields } = proof;
    if (proof.method === 'email_code') {
      h.post(path.verify, proof);
    } else {
      const request = h.post(path.verify, { ...fields, code: expect.any(String) });
      const sentProof = request.body as { code: string };
      const normalize = (value: string) => value.replace(/\s/g, '').toUpperCase();
      expect(normalize(sentProof.code)).toBe(normalize(code));
    }
  },
);

const offered: AppSettingsRecovery = { methods: ['email_code', 'recovery_code', 'admin_request'] };

test.each([
  { name: 'offers recovery', recovery: offered },
  { name: 'does not offer recovery', recovery: undefined },
])('reports the recovery methods when an app $name', async ({ recovery }) => {
  const h = world({ settings: recovery ? { recovery } : {} });

  const settings = await h.sdk.getAppSettings();

  expect(settings.recovery).toEqual(recovery);
  expect('recovery' in settings).toBe(recovery !== undefined);
  const [sent] = h.wire(path.settings);
  expect(sent?.method).toBe('GET');
});
