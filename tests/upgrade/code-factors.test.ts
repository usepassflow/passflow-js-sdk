// @vitest-environment node
import { describe, expect, test, vi } from 'vitest';
import type { UpgradeCodeSent, UpgradePromptRequest, UpgradePromptResult } from '../../lib/upgrade/controller';
import { UpgradeController } from '../../lib/upgrade/controller';
import { UpgradeErrorIds, UpgradeTransportError } from '../../lib/upgrade/errors';
import { emailOtpFactor, smsOtpFactor, type UpgradeAssertion } from '../../lib/upgrade/factors';
import { createMockPlatform } from '../helpers/mock-platform';
import { challenge } from './pass2-fixtures';

const deferred = <T>() => {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
};

const wrongCode = () =>
  new UpgradeTransportError({ kind: 'wrong_code', errorId: UpgradeErrorIds.twoFactorCodeInvalid, status: 401 });
const spent = () =>
  new UpgradeTransportError({ kind: 'challenge_spent', errorId: UpgradeErrorIds.challengeInvalid, status: 401 });

/**
 * A server double for the two rounds: every prepare sends a new code under a new
 * challenge id, and each commit answers with the next scripted outcome.
 */
function fixture(commitOutcomes: (Error | undefined)[] = [], prepareFailures: (Error | undefined)[] = []) {
  const requests: UpgradePromptRequest[] = [];
  const answers: ReturnType<typeof deferred<UpgradePromptResult>>[] = [];
  const sent: UpgradeCodeSent[][] = [];
  const prepares: string[] = [];
  const commits: { factor: string; assertion: UpgradeAssertion }[] = [];

  const controller = new UpgradeController({
    platform: createMockPlatform(),
    prompt: (request) => {
      const index = requests.length;
      sent[index] = [];
      request.onCodeSent = (codeSent) => sent[index]!.push(codeSent);
      requests.push(request);
      const answer = deferred<UpgradePromptResult>();
      answers.push(answer);
      return answer.promise;
    },
    factors: [emailOtpFactor, smsOtpFactor],
    transport: {
      prepare: async (method) => {
        prepares.push(method);
        const failure = prepareFailures.shift();
        if (failure) throw failure;
        return {
          challengeId: `challenge-${prepares.length}`,
          method,
          expiresAt: '2099-01-01T00:00:00Z',
          codeSentTo: method === 'email_otp' ? 'j***@e***.com' : '+1 ***-***-1234',
        };
      },
      commit: async (factor, assertion) => {
        commits.push({ factor, assertion });
        const outcome = commitOutcomes.shift();
        if (outcome) throw outcome;
      },
    },
    readObtainedBar: () => ({ level: 2, acrValues: '2' }),
  });

  const elevate = () =>
    controller.elevate(
      { ...challenge(2), status: 403, availableFactors: ['email_otp', 'sms_otp'] },
      { kind: 'request', url: 'https://app.example/a', method: 'GET' },
    );
  const submit = (index: number, factor: 'email_otp' | 'sms_otp', code = '123456') =>
    answers[index]!.resolve({ type: 'submit', factor, code });

  return { controller, requests, sent, prepares, commits, elevate, submit };
}

describe('emailed and texted codes at step-up', () => {
  test('picking a code factor sends one code at once, and the submit commits that challenge', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));
    expect(f.prepares).toEqual([]);

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    expect(f.prepares).toEqual(['email_otp']);
    expect(f.sent[0]![0]).toEqual({ factor: 'email_otp', codeSentTo: 'j***@e***.com', expiresAt: '2099-01-01T00:00:00Z' });

    f.submit(0, 'email_otp');
    await pending;

    expect(f.prepares).toEqual(['email_otp']);
    expect(f.commits).toEqual([{ factor: 'email_otp', assertion: { challenge_id: 'challenge-1', code: '123456' } }]);
  });

  test('picking the same factor again on the open prompt sends no second code', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('sms_otp');
    f.requests[0]!.onFactorSelected('sms_otp');
    f.submit(0, 'sms_otp');
    await pending;

    expect(f.prepares).toEqual(['sms_otp']);
  });

  test('a wrong code re-prompts on the same challenge and sends no new code', async () => {
    const f = fixture([wrongCode()]);
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    f.submit(0, 'email_otp', '000000');
    await vi.waitFor(() => expect(f.requests).toHaveLength(2));

    expect(f.requests[1]!.previousError).toBeInstanceOf(UpgradeTransportError);
    expect(f.requests[1]!.codeSent).toEqual({
      factor: 'email_otp',
      codeSentTo: 'j***@e***.com',
      expiresAt: '2099-01-01T00:00:00Z',
    });

    f.requests[1]!.onFactorSelected('email_otp');
    f.submit(1, 'email_otp', '123456');
    await pending;

    expect(f.prepares).toEqual(['email_otp']);
    expect(f.commits.map((c) => c.assertion)).toEqual([
      { challenge_id: 'challenge-1', code: '000000' },
      { challenge_id: 'challenge-1', code: '123456' },
    ]);
  });

  test('resend sends a new code, and the submit commits the new challenge', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    const resent = await f.requests[0]!.resend('email_otp');

    expect(resent).toEqual({ factor: 'email_otp', codeSentTo: 'j***@e***.com', expiresAt: '2099-01-01T00:00:00Z' });
    expect(f.sent[0]).toHaveLength(2);

    f.submit(0, 'email_otp');
    await pending;

    expect(f.prepares).toEqual(['email_otp', 'email_otp']);
    expect(f.commits.map((c) => c.assertion)).toEqual([{ challenge_id: 'challenge-2', code: '123456' }]);
  });

  test('a spent challenge sends one new code before the re-prompt', async () => {
    const f = fixture([spent()]);
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('sms_otp');
    f.submit(0, 'sms_otp');
    await vi.waitFor(() => expect(f.requests).toHaveLength(2));

    expect(f.prepares).toEqual(['sms_otp', 'sms_otp']);
    expect(f.requests[1]!.codeSent?.factor).toBe('sms_otp');

    f.requests[1]!.onFactorSelected('sms_otp');
    f.submit(1, 'sms_otp');
    await pending;

    expect(f.prepares).toEqual(['sms_otp', 'sms_otp']);
    expect(f.commits.map((c) => c.assertion.challenge_id)).toEqual(['challenge-1', 'challenge-2']);
  });

  test('switching to the other code factor sends its code instead', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    f.requests[0]!.onFactorSelected('sms_otp');
    f.submit(0, 'sms_otp');
    await pending;

    expect(f.prepares).toEqual(['email_otp', 'sms_otp']);
    expect(f.commits).toEqual([{ factor: 'sms_otp', assertion: { challenge_id: 'challenge-2', code: '123456' } }]);
  });

  test('a refused resend keeps the code the user already has', async () => {
    const f = fixture([], [undefined, new UpgradeTransportError({ kind: 'rate_limited', status: 429 })]);
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    await expect(f.requests[0]!.resend('email_otp')).rejects.toMatchObject({ kind: 'rate_limited' });

    f.submit(0, 'email_otp');
    await pending;

    expect(f.prepares).toEqual(['email_otp', 'email_otp']);
    expect(f.commits.map((c) => c.assertion)).toEqual([{ challenge_id: 'challenge-1', code: '123456' }]);
  });

  test('a send refused at selection is reported on the submit without a second send', async () => {
    const notRegistered = new UpgradeTransportError({
      kind: 'not_registered',
      errorId: UpgradeErrorIds.methodNotRegistered,
      status: 400,
    });
    const f = fixture([], [notRegistered]);
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await Promise.resolve();
    f.submit(0, 'email_otp');
    await vi.waitFor(() => expect(f.requests).toHaveLength(2));

    expect(f.prepares).toEqual(['email_otp']);
    expect(f.requests[1]!.previousError).toBe(notRegistered);
    expect(f.requests[1]!.factors.map((factor) => factor.type)).toEqual(['sms_otp']);

    f.requests[1]!.onFactorSelected('sms_otp');
    f.submit(1, 'sms_otp');
    await pending;
    expect(f.commits.map((c) => c.factor)).toEqual(['sms_otp']);
  });

  test('a spent challenge on the last attempt sends no new code', async () => {
    const f = fixture([wrongCode(), wrongCode(), wrongCode(), spent()]);
    const pending = f.elevate().catch((e: unknown) => e);
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    for (let i = 0; i < 4; i++) {
      await vi.waitFor(() => expect(f.requests).toHaveLength(i + 1));
      f.requests[i]!.onFactorSelected('sms_otp');
      f.submit(i, 'sms_otp', '000000');
    }

    expect(await pending).toMatchObject({ kind: 'attempts_exhausted' });
    expect(f.prepares).toEqual(['sms_otp']);
  });

  test('a prompt that ignores the new fields still finishes: the first submit sends the code, the next one uses it', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.submit(0, 'email_otp', '');
    await vi.waitFor(() => expect(f.requests).toHaveLength(2));
    expect(f.prepares).toEqual(['email_otp']);
    expect(f.commits).toEqual([]);

    f.submit(1, 'email_otp', '123456');
    await pending;

    expect(f.prepares).toEqual(['email_otp']);
    expect(f.commits.map((c) => c.assertion)).toEqual([{ challenge_id: 'challenge-1', code: '123456' }]);
  });
});
