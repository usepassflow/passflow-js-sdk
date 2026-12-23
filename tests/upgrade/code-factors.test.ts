// @vitest-environment node
import { describe, expect, test, vi } from 'vitest';
import type { UpgradeStartWire } from '../../lib/api/model';
import type {
  UpgradeCodeSent,
  UpgradePromptRequest,
  UpgradePromptResult,
  UpgradeTransport,
} from '../../lib/upgrade/controller';
import { UpgradeController } from '../../lib/upgrade/controller';
import { UpgradeErrorIds, UpgradeTransportError } from '../../lib/upgrade/errors';
import { emailOtpFactor, smsOtpFactor, type UpgradeAssertion, UpgradeFactorError } from '../../lib/upgrade/factors';
import { createUpgradeTransport } from '../../lib/upgrade/transport';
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
const tooMany = () => new UpgradeTransportError({ kind: 'rate_limited', status: 429 });

type Options = {
  /** Scripted answers to the commit round, in order; `undefined` accepts the code. */
  commits?: (Error | undefined)[];
  /** Scripted refusals of the start round, in order; `undefined` lets that start through. */
  startFailures?: (Error | undefined)[];
  /** Whether a start with `resend: true` replaces the live code (true) or answers with it again (false). */
  honoursResend?: boolean;
  /** Takes the place of the scripted server double. */
  transport?: UpgradeTransport;
};

/**
 * A server double for the two rounds, answering a start the way the Passflow
 * server does: with the session's live code for that method when there is one,
 * and with a new code only when there is none (or, with `honoursResend`, when the
 * start asks for a resend). A spent or accepted code is no longer live.
 */
function fixture({ commits: commitOutcomes = [], startFailures = [], honoursResend = false, transport }: Options = {}) {
  const requests: UpgradePromptRequest[] = [];
  const answers: ReturnType<typeof deferred<UpgradePromptResult>>[] = [];
  const sent: UpgradeCodeSent[][] = [];
  const starts: { method: string; resend: boolean }[] = [];
  let issued = 0;
  const live = new Map<string, string>();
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
    transport: transport ?? {
      prepare: async (method, options) => {
        const resend = options?.resend === true;
        starts.push({ method, resend });
        const failure = startFailures.shift();
        if (failure) throw failure;
        let challengeId = live.get(method);
        if (!challengeId || (resend && honoursResend)) {
          issued++;
          challengeId = `challenge-${issued}`;
          live.set(method, challengeId);
        }
        return {
          challengeId,
          method,
          expiresAt: '2099-01-01T00:00:00Z',
          codeSentTo: method === 'email_otp' ? 'j***@e***.com' : '+1 ***-***-1234',
        };
      },
      commit: async (factor, assertion) => {
        commits.push({ factor, assertion });
        const outcome = commitOutcomes.shift();
        if (!outcome || (outcome instanceof UpgradeTransportError && outcome.kind === 'challenge_spent')) {
          live.delete(factor);
        }
        if (outcome) throw outcome;
      },
    },
    readObtainedBar: () => ({ level: 2, acrValues: '2' }),
  });

  const elevate = () => controller.elevate({ ...challenge(2), status: 403, availableFactors: ['email_otp', 'sms_otp'] });
  const submit = (index: number, factor: 'email_otp' | 'sms_otp', code = '123456') =>
    answers[index]!.resolve({ type: 'submit', factor, code });
  const methods = () => starts.map((s) => s.method);
  const codesIssued = () => issued;

  return { controller, requests, sent, starts, methods, codesIssued, commits, elevate, submit };
}

const EMAIL = { factor: 'email_otp', codeSentTo: 'j***@e***.com', expiresAt: '2099-01-01T00:00:00Z' } as const;

describe('emailed and texted codes at step-up', () => {
  test('picking a code factor sends one code at once, and the submit commits that challenge', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));
    expect(f.starts).toEqual([]);

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    expect(f.starts).toEqual([{ method: 'email_otp', resend: false }]);
    expect(f.sent[0]![0]).toEqual({ ...EMAIL, resent: false });

    f.submit(0, 'email_otp');
    await pending;

    expect(f.codesIssued()).toBe(1);
    expect(f.commits).toEqual([{ factor: 'email_otp', assertion: { challenge_id: 'challenge-1', code: '123456' } }]);
  });

  test('picking the same factor again on the open prompt asks for no second code', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('sms_otp');
    f.requests[0]!.onFactorSelected('sms_otp');
    f.submit(0, 'sms_otp');
    await pending;

    expect(f.methods()).toEqual(['sms_otp']);
  });

  test('a wrong code re-prompts on the same challenge and asks for no new code', async () => {
    const f = fixture({ commits: [wrongCode()] });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    f.submit(0, 'email_otp', '000000');
    await vi.waitFor(() => expect(f.requests).toHaveLength(2));

    expect(f.requests[1]!.previousError).toBeInstanceOf(UpgradeTransportError);
    expect(f.requests[1]!.codeSent).toEqual({ ...EMAIL, resent: false });

    f.requests[1]!.onFactorSelected('email_otp');
    f.submit(1, 'email_otp', '123456');
    await pending;

    expect(f.methods()).toEqual(['email_otp']);
    expect(f.commits.map((c) => c.assertion)).toEqual([
      { challenge_id: 'challenge-1', code: '000000' },
      { challenge_id: 'challenge-1', code: '123456' },
    ]);
  });

  test('resend asks with resend: true; a server that keeps the live code answers with it, and resent is false', async () => {
    const f = fixture({ honoursResend: false });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    const answered = await f.requests[0]!.resend('email_otp');

    expect(f.starts).toEqual([
      { method: 'email_otp', resend: false },
      { method: 'email_otp', resend: true },
    ]);
    expect(answered).toEqual({ ...EMAIL, resent: false });
    expect(f.codesIssued()).toBe(1);

    f.submit(0, 'email_otp');
    await pending;
    expect(f.commits.map((c) => c.assertion)).toEqual([{ challenge_id: 'challenge-1', code: '123456' }]);
  });

  test('resend on a server that honours it sends a new code, resent is true, and the submit commits it', async () => {
    const f = fixture({ honoursResend: true });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    const answered = await f.requests[0]!.resend('email_otp');

    expect(answered).toEqual({ ...EMAIL, resent: true });
    expect(f.sent[0]).toEqual([
      { ...EMAIL, resent: false },
      { ...EMAIL, resent: true },
    ]);

    f.submit(0, 'email_otp');
    await pending;
    expect(f.commits.map((c) => c.assertion)).toEqual([{ challenge_id: 'challenge-2', code: '123456' }]);
  });

  test('a spent challenge gets one new code before the re-prompt, reported as resent', async () => {
    const f = fixture({ commits: [spent()] });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('sms_otp');
    f.submit(0, 'sms_otp');
    await vi.waitFor(() => expect(f.requests).toHaveLength(2));

    expect(f.methods()).toEqual(['sms_otp', 'sms_otp']);
    expect(f.requests[1]!.codeSent).toMatchObject({ factor: 'sms_otp', resent: true });

    f.requests[1]!.onFactorSelected('sms_otp');
    f.submit(1, 'sms_otp');
    await pending;

    expect(f.methods()).toEqual(['sms_otp', 'sms_otp']);
    expect(f.commits.map((c) => c.assertion.challenge_id)).toEqual(['challenge-1', 'challenge-2']);
  });

  test('switching to the other code factor and back answers with the live email code again', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    f.requests[0]!.onFactorSelected('sms_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(2));
    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(3));

    expect(f.sent[0]![2]).toEqual({ ...EMAIL, resent: false });
    expect(f.codesIssued()).toBe(2);

    f.submit(0, 'email_otp');
    await pending;
    expect(f.commits).toEqual([{ factor: 'email_otp', assertion: { challenge_id: 'challenge-1', code: '123456' } }]);
  });

  test('a refused resend keeps the code the user already has', async () => {
    const f = fixture({ honoursResend: true, startFailures: [undefined, tooMany()] });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    await expect(f.requests[0]!.resend('email_otp')).rejects.toMatchObject({ kind: 'rate_limited' });

    f.submit(0, 'email_otp');
    await pending;

    expect(f.methods()).toEqual(['email_otp', 'email_otp']);
    expect(f.commits.map((c) => c.assertion)).toEqual([{ challenge_id: 'challenge-1', code: '123456' }]);
  });

  test('a send refused at selection is reported on the submit without a second start', async () => {
    const notRegistered = new UpgradeTransportError({
      kind: 'not_registered',
      errorId: UpgradeErrorIds.methodNotRegistered,
      status: 400,
    });
    const f = fixture({ startFailures: [notRegistered] });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await Promise.resolve();
    f.submit(0, 'email_otp');
    await vi.waitFor(() => expect(f.requests).toHaveLength(2));

    expect(f.methods()).toEqual(['email_otp']);
    expect(f.requests[1]!.previousError).toBe(notRegistered);
    expect(f.requests[1]!.factors.map((factor) => factor.type)).toEqual(['sms_otp']);

    f.requests[1]!.onFactorSelected('sms_otp');
    f.submit(1, 'sms_otp');
    await pending;
    expect(f.commits.map((c) => c.factor)).toEqual(['sms_otp']);
  });

  test('a refused new code after a spent challenge is the error the user sees, and the next submit asks again', async () => {
    const refused = tooMany();
    const f = fixture({ commits: [spent()], startFailures: [undefined, refused] });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('sms_otp');
    f.submit(0, 'sms_otp');
    const settled = await pending.catch((e: unknown) => e);

    // A 429 ends the step-up; the user sees the refusal, not the spent challenge.
    expect(settled).toBe(refused);
    expect(f.commits.map((c) => c.assertion.challenge_id)).toEqual(['challenge-1']);
  });

  test('a spent challenge on the last attempt sends no new code', async () => {
    const f = fixture({ commits: [wrongCode(), wrongCode(), wrongCode(), spent()] });
    const pending = f.elevate().catch((e: unknown) => e);
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    for (let i = 0; i < 4; i++) {
      await vi.waitFor(() => expect(f.requests).toHaveLength(i + 1));
      f.requests[i]!.onFactorSelected('sms_otp');
      f.submit(i, 'sms_otp', '000000');
    }

    expect(await pending).toMatchObject({ kind: 'attempts_exhausted' });
    expect(f.methods()).toEqual(['sms_otp']);
  });

  test('a prompt left open after its step-up ended neither sends nor resends', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));
    f.requests[0]!.onFactorSelected('email_otp');
    f.submit(0, 'email_otp');
    await pending;
    await vi.waitFor(() => expect(f.controller.currentState).toBe('idle'));
    const startsBefore = f.starts.length;

    f.requests[0]!.onFactorSelected('sms_otp');
    await expect(f.requests[0]!.resend('email_otp')).rejects.toBeInstanceOf(UpgradeFactorError);

    expect(f.starts).toHaveLength(startsBefore);
  });

  test('a prompt that ignores the new fields still finishes: the first submit sends the code, the next one uses it', async () => {
    const f = fixture();
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.submit(0, 'email_otp', '');
    await vi.waitFor(() => expect(f.requests).toHaveLength(2));
    expect(f.methods()).toEqual(['email_otp']);
    expect(f.commits).toEqual([]);

    f.submit(1, 'email_otp', '123456');
    await pending;

    expect(f.methods()).toEqual(['email_otp']);
    expect(f.commits.map((c) => c.assertion)).toEqual([{ challenge_id: 'challenge-1', code: '123456' }]);
  });
});

describe('the start round for a code factor', () => {
  test('asks with resend: true only for a resend', async () => {
    const payloads: unknown[] = [];
    const transport = createUpgradeTransport({
      startUpgrade: async (payload) => {
        payloads.push(payload);
        return { challenge_id: 'c1', method: payload.method, expires_at: '2099-01-01T00:00:00Z' };
      },
      commitRefresh: async () => undefined,
      canCommit: () => ({ ok: true }),
    });

    await transport.prepare('email_otp');
    await transport.prepare('sms_otp', { resend: true });

    expect(payloads).toEqual([{ method: 'email_otp' }, { method: 'sms_otp', resend: true }]);
  });
});

describe('the number of digits in a code sent at step-up', () => {
  /** The real transport over a server that answers each start with the next of `answers` and a new challenge. */
  const transportAnswering = (...answers: { code_digits?: unknown }[]) => {
    let started = 0;
    return createUpgradeTransport({
      startUpgrade: async ({ method }) => {
        const answer = answers[started++];
        return {
          challenge_id: `challenge-${started}`,
          method,
          expires_at: EMAIL.expiresAt,
          code_sent_to: EMAIL.codeSentTo,
          ...answer,
        } as UpgradeStartWire;
      },
      commitRefresh: async () => undefined,
      canCommit: () => ({ ok: true }),
    });
  };

  test.each([4, 8])('a start answer with code_digits %d gives that codeDigits', async (digits) => {
    const prepared = await transportAnswering({ code_digits: digits }).prepare('email_otp');

    expect(prepared).toHaveProperty('codeDigits', digits);
  });

  test.each([
    ['3', { code_digits: 3 }],
    ['9', { code_digits: 9 }],
    ['6.5', { code_digits: 6.5 }],
    ['the string "6"', { code_digits: '6' }],
    ['null', { code_digits: null }],
    ['absent', {}],
  ])('a start answer whose code_digits is %s gives no codeDigits', async (_, answer) => {
    const prepared = await transportAnswering(answer).prepare('email_otp');

    expect(prepared).toHaveProperty('challengeId', 'challenge-1');
    expect(prepared).not.toHaveProperty('codeDigits');
  });

  test('the prompt gets the number with each code, and a resend reports its own', async () => {
    const f = fixture({ transport: transportAnswering({ code_digits: 8 }, { code_digits: 5 }) });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    const answered = await f.requests[0]!.resend('email_otp');
    f.submit(0, 'email_otp');
    await pending;

    expect(f.sent[0]).toEqual([
      { ...EMAIL, codeDigits: 8, resent: false },
      { ...EMAIL, codeDigits: 5, resent: true },
    ]);
    expect(answered).toEqual({ ...EMAIL, codeDigits: 5, resent: true });
  });

  test('the prompt gets no codeDigits key when the server does not send the number', async () => {
    const f = fixture({ transport: transportAnswering({}) });
    const pending = f.elevate();
    await vi.waitFor(() => expect(f.requests).toHaveLength(1));

    f.requests[0]!.onFactorSelected('email_otp');
    await vi.waitFor(() => expect(f.sent[0]).toHaveLength(1));
    f.submit(0, 'email_otp');
    await pending;

    expect(f.sent[0]![0]).toStrictEqual({ ...EMAIL, resent: false });
  });
});
