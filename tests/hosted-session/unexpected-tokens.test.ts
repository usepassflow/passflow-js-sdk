import { expect, test, vi } from 'vitest';
import { PassflowError, PassflowEvent } from '../../lib';
import { CODE, OTP, PATH, plain, rejected, startPayload, TFA } from '../helpers/pkce-harness';
import {
  ACCOUNT,
  CREDENTIALS,
  errorBody,
  expectNoSecrets,
  HOSTED,
  hosted,
  INFO,
  LOGIN,
  REQUIRED,
  recordWrites,
} from './harness';
import { FACTOR } from './sign-in-paths';

const scenarios = ['first answer', 'exchange', 'second factor', 'poll'] as const;
const fields = ['access_token', 'refresh_token', 'id_token'] as const;
const rows = scenarios.flatMap((where) => fields.map((field) => ({ where, field })));

test.each(rows)('REQ-7 rejects and redacts $field on the $where', async ({ where, field }) => {
  const h = hosted({ pkce: where === 'exchange' || where === 'poll' });
  const writes = recordWrites(h);
  const secret = 'fixture-server-secret-' + field;
  const answer = { ...HOSTED, [field]: secret };
  let completion: Promise<unknown>;
  if (where === 'poll') {
    const step = await h.sdk.passwordlessSignIn(startPayload());
    h.reply(PATH.status, answer);
    completion = h.sdk.waitForPasswordlessSignIn(step.challenge_id);
  } else if (where === 'second factor') {
    h.reply(LOGIN, TFA);
    await h.sdk.signIn(CREDENTIALS);
    h.reply(FACTOR, { success: true, ...answer });
    completion = h.sdk.verifyTwoFactor(OTP);
  } else {
    h.reply(LOGIN, where === 'exchange' ? { code: CODE } : answer);
    h.reply(PATH.exchange, answer);
    completion = h.sdk.signIn(CREDENTIALS);
  }
  const error = await rejected(completion);
  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id: 'error.hosted_session.unexpected_tokens' });
  plain(error, [secret]);
  expectNoSecrets(writes(), [secret]);
  expect(h.sdk.getCachedTokens()).toBeUndefined();
  expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
  expect(h.wire(INFO)).toEqual([]);
  if (where === 'poll') {
    await vi.advanceTimersByTimeAsync(60_000);
    expect(h.wire(PATH.status)).toHaveLength(1);
  }
});

const refused = [401, 403, 429, 500].flatMap((status) => fields.map((field) => ({ status, field })));

test.each(refused)('REQ-7 a $status answer with $field rejects before any retry or event', async ({ status, field }) => {
  const h = hosted();
  const before = await h.session.refresh();
  h.events.length = 0;
  const secret = 'fixture-server-secret-' + field;
  h.replyError(ACCOUNT, status, { ...errorBody(REQUIRED, status), [field]: secret });
  const error = await rejected(h.sdk.getTwoFactorStatus());
  expect(error).toBeInstanceOf(PassflowError);
  expect(error).toMatchObject({ id: 'error.hosted_session.unexpected_tokens', status });
  plain(error, [secret]);
  expect(h.wire(ACCOUNT)).toHaveLength(1);
  expect(h.session.state).toBe(before);
  expect(h.events.filter((e) => e.event === PassflowEvent.HostedSessionChanged)).toEqual([]);
});
