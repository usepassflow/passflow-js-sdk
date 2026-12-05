/**
 * error.api.sign_in.refused: attack protection refused the sign-in. It is a plain PassflowError
 * with the server's id and message: not resent, no session change.
 */
import { describe, expect, test } from 'vitest';
import { PassflowAntiBotChallengeError, PassflowError, PassflowEvent, SIGN_IN_REFUSED_ERROR_ID } from '../../lib/index';
import {
  BOT_FRIENDLY,
  CHALLENGE_PATH,
  EMAIL,
  fault,
  type Harness,
  harness,
  outcome,
  passwordlessPayload,
} from '../anti-bot/harness';

const REFUSED = 'error.api.sign_in.refused';
const MESSAGE = 'This sign-in was refused.';
const refused = () =>
  fault(403, { error: { id: REFUSED, message: MESSAGE, status: 403, location: '/auth', time: '2026-12-05T00:00:00Z' } });

const CALLS: Array<{ name: string; route: string; run: (h: Harness) => Promise<unknown> }> = [
  {
    name: 'signIn',
    route: '/auth/login',
    run: (h) => h.sdk.signIn({ email: EMAIL, password: 'Password123!' } as never),
  },
  {
    name: 'passwordlessSignIn',
    route: '/auth/passwordless/start',
    run: (h) => h.sdk.passwordlessSignIn(passwordlessPayload() as never),
  },
  {
    name: 'passkeyAuthenticate',
    route: '/auth/passkey/authenticate/start',
    run: (h) => h.sdk.passkeyAuthenticate({ relying_party_id: 'rp' } as never),
  },
];

describe('error.api.sign_in.refused', () => {
  test('REQ-R4.1 SIGN_IN_REFUSED_ERROR_ID is the server id', () => {
    expect(SIGN_IN_REFUSED_ERROR_ID).toBe(REFUSED);
  });

  test.each(CALLS)(
    'REQ-R4.2 $name: rejects a plain PassflowError with the id and server message, one request, no session',
    async ({ route, run }) => {
      const h = harness(BOT_FRIENDLY);
      h.reply(route, refused());

      const error = await outcome(run(h));

      expect(error).toBeInstanceOf(PassflowError);
      expect(error).not.toBeInstanceOf(PassflowAntiBotChallengeError);
      expect((error as PassflowError).id).toBe(SIGN_IN_REFUSED_ERROR_ID);
      expect((error as PassflowError).message).toBe(MESSAGE);
      expect(h.wire(route)).toHaveLength(1);
      expect(h.wire(CHALLENGE_PATH)).toHaveLength(0);
      expect(h.sdk.getCachedTokens()?.access_token).toBeUndefined();
      expect(localStorage.getItem('access')).toBeNull();
      expect(h.of(PassflowEvent.SignIn)).toEqual([]);
      expect(h.of(PassflowEvent.SignOut)).toEqual([]);
    },
  );

  test('REQ-R4.2 a refused sign-in leaves an existing session as it was', async () => {
    const h = harness(BOT_FRIENDLY);
    await h.sdk.signIn({ email: EMAIL, password: 'Password123!' } as never);
    const before = h.sdk.getCachedTokens()?.access_token;
    expect(before).toBeTruthy();
    h.clear();
    h.reply('/auth/login', refused());

    const error = await outcome(h.sdk.signIn({ email: EMAIL, password: 'Password123!' } as never));

    expect((error as PassflowError).id).toBe(SIGN_IN_REFUSED_ERROR_ID);
    expect(h.wire('/auth/login')).toHaveLength(1);
    expect(h.sdk.getCachedTokens()?.access_token).toBe(before);
    expect(h.of(PassflowEvent.SignOut)).toEqual([]);
  });
});
