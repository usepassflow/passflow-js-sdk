/**
 * { agentTool: true } adds X-Passflow-Agent-Tool: 1, and only then.
 */
import { describe, expect, test } from 'vitest';
import { AGENT_TOOL_HEADER_KEY, PassflowEvent } from '../../lib/index';
import { CHALLENGE, COMPLETE, GOOGLE, GOOGLE_TOKEN, START } from '../helpers/google-native';
import {
  AGENT_TOOL,
  attempt,
  BOT_FRIENDLY,
  CHALLENGE_PATH,
  COVERED,
  federatedPayload,
  type Harness,
  HUMAN_BUILTIN,
  harness,
  header,
  passwordlessPayload,
  until,
} from './harness';

const EXCHANGE = '/auth/pkce_exchange';
const PKCE_APP = { ...HUMAN_BUILTIN, pkce_enabled: true };
const CODE = { code: 'authz-code' };
const covered = (name: string) => COVERED.find((c) => c.name === name)!.run;

/** The methods that exchange the code themselves; `route` is the last request before the exchange. */
type SameCall = { name: string; route: string; run: (h: Harness, options?: { agentTool?: boolean }) => unknown };
const SAME_CALL: SameCall[] = [
  { name: 'signIn', route: '/auth/login', run: covered('signIn') },
  { name: 'signUp', route: '/auth/register', run: covered('signUp') },
  { name: 'passkeyRegister', route: '/auth/passkey/register/complete', run: covered('passkeyRegister') },
  { name: 'passkeyAuthenticate', route: '/auth/passkey/authenticate/complete', run: covered('passkeyAuthenticate') },
  { name: 'securityKeyRegister', route: '/auth/webauthn/register/complete', run: covered('securityKeyRegister') },
  {
    name: 'securityKeyAuthenticate',
    route: '/auth/webauthn/authenticate/complete',
    run: covered('securityKeyAuthenticate'),
  },
  { name: 'googleNativeSignIn', route: COMPLETE, run: (h, o) => h.sdk.googleNativeSignIn({ mode: 'active' }, o) },
  {
    name: 'federatedAuthWithPopup',
    route: '/auth/federated/start/google',
    run: (h, o) => h.sdk.federatedAuthWithPopup(federatedPayload() as never, o),
  },
];

function pkceHarness() {
  const h = harness(
    { ...PKCE_APP, google: GOOGLE },
    {
      platform: {
        identityCredentials: { get: async () => GOOGLE_TOKEN },
        openAuthUrl: async () => ({ callbackSearch: '?code=authz-code', callbackHash: '' }),
      },
    },
  );
  h.reply(START, CHALLENGE);
  return h;
}

describe('agentTool option', () => {
  test('REQ-8 the header name is X-Passflow-Agent-Tool', () => {
    expect(AGENT_TOOL_HEADER_KEY).toBe('X-Passflow-Agent-Tool');
  });

  test.each(COVERED)('REQ-8 $name with agentTool: $route has the header "1"; the challenge does not', async (c) => {
    const h = harness(HUMAN_BUILTIN);
    await c.run(h, { agentTool: true });
    expect(header(h.wire(c.route)[0], AGENT_TOOL)).toBe('1');
    for (const r of h.wire(CHALLENGE_PATH)) expect(header(r, AGENT_TOOL)).toBeUndefined();
  });

  test.each(COVERED)('REQ-8 $name without the option: no agent-tool header on any request', async (c) => {
    const h = harness(HUMAN_BUILTIN);
    await c.run(h);
    for (const r of h.requests) expect(header(r, AGENT_TOOL), r.path).toBeUndefined();
  });

  test('REQ-8 passwordless complete with agentTool has the header', async () => {
    const h = harness(HUMAN_BUILTIN);
    await attempt(h.sdk.passwordlessSignInComplete({ challenge_id: 'pl-1', otp: '123456' } as never, { agentTool: true }));
    expect(header(h.wire('/auth/passwordless/complete')[0], AGENT_TOOL)).toBe('1');
  });

  describe.each([
    ['with agentTool', { agentTool: true }, '1'],
    ['without the option', undefined, undefined],
  ] as const)('a PKCE sign-in %s', (_name, options, expected) => {
    test.each(SAME_CALL)(`$name: $route and the code exchange carry ${expected ?? 'no header'}`, async (c) => {
      const h = pkceHarness();
      // A federated start answers an address; its code comes back with the popup.
      if (c.name !== 'federatedAuthWithPopup') h.reply(c.route, CODE);
      c.run(h, options);
      await until(() => h.of(PassflowEvent.SignIn).length > 0);
      expect(h.wire(c.route)).toHaveLength(1);
      expect(header(h.wire(c.route)[0], AGENT_TOOL)).toBe(expected);
      expect(h.wire(EXCHANGE)).toHaveLength(1);
      expect(header(h.wire(EXCHANGE)[0], AGENT_TOOL)).toBe(expected);
    });
  });

  test('a second factor the person enters after an agent sign-in exchanges its code without the header', async () => {
    const h = harness(PKCE_APP);
    h.reply('/auth/login', { tfa_token: 'tfa.jwt.token', challenge_id: 'factor-challenge', requires_2fa: true });
    h.reply('/auth/2fa/verify', CODE);
    await covered('signIn')(h, { agentTool: true });
    expect(header(h.wire('/auth/login')[0], AGENT_TOOL)).toBe('1');
    await h.sdk.verifyTwoFactor('123456');
    expect(h.wire(EXCHANGE)).toHaveLength(1);
    expect(header(h.wire(EXCHANGE)[0], AGENT_TOOL)).toBeUndefined();
  });

  test('an emailed code the person enters after an agent sign-in is exchanged without the header', async () => {
    const h = harness(PKCE_APP);
    h.reply('/auth/login', { email_verification_required: true, challenge_id: 'mail-step', message: 'Check your email.' });
    h.reply('/auth/validate', CODE);
    await covered('signIn')(h, { agentTool: true });
    expect(header(h.wire('/auth/login')[0], AGENT_TOOL)).toBe('1');
    await h.sdk.verifyEmailCode({ challenge_id: 'mail-step', otp: '123456' });
    expect(h.wire(EXCHANGE)).toHaveLength(1);
    expect(header(h.wire(EXCHANGE)[0], AGENT_TOOL)).toBeUndefined();
  });

  test.each([
    ['without the option: the exchange has no header', undefined, undefined],
    ['with agentTool: the exchange has the header', { agentTool: true }, '1'],
  ] as const)('an agent-started passwordless sign-in completed %s', async (_name, options, expected) => {
    const h = harness(PKCE_APP);
    h.reply('/auth/passwordless/complete', CODE);
    await h.sdk.passwordlessSignIn(passwordlessPayload() as never, { agentTool: true });
    expect(header(h.wire('/auth/passwordless/start')[0], AGENT_TOOL)).toBe('1');
    await h.sdk.passwordlessSignInComplete({ challenge_id: 'pl-1', otp: '123456' } as never, options);
    expect(h.wire(EXCHANGE)).toHaveLength(1);
    expect(header(h.wire(EXCHANGE)[0], AGENT_TOOL)).toBe(expected);
  });

  test('REQ-8 bot_friendly + agentTool: federated takes the POST path, with the agent header and no anti-bot', async () => {
    const h = harness(BOT_FRIENDLY);
    h.sdk.federatedAuthWithRedirect(federatedPayload() as never, { agentTool: true });
    await until(() => h.navigations.length > 0);
    const [start] = h.wire('/auth/federated/start/google');
    expect(start?.method).toBe('POST');
    expect(header(start, AGENT_TOOL)).toBe('1');
    expect(header(start, 'X-Passflow-Anti-Bot')).toBeUndefined();
    expect(h.wire(CHALLENGE_PATH)).toHaveLength(0);
  });
});
