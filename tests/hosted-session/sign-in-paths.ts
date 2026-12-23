import { expect, vi } from 'vitest';
import { AppAPI, PassflowEvent } from '../../lib';
import { CHALLENGE, COMPLETE, GOOGLE, START } from '../helpers/google-native';
import { CODE, FED_SLOT, fedPayload, OTP, PATH, startPayload, TFA, until } from '../helpers/pkce-harness';
import { CREDENTIALS, HOSTED, type HostedHarness, LOGIN } from './harness';

export const CODE_STEP = { challenge_id: 'ch-1', message: 'Check your email.', email_verification_required: true };
export const EMAIL_OTP = { challenge_id: CODE_STEP.challenge_id, otp: '123456' };
export const REGISTER = '/auth/register';
export const RESET = '/auth/password/change';
export const VALIDATE = '/auth/validate';
export const FACTOR = '/auth/2fa/verify';
export const RESET_TOKEN = 'fixture-reset-link';
export const NEXT = 'https://app.example/next';
export const FORM_POST = { action: NEXT, fields: { state: 'parent-state', code: 'parent-result' } };
export const PAGE = 'https://app.example/callback';
export const LANDING = PAGE + '?code=' + CODE + '&user_state=qa';
const both = ['plain', 'pkce'] as const;
const pkceOnly = ['pkce'] as const;
const signedIn = [PassflowEvent.SignIn];
const registered = [PassflowEvent.Register, PassflowEvent.SignIn];

export type SignInPath = {
  name: string;
  apps: readonly ('plain' | 'pkce')[];
  completing: string;
  startsWithChallenge?: string;
  arrange?(h: HostedHarness): void;
  run(h: HostedHarness): Promise<unknown>;
  events: readonly PassflowEvent[];
  result?: 'landing' | 'poll';
  redirect?: string;
  answer?: Record<string, unknown>;
  exchanges?: number;
};

export const signIn = (h: HostedHarness) => h.sdk.signIn(CREDENTIALS);
export const signUp = (h: HostedHarness) => h.sdk.signUp({ user: CREDENTIALS });
export const reset = (h: HostedHarness) => h.sdk.resetPassword(CREDENTIALS.password, undefined, RESET_TOKEN);

export const factors = [
  { name: 'v1 code', path: FACTOR, run: (h: Pick<HostedHarness, 'sdk'>) => h.sdk.verifyTwoFactor(OTP) },
  {
    name: 'v1 recovery code',
    path: '/auth/2fa/recovery',
    run: (h: Pick<HostedHarness, 'sdk'>) => h.sdk.useTwoFactorRecoveryCode('ABCD-EFGH-JKMN'),
  },
  ...(['totp', 'recovery_codes'] as const).map((method) => ({
    name: method === 'totp' ? 'v2 code' : 'v2 recovery code',
    path: '/v2/auth/2fa/verify',
    run: (h: Pick<HostedHarness, 'sdk'>) =>
      h.sdk.twoFactor.verifyV2({
        challenge_id: TFA.challenge_id,
        method,
        response: method === 'totp' ? OTP : 'ABCD-EFGH-JKMN',
      }),
  })),
];

export async function prepareLanding(h: HostedHarness) {
  h.sdk.federatedAuthWithRedirect(fedPayload());
  await until(() => h.navigations.length === 1);
  expect(sessionStorage.getItem(FED_SLOT)).not.toBeNull();
}

async function landCode(h: HostedHarness) {
  await prepareLanding(h);
  h.land(LANDING);
  expect(h.sdk.completeFederatedLanding()).toBe(true);
  await until(() => h.events.some((e) => e.event === PassflowEvent.SignIn || e.event === PassflowEvent.Error));
}

function passkeys(): SignInPath[] {
  return (['passkey', 'security-key'] as const).flatMap((kind) =>
    (['authenticate', 'register'] as const).map((mode) => {
      const prefix = '/auth/' + (kind === 'passkey' ? 'passkey' : 'webauthn') + '/' + mode;
      return {
        name: kind + (mode === 'register' ? ' registration' : ' sign-in'),
        apps: both,
        completing: prefix + '/complete',
        startsWithChallenge: prefix + '/start',
        arrange(h) {
          h.reply(prefix + '/start', {
            challenge_id: 'public-key-ceremony',
            publicKey: {
              challenge: 'ch',
              rpId: 'rp',
              user: { id: 'uid', name: 'user', displayName: 'User' },
              rp: { id: 'rp', name: 'rp' },
              allowCredentials: [{ id: 'cred-1', type: 'public-key' }],
            },
          });
        },
        run(h) {
          const options = { relying_party_id: 'rp', redirect_url: PAGE, scopes: ['id'] };
          if (kind === 'security-key') {
            const payload = { ...options, email: CREDENTIALS.email };
            return mode === 'register' ? h.sdk.securityKeyRegister(payload) : h.sdk.securityKeyAuthenticate(payload);
          }
          return mode === 'register'
            ? h.sdk.passkeyRegister({ ...options, passkey_username: 'person' })
            : h.sdk.passkeyAuthenticate(options);
        },
        events: mode === 'register' ? registered : signedIn,
      };
    }),
  );
}

const passwordless = (name: string, kind: 'otp' | 'magic_link', phone = false): SignInPath => ({
  name,
  apps: both,
  completing: PATH.complete,
  startsWithChallenge: PATH.start,
  async run(h) {
    const { email, ...start } = startPayload(kind);
    const step = await h.sdk.passwordlessSignIn(phone ? { ...start, phone: '+15550100200' } : { ...start, email });
    return h.sdk.passwordlessSignInComplete({ challenge_id: step.challenge_id, otp: OTP, challenge_type: kind });
  },
  events: signedIn,
});

const poll = async (h: HostedHarness) => {
  const step = await h.sdk.passwordlessSignIn(startPayload());
  return h.sdk.waitForPasswordlessSignIn(step.challenge_id);
};

export const paths: SignInPath[] = [
  { name: 'password', apps: both, completing: LOGIN, startsWithChallenge: LOGIN, run: signIn, events: signedIn },
  { name: 'sign-up', apps: both, completing: REGISTER, startsWithChallenge: REGISTER, run: signUp, events: registered },
  ...passkeys(),
  {
    name: 'native Google',
    apps: both,
    completing: COMPLETE,
    startsWithChallenge: START,
    arrange(h) {
      vi.mocked(AppAPI.prototype.getAppSettings).mockResolvedValue({
        pkce_enabled: h.pkce,
        google: GOOGLE,
      } as Awaited<ReturnType<AppAPI['getAppSettings']>>);
      h.reply(START, CHALLENGE);
    },
    run: (h) => h.sdk.googleNativeSignIn({ mode: 'active' }),
    events: signedIn,
  },
  passwordless('e-mail one-time code', 'otp'),
  passwordless('phone one-time code', 'otp', true),
  passwordless('magic-link completion', 'magic_link'),
  {
    ...passwordless('passwordless registration', 'otp'),
    async run(h) {
      const step = await h.sdk.passwordlessSignIn({
        ...startPayload('otp'),
        email: 'new-person@example.com',
        create_tenant: true,
        invite_token: 'new-person-invite',
      });
      return h.sdk.passwordlessSignInComplete({ challenge_id: step.challenge_id, otp: OTP });
    },
  },
  {
    name: 'magic-link poll (code)',
    apps: pkceOnly,
    completing: PATH.status,
    startsWithChallenge: PATH.start,
    answer: { status: 'approved', code: CODE },
    result: 'poll',
    run: poll,
    events: signedIn,
  },
  {
    name: 'magic-link poll (hosted answer)',
    apps: pkceOnly,
    completing: PATH.status,
    startsWithChallenge: PATH.start,
    answer: HOSTED,
    result: 'poll',
    exchanges: 0,
    events: signedIn,
    async run(h) {
      const parent = { ...startPayload(), parent_challenge_id: 'device-parent' };
      const step = await h.sdk.passwordlessSignIn(parent);
      return h.sdk.waitForPasswordlessSignIn(step.challenge_id);
    },
  },
  {
    name: 'magic-link poll (factor then code)',
    apps: pkceOnly,
    completing: FACTOR,
    startsWithChallenge: PATH.start,
    arrange: (h) => h.reply(PATH.status, TFA),
    async run(h) {
      expect(await poll(h)).toMatchObject({ status: 'second-factor-required' });
      return h.sdk.verifyTwoFactor(OTP);
    },
    events: signedIn,
  },
  ...(
    [
      ['sign-in', LOGIN, signIn, signedIn],
      ['sign-up', REGISTER, signUp, registered],
      ['reset', RESET, reset, signedIn],
    ] as const
  ).map(
    ([name, first, run, events]): SignInPath => ({
      name: 'e-mailed code after ' + name,
      apps: both,
      completing: VALIDATE,
      startsWithChallenge: first,
      events,
      arrange: (h) => h.reply(first, CODE_STEP),
      async run(h) {
        expect(await run(h)).toMatchObject(CODE_STEP);
        return h.sdk.verifyEmailCode(EMAIL_OTP);
      },
    }),
  ),
  {
    name: 'federated code landing',
    apps: pkceOnly,
    completing: PATH.exchange,
    result: 'landing',
    answer: HOSTED,
    run: landCode,
    events: signedIn,
  },
  {
    name: 'password reset',
    apps: both,
    completing: RESET,
    startsWithChallenge: RESET,
    run: reset,
    redirect: NEXT,
    events: signedIn,
  },
  {
    name: 'password reset (factor after exchange)',
    apps: pkceOnly,
    completing: FACTOR,
    startsWithChallenge: RESET,
    answer: { success: true, ...HOSTED },
    exchanges: 1,
    events: signedIn,
    arrange(h) {
      h.reply(RESET, { code: CODE, redirect_url: NEXT });
      h.reply(PATH.exchange, TFA);
    },
    async run(h) {
      expect(await reset(h)).toMatchObject({ ...TFA, redirect_url: NEXT });
      return h.sdk.verifyTwoFactor(OTP);
    },
  },
  {
    name: 'registration continuation',
    apps: both,
    completing: RESET,
    startsWithChallenge: RESET,
    run: reset,
    events: signedIn,
  },
  ...factors.flatMap((factor): SignInPath[] => [
    {
      name: factor.name + ' (factor before exchange)',
      apps: both,
      completing: factor.path,
      startsWithChallenge: LOGIN,
      arrange: (h) => h.reply(LOGIN, TFA),
      events: signedIn,
      async run(h) {
        expect(await signIn(h)).toMatchObject(TFA);
        return factor.run(h);
      },
    },
    {
      name: factor.name + ' (factor after exchange)',
      apps: pkceOnly,
      completing: factor.path,
      startsWithChallenge: LOGIN,
      answer: { success: true, ...HOSTED },
      exchanges: 1,
      events: signedIn,
      arrange(h) {
        h.reply(LOGIN, { code: CODE });
        h.reply(PATH.exchange, TFA);
      },
      async run(h) {
        expect(await signIn(h)).toMatchObject(TFA);
        return factor.run(h);
      },
    },
  ]),
];
