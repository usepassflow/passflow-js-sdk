// @vitest-environment jsdom
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect, test } from 'vitest';
import type { AxiosClient } from '../../lib/api/axios-client';
import { PassflowEndpointPaths } from '../../lib/api/model';
import { fault, INVALID, ME, REFRESH, world } from './wire';

// Every way the SDK sends a request that can carry a cookie app's cookies. In a tab whose session has
// ended the cookies may be another user's, so each way is guarded or has its reason here. A new sender,
// or a new endpoint the client does not guard, fails these tests until it is listed.

const LIB = join(process.cwd(), 'lib');

const SENDER =
  /(?<![.\w])fetch\(|\baxios\.(?:create|get|post|put|patch|delete|request)\b|\bnew AxiosClient\(|\b(?:XMLHttpRequest|sendBeacon|EventSource|WebSocket)\b|\bcredentials: 'include'|\bwithCredentials(?:: true| = true| \?\?= true)|\bwindow\.open\(|\blocation\.(?:href = |assign\(|replace\()/g;

const GUARDED_CLIENT = 'guarded: the client refuses, see the endpoint test below';
const BFF = "not cookie delivery: the cookies are the BFF server's own";
const HOSTED = 'not cookie delivery: the login page on the Passflow server, with the session cookie of that server';
const PUBLIC_ENDPOINT = 'a public endpoint that reads no cookie';

const SENDERS: Record<string, { count: number; why: string }> = {
  'api/app.ts': { count: 1, why: GUARDED_CLIENT },
  'api/auth.ts': { count: 6, why: `${GUARDED_CLIENT}; the logout of a page that is left checks heldByAnotherUser()` },
  'api/axios-client.ts': { count: 3, why: GUARDED_CLIENT },
  'api/bank-lock.ts': { count: 1, why: GUARDED_CLIENT },
  'api/cli-auth.ts': { count: 1, why: 'its two endpoints read no cookie: the app passes the tokens' },
  'api/invitation.ts': { count: 1, why: GUARDED_CLIENT },
  'api/setting.ts': { count: 1, why: GUARDED_CLIENT },
  'api/tenant.ts': { count: 1, why: GUARDED_CLIENT },
  'api/two-factor.ts': { count: 4, why: GUARDED_CLIENT },
  'api/upgrade.ts': { count: 2, why: GUARDED_CLIENT },
  'api/user.ts': { count: 1, why: GUARDED_CLIENT },
  'hosted-session/requests.ts': { count: 2, why: HOSTED },
  'hosted-session/session.ts': { count: 2, why: HOSTED },
  'hosted-session/types.ts': { count: 1, why: 'a type, sends nothing' },
  'm2m/client.ts': { count: 2, why: 'a server-side client with its own client credentials' },
  'oidc/landing.ts': { count: 1, why: PUBLIC_ENDPOINT },
  'platform/web-adapter.ts': { count: 7, why: 'opens a sign-in or sign-out page: a new sign-in, or a step the user sees' },
  'services/auth-service.ts': { count: 10, why: BFF },
  'token/verify.ts': { count: 2, why: PUBLIC_ENDPOINT },
  'upgrade/attach-token.ts': {
    count: 1,
    why: 'guarded: withAuth, attachAuth and createClient refuse, see ended-tab-calls.test.ts',
  },
  'upgrade/client.ts': { count: 1, why: 'guarded: createClient attaches attachAuth' },
};

const sources = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    return entry.isDirectory() ? sources(path) : path.endsWith('.ts') ? [path] : [];
  });

test('every place in lib that sends a request with cookies is listed', () => {
  const found: Record<string, number> = {};
  for (const path of sources(LIB)) {
    const code = readFileSync(path, 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(^|\s)\/\/.*$/gm, '');
    const count = code.match(SENDER)?.length ?? 0;
    if (count) found[relative(LIB, path).replaceAll('\\', '/')] = count;
  }

  expect(found).toEqual(Object.fromEntries(Object.entries(SENDERS).map(([path, { count }]) => [path, count])));
});

const SIGN_IN = 'starts or completes a sign-in: the server does not read the session cookies';
const SECOND_FACTOR = 'carries the bearer of the sign-in it completes, never the session';
const RECOVERY = 'carries the recovery session, or no credential at all, never the session';
const PUBLIC = 'public: the answer is the same for everyone';
const SIGN_OUT = "logOut() decides itself, and sends nothing when the cookies are another user's";

const NOT_GUARDED: Partial<Record<keyof typeof PassflowEndpointPaths, string>> = {
  signin: SIGN_IN,
  signup: SIGN_IN,
  pkceExchange: SIGN_IN,
  redirectCheck: PUBLIC,
  signInWithProvider: SIGN_IN,
  federatedNativeStart: SIGN_IN,
  federatedNativeComplete: SIGN_IN,
  passwordless: SIGN_IN,
  passwordlessComplete: SIGN_IN,
  passwordlessStatus: SIGN_IN,
  passwordlessApprovalInfo: SIGN_IN,
  passwordlessApprovalDecide: SIGN_IN,
  sendPasswordResetEmail: SIGN_IN,
  resetPassword: 'carries the bearer of the reset link',
  recoveryStart: RECOVERY,
  recoveryVerify: RECOVERY,
  recoveryAdminRequest: RECOVERY,
  recoverySecondFactorSend: RECOVERY,
  recoverySecondFactorVerify: RECOVERY,
  recoveryPasskeyStart: RECOVERY,
  recoveryPasskeyComplete: RECOVERY,
  recoveryPassword: RECOVERY,
  logout: SIGN_OUT,
  cookieLogout: SIGN_OUT,
  appSettings: PUBLIC,
  passkeyRegisterStart: SIGN_IN,
  passkeyRegisterComplete: SIGN_IN,
  passkeyAuthenticateStart: SIGN_IN,
  passkeyAuthenticateComplete: SIGN_IN,
  passkeyValidate: SIGN_IN,
  settingsAll: PUBLIC,
  settingsPasswordPolicy: PUBLIC,
  settingsPasskey: PUBLIC,
  securityKeyRegisterStart: SIGN_IN,
  securityKeyRegisterComplete: SIGN_IN,
  securityKeyAuthenticateStart: SIGN_IN,
  securityKeyAuthenticateComplete: SIGN_IN,
  twoFactorVerify: SECOND_FACTOR,
  twoFactorRecovery: SECOND_FACTOR,
  twoFactorSetupMagicLink: SECOND_FACTOR,
  twoFactorEnrollment: SECOND_FACTOR,
  twoFactorEnrollmentEmailLink: SECOND_FACTOR,
  twoFactorEnrollmentBegin: SECOND_FACTOR,
  twoFactorEnrollmentConfirm: SECOND_FACTOR,
  TwoFactorChallenge: SECOND_FACTOR,
  TwoFactorVerifyV2: SECOND_FACTOR,
  TwoFactorAlternative: SECOND_FACTOR,
  TwoFactorPushStatus: SECOND_FACTOR,
  cliAuthStatus: PUBLIC,
  cliAuthComplete: 'carries the tokens the app passes',
  hostedUpgradeStart: HOSTED,
  hostedUpgrade: HOSTED,
  hostedSessionInfo: HOSTED,
  antiBotChallenge: PUBLIC,
  deviceAntiBotChallenge: PUBLIC,
  ssoCompanyLogin: PUBLIC,
  ssoLoginPage: PUBLIC,
  ssoStart: SIGN_IN,
  deviceChallenge: PUBLIC,
};

async function endedTab() {
  const h = world();
  const tab = h.open();
  await h.signIn(tab);
  h.reply(REFRESH, fault(401, INVALID));
  await expect(tab.sdk.refreshToken()).rejects.toBeDefined();
  const clients = Object.entries(tab.sdk).flatMap(([name, api]) => {
    const client = (api as { axiosClient?: AxiosClient } | undefined)?.axiosClient;
    return client ? [{ name, client }] : [];
  });
  h.requests.length = 0;
  return { h, clients };
}

test('every endpoint is refused in an ended tab, or listed with the reason why not', async () => {
  const { h, clients } = await endedTab();
  const client = clients[0]?.client as AxiosClient;
  const sent: string[] = [];

  for (const [name, path] of Object.entries(PassflowEndpointPaths)) {
    const before = h.requests.length;
    await client.post(path, {}).catch(() => undefined);
    if (h.requests.length > before) sent.push(name);
  }

  expect(sent.sort()).toEqual(Object.keys(NOT_GUARDED).sort());
});

test('every API client of the SDK is guarded', async () => {
  const { h, clients } = await endedTab();

  expect(clients.map(({ name }) => name)).toHaveLength(9);
  for (const { name, client } of clients) {
    await expect(client.get(ME), name).rejects.toMatchObject({ id: INVALID, status: 401 });
  }
  expect(h.requests).toEqual([]);
});
