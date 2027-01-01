// Consumer fixture for scripts/check-types-consumer.mjs (ESM, the `import` condition).
// It touches representative exports by value and by type, so the shipped declarations are
// resolved and checked (skipLibCheck: false) under node16, nodenext and bundler.
import {
  APP_SECRET_NAMES,
  type AppSecretName,
  type AppSettings,
  type AppSettingsSso,
  type ErrorPayload,
  isBankLockHeld,
  isEmailVerificationStep,
  isMaskedSecret,
  M2MClient,
  type M2MClientConfig,
  MASKED_SECRET_PREFIX,
  type MaskedSecret,
  Passflow,
  type PassflowAuthorizationResponse,
  type PassflowConfig,
  type PassflowEmailCodePayload,
  type PassflowEmailVerificationOperation,
  type PassflowEmailVerificationStep,
  PassflowEvent,
  type PassflowEventPayload,
  type PassflowOperation,
  PassflowRefreshError,
  type PassflowSsoAuthPayload,
  type PassflowSsoCompanyLogin,
  type PassflowSsoLoginPage,
  type PassflowSubscriber,
  parseUpgradeChallenge,
  REFRESH_AUTH_FAILURE_IDS,
  type RefreshCoordinator,
  RefreshErrorId,
  type RequestInviteLinkResponse,
  SDK_VERSION,
  SETTINGS_MASKED_VALUE_UNKNOWN_ERROR_ID,
  type SessionExpiredReason,
  type TenantClaim,
  type Token,
  TokenDeliveryMode,
  type UpgradeChallenge,
  UpgradeCommitInterruptedError,
  type UserMembership,
} from '@passflow/core';

const config: PassflowConfig = { appId: 'app', url: 'https://example.com' };
export const pf: Passflow = new Passflow(config);
export const mode: TokenDeliveryMode = TokenDeliveryMode.JsonBody;
export const m2mConfig: M2MClientConfig = { url: 'https://example.com', clientId: 'id', clientSecret: 's' };
export const m2m: M2MClient = new M2MClient(m2mConfig);
export const sub: PassflowSubscriber = { onAuthChange: () => undefined };
export const ev: PassflowEvent = PassflowEvent.SignIn;
export const tok = null as Token | null;
export const claim: TenantClaim = { id: 't', name: 'T', roles: ['admin'], groups: [{ id: 'g', name: 'G', roles: [] }] };
export const tenantsClaim: TenantClaim[] | undefined = tok?.tenants;
export const phone: string | undefined = tok?.phone_number;
export const m2mScope: string | undefined = m2m.parseToken('a.b.c').scope;
export const membership: UserMembership | undefined = pf.getMembership();
export const rootRoles: string[] | undefined = membership?.tenants[0]?.roles;
export const ch: UpgradeChallenge | undefined = parseUpgradeChallenge(401, () => null);
export const v: string = SDK_VERSION;

// Multi-tab-safe token refresh: config, coordinator transports, events, errors.
declare const coordinator: RefreshCoordinator;
export const refreshConfig: PassflowConfig = { appId: 'app', refreshCoordination: coordinator, refreshStrikes: 3 };
export const localConfig: PassflowConfig = { refreshCoordination: 'none' };
export const failing: PassflowEventPayload[PassflowEvent.RefreshFailing] = { since: 0, origin: 'other-tab' };
export const reason: SessionExpiredReason = 'successor_timeout';
export const op: PassflowOperation = 'refresh';
export const errPayload: ErrorPayload = {
  message: 'm',
  operation: 'refresh',
  source: 'pre-request',
  refresh: { classification: 'transient', willRetry: true, strikes: 0, maxStrikes: 3 },
};
export const refreshError: PassflowRefreshError = new PassflowRefreshError(RefreshErrorId.unavailable, { nextRetryAt: 1 });
export const refreshErrorId: RefreshErrorId = refreshError.id;
export const interrupted: UpgradeCommitInterruptedError = new UpgradeCommitInterruptedError('lock-timeout');
export const authIds: readonly string[] = REFRESH_AUTH_FAILURE_IDS;
export const dispose: () => void = () => pf.dispose();
export const signedOut: PassflowEventPayload[PassflowEvent.SignOut] = { origin: 'this-tab', userId: 'u' };

// Email verification code step: guard, step and code types, event, verifyEmailCode.
declare const answer: PassflowAuthorizationResponse;
export const step: PassflowEmailVerificationStep | undefined = isEmailVerificationStep(answer) ? answer : undefined;
export const emailOp: PassflowEmailVerificationOperation = 'sign-up';
export const emailEvent: PassflowEventPayload[PassflowEvent.EmailVerificationRequired] = {
  email: 'a@example.com',
  challengeId: 'c',
  operation: emailOp,
};
export const emailEv: PassflowEvent = PassflowEvent.EmailVerificationRequired;
export const codePayload: PassflowEmailCodePayload = { challenge_id: 'c', otp: '123456' };
export const verified: Promise<PassflowAuthorizationResponse> = pf.verifyEmailCode(codePayload);

// Admin settings secrets: write-only app secret names, masked server settings values.
export const secretNames: readonly AppSecretName[] = APP_SECRET_NAMES;
export const secretName: AppSecretName = 'webpush_vapid_private_key';
export const masked: MaskedSecret = `${MASKED_SECRET_PREFIX}********`;
export const isMasked: boolean = isMaskedSecret(masked);
export const maskedErrorId: string = SETTINGS_MASKED_VALUE_UNKNOWN_ERROR_ID;
export const otpCodeSet: AppSettings['debug_otp_code_set'] = true;

// Held tenant writes: a lockable write's usual fields still read without narrowing, and the
// guard narrows to the held request.
export const groupId: Promise<string> = pf.tenant.createGroup('t', 'g').then((group) => group.id);
export const roleName: Promise<string> = pf.tenant.updateRole('t', 'r', 'n').then((role) => role.name);
export const invitation: Promise<RequestInviteLinkResponse> = pf.requestInviteLink({ email: 'a@example.com' });
export const inviteLink: Promise<string | undefined> = invitation.then((invite) => invite.link);
export const heldId: Promise<string | undefined> = pf.tenant
  .deleteTenant('t')
  .then((answer) => (isBankLockHeld(answer) ? answer.bank_lock_request.id : undefined));
export const stepUp: Promise<void> = pf.authRedirect({ acrValues: '2', maxAge: 600 });

// SSO: the settings block, the question by email, a company's login page and the start.
export const sso: Promise<AppSettingsSso | undefined> = pf.getAppSettings().then((settings) => settings.sso);
export const ssoPage: Promise<PassflowSsoLoginPage> = pf.ssoLoginPage('acme');
export const companyLogin: Promise<PassflowSsoCompanyLogin> = pf.ssoCompanyLogin('a@example.com');
export const companyConnection: Promise<string | undefined> = companyLogin.then((company) =>
  company.company_login === 'none' ? undefined : company.connection_id,
);
export const refusedConnection: string | undefined = refreshError.connection_id;
export const ssoPayload: PassflowSsoAuthPayload = { connection_id: 'acme', redirect_url: 'https://app.example.com' };
export const startSso = (): void => pf.ssoWithRedirect(ssoPayload);
export const ssoTenant: string | undefined = pf.getParsedTokens()?.access_token?.pf_sso?.tenant_id;
