import type { AntiBotProviderName, AppSettings } from '../api/model';

/** The covered call an anti-bot value is produced for. */
export type AntiBotOperation =
  | 'sign-in'
  | 'sign-up'
  | 'passwordless.start'
  | 'passkey.register'
  | 'passkey.authenticate'
  | 'security-key.register'
  | 'security-key.authenticate'
  | 'password-reset.send'
  | 'recovery.start'
  | 'recovery.request-admin'
  | 'federated.start'
  | 'sso.start'
  | 'session.exchange'
  | 'device.authenticate'
  | 'device.passkey.start';

/** What a token provider is asked for. `action` is always `'passflow_auth'`. */
export type AntiBotTokenContext = {
  action: 'passflow_auth';
  operation: AntiBotOperation;
  /**
   * The provider whose widget to run: the app's own provider, or the one a 403 from the server's
   * attack protection names. Set on every call the SDK makes.
   */
  provider?: Exclude<AntiBotProviderName, 'builtin'>;
  /** The provider's public site key, when the app settings or the server's 403 give one. */
  siteKey?: string;
};

/**
 * The customer's own anti-bot provider (Turnstile, hCaptcha, reCAPTCHA): resolves with a token
 * the server verifies with that provider. A function with no parameters is accepted too.
 */
export type AntiBotTokenProvider = (context: AntiBotTokenContext) => Promise<string>;

/** The device verification page's context for `POST /oidc/device/anti-bot/challenge`. */
export type AntiBotDeviceContext = { userCode: string; csrfToken: string };

/** The bot mode and provider an anti-bot value is produced for. */
export type AntiBotAppSettings = Pick<AppSettings, 'bot_mode' | 'anti_bot'>;

export type AntiBotTokenRequest = {
  operation: AntiBotOperation;
  /** Email, username or phone, sent with the challenge request; used by the server for difficulty only. */
  identifier?: string;
  /** Bot mode and provider when not this app's `/app/settings` (the device page: `/oidc/device/info`). */
  settings?: AntiBotAppSettings;
  device?: AntiBotDeviceContext;
};
