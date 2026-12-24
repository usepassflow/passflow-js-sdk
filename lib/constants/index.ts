// A named import, not the default object: Rolldown (Vite 8) inlines a default-imported
// JSON module whole, which shipped every script and devDependency in dist.
// @ts-ignore - package.json is outside the TypeScript project
import { version } from '../../package.json';

export const APP_ID_HEADER_KEY = 'X-Passflow-Clientid';
export const AUTHORIZATION_HEADER_KEY = 'Authorization';
export const DEVICE_ID_HEADER_KEY = 'X-Passflow-DeviceId';
export const DEVICE_TYPE_HEADER_KEY = 'X-Passflow-DeviceType';
/** The anti-bot value of a covered sign-in request on a `human_only` app. */
export const ANTI_BOT_HEADER_KEY = 'X-Passflow-Anti-Bot';
/** Set to `1` on requests an agent tool sends (`PassflowAuthOptions.agentTool`). */
export const AGENT_TOOL_HEADER_KEY = 'X-Passflow-Agent-Tool';
/** A device-key proof (compact JWS) on sign-in and refresh requests, with `PassflowConfig.deviceKey`. */
export const DEVICE_PROOF_HEADER_KEY = 'X-Passflow-Device-Proof';
/**
 * Session calls with cookies send `1`: the server refuses them without the header and reads only that
 * it is there. The device verification page sends its own CSRF token in it.
 */
export const CSRF_HEADER_KEY = 'X-Passflow-CSRF';
/** The Fingerprint agent's `event_id` on `signIn` and `signUp`, when the app has Fingerprint on. */
export const FINGERPRINT_EVENT_HEADER_KEY = 'X-Passflow-Fingerprint-Event';
/** The Stytch telemetry id on `signIn` and `signUp`, when the app has Stytch on. */
export const STYTCH_TELEMETRY_HEADER_KEY = 'X-Passflow-Stytch-Telemetry';
/** The Castle request token on `signIn` and `signUp`, when the app has Castle on. */
export const CASTLE_REQUEST_TOKEN_HEADER_KEY = 'X-Passflow-Castle-Token';
/** The `action` a token provider receives; a reCAPTCHA score key must be executed with it. */
export const ANTI_BOT_ACTION = 'passflow_auth';

/**
 * SDK version from package.json.
 * Useful for debugging and logging version information.
 */
export const SDK_VERSION = version as string;

/**
 * The smallest useful set: an ID token (`openid`) and a refresh token (`offline`).
 */
export const MINIMAL_DEFAULT_SCOPES = ['openid', 'offline'];

/**
 * Default scopes used by the SDK: an ID token (`openid`) with the user's email (`email`), profile
 * claims (`profile`) and tenant membership (`tenant:all`, the `tenants` claim), and a refresh token
 * (`offline`). Profile data and tenant membership are in the ID token; the access token carries
 * them only when an app or resource claim list names them. The ID token carries profile claims
 * only with `profile`: an app that passes its own scope list without it gets none.
 */
export const DEFAULT_SCOPES = ['openid', 'offline', 'email', 'profile', 'tenant:all'];

export const PASSFLOW_CLOUD_URL = 'https://auth.passflow.cloud';
export const DEFAULT_GROUP_NAME = 'default';

// Popup configuration
export const POPUP_WIDTH = 500;
export const POPUP_HEIGHT = 600;
export const POPUP_POLL_INTERVAL_MS = 100;
export const POPUP_TIMEOUT_MS = 60000; // 60 seconds

// Token configuration
export const TOKEN_EXPIRY_BUFFER_SECONDS = 30; // Buffer time to consider token expired early

// Validation constraints
export const USERNAME_MIN_LENGTH = 3;
export const USERNAME_MAX_LENGTH = 30;
export const ERROR_MESSAGE_MAX_LENGTH = 200;
