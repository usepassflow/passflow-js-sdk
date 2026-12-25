import { PassflowError } from '../api/model';
import type { ResponseInterceptorHost } from '../upgrade/axios-adapter';
import type { FetchLike } from '../upgrade/replay';

/** The person signed in to the hosted login page, as `POST /auth/session/info` answers. */
export interface HostedSessionInfo {
  sub: string;
  acr: string;
  amr: string[];
  methods: string[];
  /** Seconds, as answered. */
  authTime: number;
  /** Seconds, as answered. */
  expiresAt: number;
  /** The server's default login app. Absent when the server leaves `app_id` out. */
  appId?: string;
  /**
   * Who is signed in, to show on the page: the email, else the username, the phone number or the display
   * name. Not masked. Absent when the server sends none, as v0.182.1 and older do.
   */
  account?: string;
}

export type HostedSessionState =
  | { status: 'loading' }
  | { status: 'signed-in'; session: HostedSessionInfo }
  | { status: 'signed-out' }
  | { status: 'error'; error: PassflowError };

export interface HostedSession {
  /** What was read last. Synchronous. */
  readonly state: HostedSessionState;
  /** Reads `POST /auth/session/info`. Never rejects: a failure is the `error` state. */
  refresh(): Promise<HostedSessionState>;
  /**
   * One request to the Passflow server as the session's person, for the session's app
   * (`state.session.appId`). `path` starts with '/' and goes after the config's `url`. Resolves with
   * the raw `Response`; opens no step-up. Rejects with `error.hosted_session.unsupported`, and sends
   * nothing, when nobody is signed in, the session names no app, or the address is not the server's.
   */
  fetch(path: string, init?: RequestInit): Promise<Response>;
}

/** The server's 401 when the hosted session's cookie names no live session. */
export const HOSTED_SESSION_REQUIRED_ERROR_ID = 'error.api.hosted_session.required';
export const HOSTED_SESSION_UNSUPPORTED_ERROR_ID = 'error.hosted_session.unsupported';
export const HOSTED_SESSION_UNEXPECTED_TOKENS_ERROR_ID = 'error.hosted_session.unexpected_tokens';

/** `POST /auth/session/info` as answered. */
export type HostedSessionInfoWire = {
  sub: string;
  acr: string;
  amr?: string[];
  methods?: string[];
  auth_time: number;
  expires_at: number;
  app_id?: string;
  account?: string;
};

/** What `withAuth`, `attachAuth` and `createClient` add to requests for the Passflow server's origin. */
export interface HostedRequests {
  /** Adds the hosted session's headers and credentials. */
  headersFetch(next: FetchLike): FetchLike;
  /** Applies the 401 rule to the answers. */
  observeFetch(next: FetchLike): FetchLike;
  /** Both, on an axios instance. Returns a disposer. */
  attachAxios(host: ResponseInterceptorHost): () => void;
}

/** What the rest of the SDK uses. Internal. */
export interface HostedSessionCore extends HostedSession {
  readonly requests: HostedRequests;
  /** `state.session.appId`, only when signed in. */
  sessionAppId(): string | undefined;
  /** `state.session.sub`, only when signed in. */
  sessionSub(): string | undefined;
  setSignedOut(): void;
  /**
   * The one rule for which 401 ends the session. `ownBearer`: the request carried an `Authorization`
   * header, so an invalid token is that header's and says nothing about the cookie.
   */
  onUnauthorized(errorId: string | undefined, ownBearer: boolean): void;
  /** Reads the session a sign-in just made. Returns the error to reject with, or undefined when signed in. */
  refreshAfterSignIn(): Promise<PassflowError | undefined>;
  /** After a step-up commit: throws `UpgradeSessionChangedError` unless the same person is still signed in. */
  confirmAfterStepUp(startedWithSub: string | undefined): Promise<void>;
}

/** The error of a call that makes no sense while the session is the hosted cookie. */
export const unsupported = (call: string): PassflowError =>
  new PassflowError({
    id: HOSTED_SESSION_UNSUPPORTED_ERROR_ID,
    message: `${call} is not available here with hostedSession: true`,
    status: 0,
    location: call,
    time: new Date().toISOString(),
  });
