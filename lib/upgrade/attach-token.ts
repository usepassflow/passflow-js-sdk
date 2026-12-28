/**
 * Adds the signed-in user's access token to a request bound for an allowed origin, for `withAuth`
 * (fetch) and for `attachAuth` / `createClient` (axios). One rule for all of them:
 *
 * - Allowed means the page's own origin (`location.origin`) or one the developer listed, compared
 *   exactly as scheme, host and port: no prefix or substring match. A relative URL resolves as the
 *   browser does it, `<base href>` included.
 * - A cookie session has no access token in the page: the request goes with credentials and
 *   `X-Passflow-CSRF: 1` instead. The caller's own `credentials` and header stay.
 * - A request that already carries an `Authorization` header goes out untouched, and so does one to
 *   any other origin, or one sent with no session to add: signed out, a JSON session whose refresh
 *   failed, or a BFF session, which keeps no access token in the page. A cookie session goes on
 *   after a failed refresh unless that ended it.
 * - In a cookie or BFF tab whose session has ended the reader rejects, and the request is not sent: the
 *   browser would add cookies that may be another user's.
 */

import { CSRF_HEADER_KEY } from '../constants';
import type { FetchLike } from './replay';
import { normaliseUrl } from './snapshot';

/** What `withAuth`, `attachAuth` and `createClient` accept. */
export type WithAuthOptions = {
  /**
   * Origins besides the page's own that receive the access token, for example
   * `['https://api.example.com']`. Each entry is reduced to its origin; anything that is not a URL
   * throws when the wrapper or interceptor is built.
   */
  origins?: readonly string[];
};

/** What the reader answers for a signed-in cookie session, in place of a token. */
export const COOKIE_SESSION = Symbol('cookie session');

type SessionCredential = string | typeof COOKIE_SESSION | undefined;

/** Reads the access token, refreshed first when it has expired, `COOKIE_SESSION`, or `undefined`. */
export type AccessTokenReader = () => Promise<SessionCredential>;

/** The page's origin, or `undefined` outside a browser page (SSR, React Native, an opaque origin). */
const pageOrigin = (): string | undefined => {
  const origin = typeof location === 'undefined' ? undefined : location.origin;
  return origin && origin !== 'null' ? origin : undefined;
};

/**
 * An `origins` entry reduced to its origin. A scheme with no real origin (`capacitor:`, `file:`, a
 * custom app scheme) reduces to `"null"`, which every opaque URL shares, so it is refused.
 */
const listedOrigin = (entry: string): string => {
  const origin = new URL(entry).origin;
  if (origin === 'null') {
    throw new Error(`Passflow: "${entry}" has no origin a request can be matched against; list http(s) origins only.`);
  }
  return origin;
};

/**
 * The token or cookie session to send with a request to `url` that has, or has not, its own `Authorization` header:
 * the shared decision behind every surface.
 */
export const createTokenDecision = (readAccessToken: AccessTokenReader, options?: WithAuthOptions) => {
  const listed = (options?.origins ?? []).map(listedOrigin);

  return (url: string, hasAuthorization: boolean): Promise<SessionCredential> => {
    if (hasAuthorization) return Promise.resolve(undefined);
    const { origin } = normaliseUrl(url);
    if (origin === undefined || (origin !== pageOrigin() && !listed.includes(origin))) return Promise.resolve(undefined);
    return readAccessToken();
  };
};

export const isRequest = (input: RequestInfo | URL): input is Request =>
  typeof Request !== 'undefined' && input instanceof Request;

/**
 * The headers the request will go out with. As in `fetch`, `init.headers` replaces a `Request`'s
 * own headers when it is given.
 */
export const outgoingHeaders = (input: RequestInfo | URL, init: RequestInit | undefined): Headers =>
  new Headers(init?.headers !== undefined ? init.headers : isRequest(input) ? input.headers : undefined);

export const withAccessToken = (next: FetchLike, readAccessToken: AccessTokenReader, options?: WithAuthOptions): FetchLike => {
  const decide = createTokenDecision(readAccessToken, options);

  return async (input, init) => {
    const url = isRequest(input) ? input.url : input instanceof URL ? input.href : String(input);
    const headers = outgoingHeaders(input, init);
    const token = await decide(url, headers.has('authorization'));
    if (!token) return next(input, init);

    if (token === COOKIE_SESSION) {
      if (!headers.has(CSRF_HEADER_KEY)) headers.set(CSRF_HEADER_KEY, '1');
      // A `Request` always has a value, and only `omit` cannot be its default.
      const credentials = init?.credentials ?? (isRequest(input) && input.credentials === 'omit' ? 'omit' : 'include');
      return next(input, { ...init, headers, credentials });
    }

    headers.set('authorization', `Bearer ${token}`);
    return next(input, { ...init, headers });
  };
};

/** The subset of an axios request config the request interceptor reads and writes. */
export type AxiosRequestLike = {
  url?: string;
  baseURL?: string;
  allowAbsoluteUrls?: boolean;
  headers?: unknown;
  withCredentials?: boolean;
};

type HeaderBag = {
  has?: (name: string) => boolean;
  set?: (name: string, value: string) => unknown;
  [name: string]: unknown;
};

/**
 * The URL axios will send, joined as its `buildFullPath` does: onto `baseURL` when `url` is relative,
 * and also when it is absolute but `allowAbsoluteUrls` is `false`.
 */
export const axiosUrl = (config: AxiosRequestLike): string => {
  const url = config.url ?? '';
  const absolute = /^([a-z][a-z\d+\-.]*:)?\/\//i.test(url);
  if (!config.baseURL || (absolute && config.allowAbsoluteUrls !== false)) return url;
  return url ? `${config.baseURL.replace(/\/?\/$/, '')}/${url.replace(/^\/+/, '')}` : config.baseURL;
};

const hasHeader = (headers: HeaderBag | undefined, name: string): boolean => {
  if (!headers) return false;
  if (typeof headers.has === 'function') return headers.has(name);
  return Object.keys(headers).some((key) => key.toLowerCase() === name.toLowerCase() && headers[key] != null);
};

const setHeader = (config: AxiosRequestLike, name: string, value: string): void => {
  const headers = config.headers as HeaderBag | undefined;
  if (headers && typeof headers.set === 'function') {
    headers.set(name, value);
  } else {
    config.headers = { ...(headers ?? {}), [name]: value };
  }
};

/** An axios request interceptor that adds the access token under the same rule as `withAccessToken`. */
export const axiosAccessTokenInterceptor = (readAccessToken: AccessTokenReader, options?: WithAuthOptions) => {
  const decide = createTokenDecision(readAccessToken, options);

  return async <T extends AxiosRequestLike>(config: T): Promise<T> => {
    const headers = config.headers as HeaderBag | undefined;
    const token = await decide(axiosUrl(config), hasHeader(headers, 'Authorization'));
    if (!token) return config;

    if (token === COOKIE_SESSION) {
      if (!hasHeader(headers, CSRF_HEADER_KEY)) setHeader(config, CSRF_HEADER_KEY, '1');
      config.withCredentials ??= true;
    } else {
      setHeader(config, 'Authorization', `Bearer ${token}`);
    }
    return config;
  };
};
