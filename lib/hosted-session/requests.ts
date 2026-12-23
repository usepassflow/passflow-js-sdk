import { APP_ID_HEADER_KEY, DEVICE_ID_HEADER_KEY } from '../constants';
import { type AxiosRequestLike, axiosUrl, isRequest, outgoingHeaders } from '../upgrade/attach-token';
import type { ResponseInterceptorHost } from '../upgrade/axios-adapter';
import { markSentBy } from '../upgrade/markers';
import type { FetchLike } from '../upgrade/replay';
import { normaliseUrl } from '../upgrade/snapshot';
import type { HostedSessionCore } from './types';

/** The server refuses a cookie request without proof of the same origin; only its presence is read. */
const CSRF_HEADER_KEY = 'X-Passflow-CSRF';

type HeaderBag = { has(name: string): boolean; set(name: string, value: string): unknown };
type HeaderValues = { deviceId: string; appId?: string };
type SessionRule = Pick<HostedSessionCore, 'onUnauthorized'>;

/** Adds the headers of a cookie request that are absent: a caller's own value stays. */
export const addHostedHeaders = (headers: HeaderBag, { deviceId, appId }: HeaderValues): void => {
  if (!headers.has(CSRF_HEADER_KEY)) headers.set(CSRF_HEADER_KEY, '1');
  if (!headers.has(DEVICE_ID_HEADER_KEY)) headers.set(DEVICE_ID_HEADER_KEY, deviceId);
  if (appId && !headers.has(APP_ID_HEADER_KEY)) headers.set(APP_ID_HEADER_KEY, appId);
};

/** Whether `url`, resolved as the browser will (`<base href>` included), is on `origin`. */
const isOn = (origin: string, url: string): boolean => normaliseUrl(url).origin === origin;

const urlOf = (input: RequestInfo | URL): string =>
  isRequest(input) ? input.url : input instanceof URL ? input.href : String(input);

const errorIdOf = (body: unknown): string | undefined => {
  const id = (body as { error?: { id?: unknown } } | undefined | null)?.error?.id;
  return typeof id === 'string' ? id : undefined;
};

export const headersFetch =
  (next: FetchLike, serverOrigin: string, values: () => HeaderValues): FetchLike =>
  (input, init) => {
    if (!isOn(serverOrigin, urlOf(input))) return next(input, init);
    const headers = outgoingHeaders(input, init);
    addHostedHeaders(headers, values());
    return next(input, { ...init, headers, credentials: 'include' });
  };

/** Reads a 401's error id from a clone, so the caller can still read the body. */
export const observeFetch =
  (next: FetchLike, serverOrigin: string, session: SessionRule): FetchLike =>
  async (input, init) => {
    const response = await next(input, init);
    if (response.status === 401 && isOn(serverOrigin, urlOf(input))) {
      const body: unknown = await response
        .clone()
        .json()
        .catch(() => undefined);
      session.onUnauthorized(errorIdOf(body), outgoingHeaders(input, init).has('authorization'));
    }
    return response;
  };

/** An axios config's headers as a bag: `AxiosHeaders` as it is, a plain object by case-insensitive name. */
const axiosHeaderBag = (headers: unknown): HeaderBag => {
  const bag = headers as Partial<HeaderBag>;
  if (typeof bag.has === 'function' && typeof bag.set === 'function') return bag as HeaderBag;
  const plain = headers as Record<string, unknown>;
  return {
    has: (name) => Object.keys(plain).some((key) => key.toLowerCase() === name.toLowerCase() && plain[key] != null),
    set: (name, value) => {
      plain[name] = value;
    },
  };
};

type AxiosAnswer = { status?: number; data?: unknown };

export const attachHostedAxios = (
  host: ResponseInterceptorHost,
  serverOrigin: string,
  values: () => HeaderValues,
  session: SessionRule & Pick<HostedSessionCore, 'sessionSub'>,
): (() => void) => {
  const { request, response } = host.interceptors;
  const requestId = request?.use((config: AxiosRequestLike & { withCredentials?: boolean }) => {
    // Before the origin check: a declared backend elsewhere can ask for a step-up too.
    markSentBy(config, session.sessionSub());
    if (!isOn(serverOrigin, axiosUrl(config))) return config;
    config.headers ??= {};
    addHostedHeaders(axiosHeaderBag(config.headers), values());
    config.withCredentials = true;
    return config;
  });
  const judge = (answer: AxiosAnswer | undefined, config: AxiosRequestLike | undefined): void => {
    if (answer?.status === 401 && config && isOn(serverOrigin, axiosUrl(config))) {
      session.onUnauthorized(errorIdOf(answer.data), axiosHeaderBag(config.headers ?? {}).has('Authorization'));
    }
  };
  const responseId = response.use(
    // The client's own `validateStatus` can let a 401 resolve.
    (answer: AxiosAnswer & { config?: AxiosRequestLike }) => {
      judge(answer, answer.config);
      return answer;
    },
    (error: { response?: AxiosAnswer; config?: AxiosRequestLike } | undefined) => {
      judge(error?.response, error?.config);
      return Promise.reject(error);
    },
  );
  return () => {
    if (requestId !== undefined) request?.eject(requestId);
    response.eject(responseId);
  };
};
