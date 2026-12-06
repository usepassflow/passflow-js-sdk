/**
 * Shared fixtures and a capturing axios adapter for the bank-lock tests.
 *
 * The adapter is set on the API client's private axios instance, so the real AxiosClient
 * interceptors run and the test sees the request config axios would send.
 */
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import type { BankLockKey, BankLockKeyStart, BankLockRequest, BankLockRequestList, BankLockSignStart } from '../../lib';

export type Captured = InternalAxiosRequestConfig;

export type Answer = { status: number; data?: unknown; headers?: Record<string, string> };

/** Builds an adapter that records every request and answers with `answer(config)`. */
export const recordingAdapter = (
  requests: Captured[],
  answer: (config: Captured) => Answer = () => ({ status: 200, data: {} }),
): AxiosAdapter => {
  return async (config) => {
    requests.push(config);
    const { status, data, headers = {} } = answer(config);
    const response = {
      config,
      data,
      headers: new AxiosHeaders({ 'content-type': 'application/json', ...headers }),
      status,
      statusText: '',
    };
    if (status >= 400) {
      throw new AxiosError(`Request failed with status code ${status}`, AxiosError.ERR_BAD_REQUEST, config, {}, response);
    }
    return response;
  };
};

/** Points a client's private axios instance at a recording adapter. */
export const capture = (client: object, answer?: (config: Captured) => Answer): Captured[] => {
  const requests: Captured[] = [];
  (
    client as unknown as { axiosClient: { instance: { defaults: { adapter: unknown } } } }
  ).axiosClient.instance.defaults.adapter = recordingAdapter(requests, answer);
  return requests;
};

/** Method, path (still URL-encoded), query string and origin of a captured request. */
export const where = (config: Captured) => {
  const url = new URL(axios.getUri(config));
  return { method: (config.method ?? '').toUpperCase(), path: url.pathname, search: url.search, origin: url.origin };
};

/** The parsed JSON body of a captured request, or undefined when none was sent. */
export const bodyOf = (config: Captured): unknown => {
  if (config.data === undefined || config.data === null || config.data === '') return undefined;
  return typeof config.data === 'string' ? JSON.parse(config.data) : config.data;
};

/** Header lookup by case-insensitive name. */
export const headerOf = (config: Captured, name: string): unknown => {
  const headers = config.headers as unknown as Record<string, unknown> & { toJSON?: () => Record<string, unknown> };
  const plain = typeof headers?.toJSON === 'function' ? headers.toJSON() : headers;
  const entry = Object.entries(plain ?? {}).find(([key]) => key.toLowerCase() === name.toLowerCase());
  return entry?.[1];
};

export const errorBody = (id: string, status: number, message = 'refused') => ({
  error: { id, message, status, location: '', time: '2026-12-06T00:00:00Z' },
});

export const STEP_UP_HEADER_VETO = 'Bearer error="insufficient_user_authentication", acr_values="2"';
export const STEP_UP_HEADER_KEY = 'Bearer error="insufficient_user_authentication", acr_values="2", max_age=600';

export const TENANT = 'tenant-1';
export const REQUEST_ID = 'req-1';

/** A bank-lock request as the app routes answer it (all contract fields). */
export const sampleRequest = (): BankLockRequest => ({
  id: REQUEST_ID,
  tenant_id: TENANT,
  action: 'role.delete',
  kind: 'role.delete',
  entry: 'app',
  state: 'signing',
  requested_by: { kind: 'user', user_id: 'user-req', email: 'req@example.test' },
  created_at: '2026-12-06T10:00:00Z',
  expires_at: '2026-12-07T10:00:00Z',
  payload: {
    args: { role_id: 'role-9', name: 'billing' },
    entry: 'app',
    kind: 'role.delete',
    requested_by: { app_id: 'app-1', key_id: '', kind: 'user', login_id: 'login-1', user_id: 'user-req' },
    tenant_id: TENANT,
    version: 1,
  },
  payload_hash: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  signatures: [
    {
      user_id: 'user-a',
      email: 'a@example.test',
      credential_id: 'Y3JlZC1h',
      aaguid: 'cb69481e-8ff7-4039-93ec-0a2729a154a8',
      signed_at: '2026-12-06T10:05:00Z',
    },
  ],
  wait_seconds: 86400,
  execute_at: null,
  notices: [{ user_id: 'user-a', as: 'approver', sent: true, error: '' }],
  veto_user_ids: ['user-v'],
  veto_threshold: 1,
  veto_eligible: 1,
  vetoes: [],
  cancelled: null,
  result: null,
  finished_at: null,
  approval_url: 'https://app.example.test/bank-lock/tenant-1/req-1',
  viewer: { can_sign: true, signed: false, can_cancel: false, can_veto: true, vetoed: false },
});

/** A finished (vetoed, cancelled-by shape) request, to cover the nullable fields filled in. */
export const sampleClosedRequest = (): BankLockRequest => ({
  ...sampleRequest(),
  id: 'req-2',
  state: 'cancelled',
  entry: 'management',
  requested_by: { kind: 'management' },
  execute_at: '2026-12-07T10:00:00Z',
  vetoes: [{ user_id: 'user-v', at: '2026-12-06T11:00:00Z' }],
  cancelled: {
    by: { kind: 'user', user_id: 'user-req', email: 'req@example.test' },
    at: '2026-12-06T11:30:00Z',
    as: 'requester',
  },
  result: { status: 409, error: 'error.banklock.request.closed', reason: 'interrupted' },
  finished_at: '2026-12-06T11:30:00Z',
});

export const sampleList = (): BankLockRequestList => ({
  requests: [sampleRequest(), sampleClosedRequest()],
  next_cursor: 'cursor-2',
});

export const sampleSignStart = (): BankLockSignStart => ({
  public_key: {
    challenge: 'Y2hhbGxlbmdlLWJvdW5kLXRvLXBheWxvYWQ',
    timeout: 300000,
    rpId: 'app.example.test',
    allowCredentials: [
      { id: 'Y3JlZC1h', type: 'public-key', transports: ['usb', 'nfc'] },
      { id: 'Y3JlZC1i', type: 'public-key' },
    ],
    userVerification: 'required',
    hints: ['security-key'],
  },
  nonce: 'nonce-1',
  payload_hash: sampleRequest().payload_hash,
});

export const sampleKeyStart = (): BankLockKeyStart => ({
  public_key: {
    rp: { name: 'Passflow', id: 'app.example.test' },
    // Already base64url, straight from the server: must not be re-encoded.
    user: { id: 'dXNlci0xLWJhc2U2NHVybA', name: 'user@example.test', displayName: 'User One' },
    challenge: 'cmVnaXN0ZXItY2hhbGxlbmdl',
    pubKeyCredParams: [
      { type: 'public-key', alg: -7 },
      { type: 'public-key', alg: -257 },
    ],
    timeout: 300000,
    excludeCredentials: [{ id: 'b2xkLWtleQ', type: 'public-key', transports: ['usb'] }],
    authenticatorSelection: {
      authenticatorAttachment: 'cross-platform',
      residentKey: 'discouraged',
      requireResidentKey: false,
      userVerification: 'required',
    },
    attestation: 'direct',
    hints: ['security-key'],
  },
});

export const sampleKey = (): BankLockKey => ({
  id: 'key-1',
  name: 'Desk key',
  aaguid: 'cb69481e-8ff7-4039-93ec-0a2729a154a8',
  description: 'YubiKey 5 NFC',
  usable: true,
  created_at: '2026-12-06T09:00:00Z',
  last_used_at: null,
});

export const assertionCredential = () => ({
  id: 'Y3JlZC1h',
  rawId: 'Y3JlZC1h',
  type: 'public-key' as const,
  response: {
    clientDataJSON: 'Y2xpZW50LWRhdGE',
    authenticatorData: 'YXV0aC1kYXRh',
    signature: 'c2lnbmF0dXJl',
    userHandle: 'dXNlci0x',
  },
  clientExtensionResults: {},
  authenticatorAttachment: 'cross-platform' as const,
});

export const attestationCredential = () => ({
  id: 'bmV3LWtleQ',
  rawId: 'bmV3LWtleQ',
  type: 'public-key' as const,
  response: {
    clientDataJSON: 'Y2xpZW50LWRhdGE',
    attestationObject: 'YXR0ZXN0YXRpb24',
    transports: ['usb' as const],
  },
  clientExtensionResults: {},
  authenticatorAttachment: 'cross-platform' as const,
});

/**
 * The query string of a captured request as a plain object. Parsed by hand, without the global
 * URLSearchParams (form encoding: `+` is a space).
 */
export const queryOf = (config: Captured): Record<string, string> => {
  const query: Record<string, string> = {};
  const decode = (part: string) => decodeURIComponent(part.replace(/\+/g, ' '));
  const search = where(config).search.replace(/^\?/, '');
  for (const pair of search.split('&')) {
    if (pair === '') continue;
    const at = pair.indexOf('=');
    const key = decode(at === -1 ? pair : pair.slice(0, at));
    query[key] = at === -1 ? '' : decode(pair.slice(at + 1));
  }
  return query;
};
