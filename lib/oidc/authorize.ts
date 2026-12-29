/**
 * Start of the hosted sign-in: an OAuth 2.0 authorization-code request with PKCE
 * (RFC 7636, S256) to `{url}/oidc/authorize`, as a public client. The proof key, `state` and
 * `nonce` stay in this tab's sessionStorage for the page the redirect lands on.
 */
import { createPkcePair, hasWebCrypto, randomBase64Url } from '../pkce';
import { PassflowOidcError } from './errors';

export const OIDC_SLOT_STORAGE_KEY = 'passflow_oidc_pkce';
export const OIDC_SLOT_TIMEOUT_MS = 10 * 60 * 1000;

/** What this tab keeps for its landing. One per tab: a newer start overwrites it. */
export type OidcSlot = {
  verifier: string;
  state: string;
  nonce?: string;
  clientId: string;
  redirectUri: string;
  /** The scope list sent to `/oidc/authorize`. */
  scopes: string[];
  expiresAt: number;
  /** The caller's own `state`, given back on `SignIn`. Never sent. */
  appState?: string;
};

/**
 * Origin and pathname of a URL, compared as equal when they name the same place: URL parsing
 * lower-cases scheme and host and drops a default port; a trailing slash is dropped here. A value
 * that is not a URL is returned as it is.
 */
export const normaliseUrl = (value: string): string => {
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.host}${url.pathname.replace(/\/+$/, '')}`;
  } catch {
    return value;
  }
};

/**
 * Builds the slot and the authorize URL, and writes the slot. Nothing navigates here.
 *
 * @throws PassflowOidcError `SECURE_CONTEXT_REQUIRED` without Web Crypto, `STORAGE_UNAVAILABLE`
 * when sessionStorage cannot be written
 */
export const startOidcAuthorization = async (options: {
  url: string;
  clientId: string;
  redirectUri: string;
  scopes: string[];
  /** Sent as `acr_values` when given. */
  acrValues?: string;
  /** Sent as `max_age` when given. */
  maxAge?: number;
  /** Sent as `prompt` when given. */
  prompt?: 'create';
  /** Sent as `connection` when given. */
  connection?: string;
  /** The caller's own `state`, stored for the landing. */
  appState?: string;
}): Promise<string> => {
  if (!hasWebCrypto()) {
    throw new PassflowOidcError(
      'SECURE_CONTEXT_REQUIRED',
      'Sign-in needs the Web Crypto API, which is available only in a secure context (https or localhost)',
    );
  }

  // Without `openid` the code exchange returns no ID token.
  const scopes = options.scopes.includes('openid') ? [...options.scopes] : ['openid', ...options.scopes];
  const pkce = await createPkcePair();
  const slot: OidcSlot = {
    verifier: pkce.verifier,
    state: randomBase64Url(),
    nonce: randomBase64Url(),
    clientId: options.clientId,
    redirectUri: options.redirectUri,
    scopes,
    expiresAt: Date.now() + OIDC_SLOT_TIMEOUT_MS,
    ...(options.appState ? { appState: options.appState } : {}),
  };

  try {
    sessionStorage.setItem(OIDC_SLOT_STORAGE_KEY, JSON.stringify(slot));
  } catch {
    throw new PassflowOidcError('STORAGE_UNAVAILABLE', 'Sign-in needs sessionStorage, which cannot be written here');
  }

  const authorize = new URL(`${options.url.replace(/\/+$/, '')}/oidc/authorize`);
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: slot.clientId,
    redirect_uri: slot.redirectUri,
    scope: scopes.join(' '),
    state: slot.state,
    code_challenge: pkce.challenge,
    code_challenge_method: 'S256',
    ...(slot.nonce ? { nonce: slot.nonce } : {}),
    ...(options.acrValues ? { acr_values: options.acrValues } : {}),
    ...(options.maxAge !== undefined ? { max_age: String(options.maxAge) } : {}),
    ...(options.prompt ? { prompt: options.prompt } : {}),
    ...(options.connection ? { connection: options.connection } : {}),
  }).toString();
  return authorize.toString();
};
