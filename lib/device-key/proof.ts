/**
 * Device-key proofs: a compact JWS signed with ES256 by the browser's device key.
 *
 * Header `{"alg":"ES256","typ":"pf-device-proof+jwt","jwk":{kty,crv,x,y}}`, payload
 * `{"jti","ctr","did","use","iat"}`. WebCrypto's ECDSA signature is already the raw 64-byte
 * `r||s` form JWS uses. Pure functions: no storage, no network.
 *
 * @module device-key/proof
 */

/** What a proof is for: enrolling the key, a first-factor sign-in, a refresh, or a push approval step. */
export type DeviceProofUse = 'enrol' | 'sign_in' | 'refresh' | DevicePushProofUse;

/**
 * The push-approval uses: `push_enrol` registers this browser for push approvals, `push_info` reads
 * a pending approval, `push_approve` and `push_deny` answer it.
 */
export type DevicePushProofUse = 'push_enrol' | 'push_info' | 'push_approve' | 'push_deny';

/** The public half of the device key as a JWK, only the members the proof header carries. */
export type DevicePublicJwk = { kty: 'EC'; crv: 'P-256'; x: string; y: string };

export const DEVICE_PROOF_TYPE = 'pf-device-proof+jwt';

const ECDSA_SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;

/** Base64url without padding. */
export function base64UrlOfBytes(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Base64url without padding of the UTF-8 JSON of `value`. */
export function base64UrlOfJson(value: unknown): string {
  return base64UrlOfBytes(new TextEncoder().encode(JSON.stringify(value)));
}

export async function buildDeviceProof(input: {
  privateKey: CryptoKey;
  jwk: DevicePublicJwk;
  jti: string;
  ctr: number;
  did: string;
  use: DeviceProofUse;
  /** Unix seconds. */
  iat: number;
}): Promise<string> {
  const { kty, crv, x, y } = input.jwk;
  const header = base64UrlOfJson({ alg: 'ES256', typ: DEVICE_PROOF_TYPE, jwk: { kty, crv, x, y } });
  const payload = base64UrlOfJson({ jti: input.jti, ctr: input.ctr, did: input.did, use: input.use, iat: input.iat });
  const signingInput = `${header}.${payload}`;
  const signature = await crypto.subtle.sign(ECDSA_SIGN, input.privateKey, new TextEncoder().encode(signingInput));
  return `${signingInput}.${base64UrlOfBytes(new Uint8Array(signature))}`;
}

/** The server's refresh challenge of a refresh token: base64url (no padding) SHA-256 of its UTF-8 bytes. */
export async function refreshChallengeOf(refreshToken: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(refreshToken));
  return base64UrlOfBytes(new Uint8Array(digest));
}

/**
 * The `jti` the server expects in a `push_info`, `push_deny` or `push_approve` proof: base64url
 * (no padding) of SHA-256 of the UTF-8 bytes of `challengeId + "\n" + number`. `number` is empty
 * for info and deny, and the number the user typed for approve.
 */
export async function pushChallengeOf(challengeId: string, number = ''): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${challengeId}\n${number}`));
  return base64UrlOfBytes(new Uint8Array(digest));
}
