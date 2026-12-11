import { jwt } from '../refresh/jwt';

export function sessionJwt(claims: Record<string, unknown> = {}) {
  return jwt({
    iss: 'https://api.passflow.cloud',
    aud: ['test-app-id'],
    sub: 'user-123',
    sid: 'session-c1',
    iat: 1_700_000_000,
    exp: 4_102_444_800,
    ...claims,
  });
}

export function accessJwt(claims: Record<string, unknown> = {}) {
  return sessionJwt({ jti: 'access-c1', type: 'access', ...claims });
}
