import { expect, test } from 'vitest';
import { M2MClient } from '../../lib/m2m';
import { jwt } from '../refresh/jwt';

test.each([
  { name: 'preserves the scope string verbatim', claims: { scope: 'write:reports read:users' } },
  { name: 'leaves scope undefined when omitted', claims: {} },
])('REQ-9 (R9): $name without synthesizing legacy claims', ({ claims }) => {
  const client = new M2MClient({
    url: 'https://auth.example.test',
    clientId: 'client-c1',
    clientSecret: 'fixture-only',
  });
  const token = jwt({
    iss: 'https://auth.example.test',
    sub: 'client-c1',
    client_id: 'client-c1',
    aud: ['reports'],
    type: 'm2m',
    iat: 1_700_000_000,
    exp: 4_102_444_800,
    ...claims,
  });

  const parsed = client.parseToken(token);

  expect(parsed.scope).toBe(claims.scope);
  expect(parsed).not.toHaveProperty('scopes');
  expect(parsed).not.toHaveProperty('token_type');
});
