import { afterEach, describe, expect, test } from 'vitest';
import { Passflow } from '../../lib/passflow';
import { TEST_CONFIG, VALID_ACCESS_TOKEN, VALID_REFRESH_TOKEN } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const tenants = [{ id: 't1', name: 'Acme', roles: ['admin'], groups: [{ id: 'g1', name: 'Ops', roles: ['editor'] }] }];
const idToken = (claims: Record<string, unknown>) =>
  jwt({ sub: 'user-123', aud: ['test-app-id'], exp: 4102444800, iat: 1700000000, iss: 'test-issuer', ...claims });

/** Stores the tokens with one instance, then opens a new one: its constructor fills the cache from storage. */
function signedIn(id_token: string): Passflow {
  const first = new Passflow(TEST_CONFIG);
  first.setTokens({ access_token: VALID_ACCESS_TOKEN, refresh_token: VALID_REFRESH_TOKEN, id_token, scopes: ['openid'] });
  first.dispose();
  return new Passflow(TEST_CONFIG);
}

let passflow: Passflow | undefined;

afterEach(() => {
  passflow?.dispose();
  passflow = undefined;
  localStorage.clear();
});

describe('Passflow.getMembership', () => {
  test("returns the ID token's membership when the access token carries none", () => {
    passflow = signedIn(idToken({ tenants }));
    expect(passflow.getMembership()).toEqual({
      raw: tenants,
      tenants: [
        {
          tenant: { id: 't1', name: 'Acme' },
          roles: ['admin'],
          groups: [{ group: { id: 'g1', name: 'Ops' }, roles: ['editor'] }],
        },
      ],
    });
  });

  test('is undefined when neither token carries tenants', () => {
    passflow = signedIn(idToken({}));
    expect(passflow.getMembership()).toBeUndefined();
  });

  test('is undefined when signed out', () => {
    passflow = new Passflow(TEST_CONFIG);
    expect(passflow.getMembership()).toBeUndefined();
  });
});
