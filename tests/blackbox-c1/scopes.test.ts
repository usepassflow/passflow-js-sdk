import { expect, test } from 'vitest';
import { DEFAULT_SCOPES, MINIMAL_DEFAULT_SCOPES } from '../../lib/constants';
import { Passflow } from '../../lib/passflow';
import { MINIMAL_CONFIG, TEST_CREDENTIALS } from '../helpers/fixtures';
import { drive, modeHarness, SDK_APP } from '../helpers/oidc-harness';
import { body, harness } from '../helpers/pkce-harness';
import { accessJwt, sessionJwt } from './claims-fixture';

test('REQ-1 (R1): exports the exact full and minimal default scope lists', () => {
  expect(DEFAULT_SCOPES).toEqual(['openid', 'offline', 'email', 'profile', 'tenant:all']);
  expect(MINIMAL_DEFAULT_SCOPES).toEqual(['openid', 'offline']);
});

test('REQ-1 (R1): password sign-in without scope overrides sends the new defaults', async () => {
  const h = harness({ pkce: false });
  h.reply('/auth/login', {
    access_token: accessJwt(),
    id_token: sessionJwt(),
    refresh_token: sessionJwt({ jti: 'refresh-c1', type: 'refresh' }),
  });
  // The harness's own clients have configured scopes; construct one without that override.
  const sdk = new Passflow({
    ...MINIMAL_CONFIG,
    platform: h.platform,
    parseQueryParams: false,
    refreshCoordination: 'none',
  });

  try {
    const result = await drive(sdk.signIn(TEST_CREDENTIALS));
    expect(result).toMatchObject({ ok: true });
    const requests = h.wire('/auth/login');
    expect(requests.map((request) => body(request).scopes)).toEqual([['openid', 'offline', 'email', 'profile', 'tenant:all']]);
  } finally {
    sdk.dispose();
  }
});

test.each([
  { name: 'caller-supplied id', scopes: ['email', 'id', 'tenant:all'] },
  { name: 'caller-supplied oidc', scopes: ['profile', 'oidc', 'offline'] },
  { name: 'current scopes', scopes: ['profile', 'tenant:team-a', 'openid'] },
])('REQ-2 (R2): forwards $name in the OIDC authorization URL, adding only openid', async ({ scopes }) => {
  const h = modeHarness(SDK_APP);
  const result = await drive(h.sdk.authRedirect({ scopes: [...scopes] }));

  expect(result).toMatchObject({ ok: true });
  expect(
    h.navigations.map((destination) => {
      const url = new URL(destination);
      return { path: url.pathname, scope: url.searchParams.get('scope') };
    }),
  ).toEqual([{ path: '/oidc/authorize', scope: (scopes.includes('openid') ? scopes : ['openid', ...scopes]).join(' ') }]);
});
