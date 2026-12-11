import { expect, test } from 'vitest';
import { parseMembership, type TenantClaim } from '../../lib/token/membership';
import { harness } from '../helpers/pkce-harness';
import { accessJwt, sessionJwt } from './claims-fixture';

const north: TenantClaim = {
  id: 'north',
  name: 'North',
  roles: ['owner', 'billing'],
  groups: [
    { id: 'engineering', name: 'Engineering', roles: ['maintainer'] },
    { id: 'support', name: 'Support', roles: [] },
  ],
};
const south: TenantClaim = { id: 'south', name: 'South', roles: [], groups: [] };

const northMembership = {
  tenant: { id: 'north', name: 'North' },
  roles: ['owner', 'billing'],
  groups: [
    { group: { id: 'engineering', name: 'Engineering' }, roles: ['maintainer'] },
    { group: { id: 'support', name: 'Support' }, roles: [] },
  ],
};
const southMembership = { tenant: { id: 'south', name: 'South' }, roles: [], groups: [] };

const legacyMembership = {
  north: {
    tenant_id: 'north',
    tenant_name: 'North',
    tenant_roles: ['owner'],
    root_group_id: 'root-north',
    groups: {},
    group_names: {},
  },
};

test('REQ-3 (R3): parsed session tokens expose canonical claims unchanged', () => {
  const { sdk } = harness();
  const identity = {
    given_name: 'Ari',
    family_name: 'Vale',
    preferred_username: 'avale',
    email: 'ari@example.test',
    email_verified: false,
    phone_number: '+12025550123',
    phone_number_verified: true,
    acr: 'urn:passflow:strong',
    amr: ['pwd', 'otp'],
    auth_time: 1_699_999_900,
  };
  const access = { scope: 'openid tenant:north profile', client_id: 'test-app-id' };
  sdk.setTokens({ access_token: accessJwt(access), id_token: sessionJwt(identity) });

  const parsed = sdk.getParsedTokens();

  expect(parsed?.id_token).toMatchObject(identity);
  expect(parsed?.access_token).toMatchObject(access);
});

test('REQ-4 (R4): maps flat tenants and child groups without legacy fields', () => {
  expect(parseMembership([north, south])).toStrictEqual({
    raw: [north, south],
    tenants: [northMembership, southMembership],
  });
});

test('REQ-4 (R4): an empty claim becomes empty raw and normalized lists', () => {
  expect(parseMembership([])).toStrictEqual({ raw: [], tenants: [] });
});

test('REQ-5 (R5): parses flat tenants into access-token membership', () => {
  const { sdk } = harness();
  sdk.setTokens({ access_token: accessJwt({ tenants: [north] }) });

  expect(sdk.getParsedTokens()?.access_token?.membership).toStrictEqual({
    raw: [north],
    tenants: [northMembership],
  });
});

test('REQ-5 (R5): an invite gets no membership even when both claim shapes are present', () => {
  const { sdk } = harness();
  const invite = accessJwt({
    type: 'invite',
    email: 'invitee@example.test',
    inviter_id: 'inviter-c1',
    inviter_name: 'Inviter',
    redirect_url: 'https://app.example/callback',
    tenant_name: 'North',
    passflow_tm: legacyMembership,
    tenants: [north],
  });
  sdk.setTokens({ access_token: invite });

  const parsed = sdk.getParsedTokens()?.access_token;

  // An absent or rejected token would make the membership assertion pass vacuously.
  expect(parsed?.type).toBe('invite');
  expect(parsed?.membership).toBeUndefined();
});

test('REQ-5 (R5): an access token with only the legacy claim gets no membership', () => {
  const { sdk } = harness();
  sdk.setTokens({ access_token: accessJwt({ passflow_tm: legacyMembership }) });

  const parsed = sdk.getParsedTokens()?.access_token;

  expect(parsed?.type).toBe('access');
  expect(parsed?.membership).toBeUndefined();
});

test.each([
  {
    name: 'prefers ID membership over different access membership',
    tokens: { id_token: sessionJwt({ tenants: [north] }), access_token: accessJwt({ tenants: [south] }) },
    expected: { raw: [north], tenants: [northMembership] },
  },
  {
    name: 'returns ID membership when access omits tenants',
    tokens: { id_token: sessionJwt({ tenants: [north] }), access_token: accessJwt() },
    expected: { raw: [north], tenants: [northMembership] },
  },
  {
    name: 'falls back to access membership when ID omits tenants',
    tokens: { id_token: sessionJwt(), access_token: accessJwt({ tenants: [south] }) },
    expected: { raw: [south], tenants: [southMembership] },
  },
  {
    name: 'falls back to access membership when the ID token is absent',
    tokens: { access_token: accessJwt({ tenants: [south] }) },
    expected: { raw: [south], tenants: [southMembership] },
  },
  {
    name: 'returns undefined when both tokens omit tenants',
    tokens: { id_token: sessionJwt(), access_token: accessJwt() },
    expected: undefined,
  },
])('REQ-6 (R6): $name', ({ tokens, expected }) => {
  const { sdk } = harness();
  sdk.setTokens(tokens);

  expect(sdk.getMembership()).toStrictEqual(expected);
});

test('REQ-6 (R6): returns undefined without a session', () => {
  const { sdk } = harness();

  expect(sdk.getMembership()).toBeUndefined();
});
