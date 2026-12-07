/**
 * Held tenant writes: every write the bank lock can hold resolves with its usual answer on an
 * unlocked tenant, and with the 202 `{ bank_lock_request }` body on a locked one. The same request
 * goes out either way.
 *
 * Calls run through the public facade (`passflow.tenant.*`, `passflow.requestInviteLink`,
 * `passflow.deleteInvitation`), the real AxiosClient included, and stop at a recording adapter.
 */
import axios from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { type BankLockRequest, isBankLockHeld, Passflow, type Tokens } from '../../lib';
import { type Answer, bodyOf, type Captured, recordingAdapter, sampleRequest, where } from '../helpers/bank-lock-fixtures';
import { TEST_CONFIG } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const CONFIG = {
  ...TEST_CONFIG,
  url: 'https://passflow.example.test',
  keyStoragePrefix: '',
  parseQueryParams: false,
  refreshCoordination: 'none' as const,
};

const T = 'tenant-1';
const G = 'group-1';
const U = 'user-9';
const R = 'role-1';
const TENANT = `/user/tenant/${T}`;

const STATUS_OK = { status: 'ok' };
const GROUP = { id: G, name: 'Engineering', updated_at: '2026-12-07T00:00:00Z', created_at: '2026-12-07T00:00:00Z' };
const ROLE = { id: R, tenant_id: T, name: 'billing' };
const INVITE_LINK = { link: 'https://app.example.test/invite/tok', token: 'tok' };
// The server's real answer to DELETE /user/invite/{id} (ServeOK).
const INVITE_DELETED = { status: 'ok' };

type HeldCase = {
  name: string;
  call: (passflow: Passflow) => Promise<unknown>;
  method: string;
  path: string;
  body: unknown;
  usual: unknown;
};

const cases: HeldCase[] = [
  {
    name: 'tenant.updateTenant',
    call: (p) => p.tenant.updateTenant(T, 'Renamed'),
    method: 'PUT',
    path: TENANT,
    body: { name: 'Renamed' },
    usual: STATUS_OK,
  },
  {
    name: 'tenant.deleteTenant',
    call: (p) => p.tenant.deleteTenant(T),
    method: 'DELETE',
    path: TENANT,
    body: undefined,
    usual: STATUS_OK,
  },
  {
    name: 'tenant.deleteUserFromTenant',
    call: (p) => p.tenant.deleteUserFromTenant(T, U),
    method: 'DELETE',
    path: `${TENANT}/user/${U}`,
    body: undefined,
    usual: STATUS_OK,
  },
  {
    name: 'tenant.createGroup',
    call: (p) => p.tenant.createGroup(T, 'Engineering'),
    method: 'POST',
    path: `${TENANT}/group`,
    body: { name: 'Engineering' },
    usual: GROUP,
  },
  {
    name: 'tenant.updateGroup',
    call: (p) => p.tenant.updateGroup(T, G, 'Engineering'),
    method: 'PUT',
    path: `${TENANT}/group/${G}`,
    body: { name: 'Engineering' },
    usual: GROUP,
  },
  {
    name: 'tenant.deleteGroup',
    call: (p) => p.tenant.deleteGroup(T, G),
    method: 'DELETE',
    path: `${TENANT}/group/${G}`,
    body: undefined,
    usual: STATUS_OK,
  },
  {
    name: 'tenant.addUserToGroup',
    call: (p) => p.tenant.addUserToGroup(T, G, U, 'admin'),
    method: 'POST',
    path: `${TENANT}/group/${G}/add`,
    body: { user_id: U, role: 'admin' },
    usual: STATUS_OK,
  },
  {
    name: 'tenant.removeUserRolesFromGroup',
    call: (p) => p.tenant.removeUserRolesFromGroup(T, G, U, ['admin']),
    method: 'POST',
    path: `${TENANT}/group/${G}/remove_roles`,
    body: { user_id: U, roles: ['admin'] },
    usual: STATUS_OK,
  },
  {
    name: 'tenant.changeUserRoles',
    call: (p) => p.tenant.changeUserRoles(T, G, U, ['member']),
    method: 'POST',
    path: `${TENANT}/group/${G}/change`,
    body: { user_id: U, roles: ['member'] },
    usual: STATUS_OK,
  },
  {
    name: 'tenant.deleteUserFromGroup',
    call: (p) => p.tenant.deleteUserFromGroup(T, G, U),
    method: 'DELETE',
    path: `${TENANT}/group/${G}/${U}`,
    body: undefined,
    usual: STATUS_OK,
  },
  {
    name: 'tenant.createRoleForTenant',
    call: (p) => p.tenant.createRoleForTenant(T, 'billing'),
    method: 'POST',
    path: `${TENANT}/role`,
    body: { name: 'billing' },
    usual: ROLE,
  },
  {
    name: 'tenant.updateRole',
    call: (p) => p.tenant.updateRole(T, R, 'billing'),
    method: 'PUT',
    path: `${TENANT}/role/${R}`,
    body: { name: 'billing' },
    usual: ROLE,
  },
  {
    name: 'tenant.deleteRole',
    call: (p) => p.tenant.deleteRole(T, R),
    method: 'DELETE',
    path: `${TENANT}/role/${R}`,
    body: undefined,
    usual: STATUS_OK,
  },
  {
    name: 'tenant.invalidateInviteById',
    call: (p) => p.tenant.invalidateInviteById(T, G, 'inv-1'),
    method: 'DELETE',
    path: `${TENANT}/group/${G}/invite/inv-1`,
    body: undefined,
    usual: STATUS_OK,
  },
  {
    name: 'tenant.invalidateInviteByEmail',
    call: (p) => p.tenant.invalidateInviteByEmail(T, G, 'new@example.test'),
    method: 'DELETE',
    path: `${TENANT}/group/${G}/invite/email/new@example.test`,
    body: undefined,
    usual: STATUS_OK,
  },
  {
    name: 'requestInviteLink',
    call: (p) => p.requestInviteLink({ email: 'new@example.test', tenant: T, group: G, role: 'member' }),
    method: 'POST',
    path: '/user/invite',
    body: { email: 'new@example.test', tenant: T, group: G, role: 'member', send_to_email: true },
    usual: INVITE_LINK,
  },
  {
    name: 'deleteInvitation',
    call: (p) => p.deleteInvitation('inv-1'),
    method: 'DELETE',
    path: '/user/invite/inv-1',
    body: undefined,
    usual: INVITE_DELETED,
  },
];

const heldRequest = (): BankLockRequest => ({ ...sampleRequest(), action: 'tenant.update', state: 'created' });

let instance: Passflow | undefined;

/** A facade whose every axios instance answers through `answer`; tenant and invite requests are recorded. */
function boot(answer: (config: Captured) => Answer) {
  const all: Captured[] = [];
  const adapter = recordingAdapter(all, (config) => {
    if (config.url === '/app/settings') return { status: 200, data: { id: CONFIG.appId, pkce_enabled: false } };
    return answer(config);
  });
  const create = axios.create.bind(axios);
  vi.spyOn(axios, 'create').mockImplementation((config) => create({ ...config, adapter }));
  const passflow = new Passflow(CONFIG);
  instance = passflow;
  passflow.setTokens(pair());
  const writes = () =>
    all.filter((config) => {
      const { path } = where(config);
      return path.startsWith('/user/tenant') || path.startsWith('/user/invite');
    });
  return { passflow, writes };
}

const pair = (): Tokens => ({
  access_token: jwt({ sub: 'user-1', sid: 's1', exp: 4_102_444_800, iat: 1_700_000_000, acr: '1', type: 'access' }),
  refresh_token: jwt({ sub: 'user-1', sid: 's1', exp: 4_102_444_800, iat: 1_700_000_000, type: 'refresh' }),
  scopes: TEST_CONFIG.scopes,
});

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  instance?.dispose();
  instance = undefined;
  vi.restoreAllMocks();
});

describe('held tenant writes', () => {
  test('covers all 17 writes the bank lock can hold', () => {
    expect(new Set(cases.map((c) => c.name)).size).toBe(17);
  });

  test.each(cases)('$name resolves with its usual answer on an unlocked tenant', async (c) => {
    const { passflow, writes } = boot(() => ({ status: 200, data: c.usual }));

    const answer = await c.call(passflow);

    expect(answer).toEqual(c.usual);
    expect(isBankLockHeld(answer)).toBe(false);
    expect(writes()).toHaveLength(1);
    expect(where(writes()[0])).toMatchObject({ method: c.method, path: c.path });
    expect(bodyOf(writes()[0])).toEqual(c.body);
  });

  test.each(cases)('$name resolves with the held request on a 202', async (c) => {
    const request = heldRequest();
    const { passflow, writes } = boot(() => ({
      status: 202,
      data: { bank_lock_request: request },
      headers: { location: `/user/bank-lock/tenants/${T}/requests/${request.id}` },
    }));

    const answer = await c.call(passflow);

    expect(isBankLockHeld(answer)).toBe(true);
    if (!isBankLockHeld(answer)) throw new Error('unreachable');
    expect(answer.bank_lock_request).toEqual(request);
    expect(answer.bank_lock_request.id).toBe(request.id);
    expect(writes()).toHaveLength(1);
    expect(where(writes()[0])).toMatchObject({ method: c.method, path: c.path });
    expect(bodyOf(writes()[0])).toEqual(c.body);
  });
});

describe('deleteInvitation', () => {
  test("resolves with the server's { status: 'ok' } body", async () => {
    const { passflow } = boot(() => ({ status: 200, data: INVITE_DELETED }));

    const answer = await passflow.deleteInvitation('inv-1');

    expect(answer.status).toBe('ok');
    expect(answer).toEqual({ status: 'ok' });
  });
});

describe('isBankLockHeld', () => {
  test.each([
    ['null', null],
    ['undefined', undefined],
    ['a string', 'held'],
    ['a number', 202],
    ['a usual status answer', { status: 'ok' }],
    ['a null request', { bank_lock_request: null }],
    ['a string request', { bank_lock_request: 'req-1' }],
  ])('is false for %s', (_, value) => {
    expect(isBankLockHeld(value)).toBe(false);
  });

  test('is true for an answer carrying a request', () => {
    expect(isBankLockHeld({ bank_lock_request: heldRequest() })).toBe(true);
  });
});
