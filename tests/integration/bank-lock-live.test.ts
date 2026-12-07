/**
 * Bank lock calls of a signed-in tenant owner against a running Passflow server.
 *
 * Opt-in: set INTEGRATION_TEST_BANK_LOCK_URL to the server's URL and INTEGRATION_TEST_BANK_LOCK to
 * 'on' or 'off' (whether that server has bank lock configured); INTEGRATION_TEST_MANAGEMENT_KEY when it
 * differs from the in-memory config's. The user signs up with a password (a level-1 session) and is made
 * owner of a new tenant through the management API.
 *
 * Held write (needs INTEGRATION_TEST_BANK_LOCK='on' and INTEGRATION_TEST_BANK_LOCK_SEED): the seed is a
 * shell command run with TENANT_ID set to the new tenant's id. It must turn the bank lock on for that
 * tenant with `tenant.update` held (no wait), for example by writing its `bank_lock_settings` row (the
 * server keeps running; a restart drops the SDK's open connections), and return once it is on. Turning a lock on through the API
 * needs two approvers with attested hardware keys, which a test cannot provide.
 */
import { execSync } from 'node:child_process';
import { describe, expect, test } from 'vitest';
import { isBankLockHeld } from '../../lib/api/bank-lock';
import { PassflowBankLockStepUpRequiredError, PassflowError } from '../../lib/api/model';
import { Passflow } from '../../lib/passflow';
import { parseToken, TokenType } from '../../lib/token';

const url = process.env.INTEGRATION_TEST_BANK_LOCK_URL;
const managementKey = process.env.INTEGRATION_TEST_MANAGEMENT_KEY ?? 'test-management-key';
const bankLock = process.env.INTEGRATION_TEST_BANK_LOCK === 'on' ? 'on' : 'off';
const seed = process.env.INTEGRATION_TEST_BANK_LOCK_SEED;

async function management(path: string, body: unknown): Promise<any> {
  const response = await fetch(`${url}/management${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Passflow-Key': managementKey },
    body: JSON.stringify(body),
  });
  expect(response.status).toBe(200);
  return response.json();
}

async function createPasswordApp(): Promise<string> {
  // XHR sends the jsdom document's origin; tests/setup.ts mocks window.location to another one.
  const origins = [...new Set([window.location.origin, new URL(document.URL).origin])];
  const app = await management('/apps/', {
    name: `sdk-bank-lock-${Date.now()}`,
    type: 'spa',
    active: true,
    offline: true,
    registration_allowed: true,
    redirect_urls: [window.location.origin],
    origins,
    auth_strategies: [{ type: 'internal', strategy: { identity: 'email', challenge: 'password', transport: 'none' } }],
  });
  return app.id;
}

async function signedInOwner(): Promise<{ passflow: Passflow; tenantId: string }> {
  const appId = await createPasswordApp();
  const passflow = new Passflow({
    url,
    appId,
    keyStoragePrefix: `bank-lock-${Date.now()}`,
    parseQueryParams: false,
    refreshCoordination: 'none',
    scopes: ['id', 'offline', 'email', 'openid'],
  });
  await passflow.signUp({ user: { email: `bank-lock-${Date.now()}@example.com`, password: `Aa1!${crypto.randomUUID()}` } });
  const access = passflow.getToken(TokenType.access_token);
  expect(access).toBeTruthy();
  const userId = parseToken(access as string).sub;

  const tenant = await management('/tenant', { name: `sdk-bank-lock-${Date.now()}` });
  const tenantId: string = tenant.tenant_id;
  const rootGroup: string = tenant.groups[0].id;
  await management(`/tenant/${tenantId}/group/${rootGroup}/add`, { user_id: userId, role: 'owner' });
  return { passflow, tenantId };
}

async function rejection(promise: Promise<unknown>): Promise<PassflowError> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(PassflowError);
  return error as PassflowError;
}

describe.skipIf(!url)(`bank lock against a live server (${bankLock})`, () => {
  test.runIf(bankLock === 'off')(
    'every call answers not configured',
    async () => {
      const { passflow, tenantId } = await signedInOwner();

      for (const call of [() => passflow.bankLock.listKeys(), () => passflow.bankLock.listRequests(tenantId)]) {
        const error = await rejection(call());
        expect(error).not.toBeInstanceOf(PassflowBankLockStepUpRequiredError);
        expect(error.status).toBe(501);
        expect(error.id).toBe('error.banklock.not_configured');
      }
    },
    30_000,
  );

  test.runIf(bankLock === 'on')(
    'empty lists, missing ids and step-up answers',
    async () => {
      const { passflow, tenantId } = await signedInOwner();

      await expect(passflow.bankLock.listKeys()).resolves.toEqual([]);
      await expect(passflow.bankLock.listRequests(tenantId)).resolves.toEqual({ requests: [], next_cursor: null });
      const closed = await passflow.bankLock.listRequests(tenantId, { open: false });
      expect(closed.requests).toEqual([]);

      const missingRequest = await rejection(passflow.bankLock.getRequest(tenantId, 'nope'));
      expect(missingRequest.status).toBe(404);
      expect(missingRequest.id).toBe('error.banklock.request.not_found');

      const veto = await rejection(passflow.bankLock.veto(tenantId, 'nope'));
      expect(veto).toBeInstanceOf(PassflowBankLockStepUpRequiredError);
      expect(veto.status).toBe(401);
      expect((veto as PassflowBankLockStepUpRequiredError).challenge.acrValues).toBe('2');

      const addKey = await rejection(passflow['bankLockApi'].addKeyStart('live test key'));
      expect(addKey).toBeInstanceOf(PassflowBankLockStepUpRequiredError);
      expect(addKey.status).toBe(403);
      expect(addKey.id).toBe('error.banklock.key.step_up_required');
      expect((addKey as PassflowBankLockStepUpRequiredError).challenge.maxAge).toBe(600);

      const missingKey = await rejection(passflow.bankLock.deleteKey('nope'));
      expect(missingKey.status).toBe(404);
      expect(missingKey.id).toBe('error.banklock.key.not_found');
    },
    30_000,
  );

  test.runIf(bankLock === 'on' && !!seed)(
    'a held tenant write resolves with the request and changes nothing',
    async () => {
      const { passflow, tenantId } = await signedInOwner();
      const before = await passflow.tenant.getTenantDetails(tenantId);

      execSync(seed as string, { env: { ...process.env, TENANT_ID: tenantId }, stdio: 'inherit' });

      const answer = await passflow.tenant.updateTenant(tenantId, 'renamed');
      expect(isBankLockHeld(answer)).toBe(true);
      if (!isBankLockHeld(answer)) throw new Error('unreachable');
      const request = answer.bank_lock_request;
      expect(request).toMatchObject({ tenant_id: tenantId, action: 'tenant.update', state: 'created', entry: 'app' });
      expect(request.viewer).toBeDefined();
      expect('status' in answer).toBe(false);

      const after = await passflow.tenant.getTenantDetails(tenantId);
      expect(after.tenant_name).toBe(before.tenant_name);
      expect(after.tenant_name).not.toBe('renamed');

      const open = await passflow.bankLock.listRequests(tenantId);
      expect(open.requests.map((r) => r.id)).toContain(request.id);

      // Control: an action the lock does not hold keeps its usual answer.
      const role = await passflow.tenant.createRoleForTenant(tenantId, `role-${Date.now()}`);
      expect(isBankLockHeld(role)).toBe(false);
      expect(role.id).toEqual(expect.any(String));
      expect(role.tenant_id).toBe(tenantId);
    },
    120_000,
  );
});
