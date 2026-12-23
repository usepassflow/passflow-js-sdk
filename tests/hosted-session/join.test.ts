import { expect, test } from 'vitest';
import { PassflowError } from '../../lib';
import { ACCOUNT, failure, hosted, INFO, INVALID } from './harness';

export const JOIN = '/user/tenant/join';

test('REQ-11 returns the joined tenant without a code exchange or read', async () => {
  const h = hosted({ pkce: true });
  h.reply(JOIN, { tenant_id: 'tenant-1' });
  await expect(h.sdk.joinInvitation('fixture-invite')).resolves.toEqual({ tenant_id: 'tenant-1' });
  expect(h.paths()).toEqual([JOIN]);
  expect(h.wire(JOIN)[0]?.method).toBe('post');
  expect(h.wire(JOIN)[0]?.withCredentials).toBe(true);
});

test.each([401, 403, 400])('REQ-11 join rejects with the server error on %i', async (status) => {
  const h = hosted({ pkce: true });
  const id = 'error.fixture.invite_refused';
  h.reply(JOIN, failure(status, id));
  const outcome = h.sdk.joinInvitation('fixture-invite');
  await expect(outcome).rejects.toBeInstanceOf(PassflowError);
  await expect(outcome).rejects.toMatchObject({ status, id });
  expect(h.paths()).toEqual([JOIN]);
});

test('REQ-10 REQ-11 a join does not sign out until another account call finds the cookie gone', async () => {
  const h = hosted({ pkce: true });
  await h.session.refresh();
  h.reply(JOIN, { tenant_id: 'tenant-1' });
  await h.sdk.joinInvitation('verified-email-invite');
  expect(h.sdk.isAuthenticated()).toBe(true);
  h.reply(ACCOUNT, failure(401, INVALID));
  await expect(h.sdk.getTwoFactorStatus()).rejects.toMatchObject({ id: INVALID });
  expect(h.session.state).toEqual({ status: 'signed-out' });
  expect(h.paths()).toEqual([INFO, JOIN, ACCOUNT]);
});
