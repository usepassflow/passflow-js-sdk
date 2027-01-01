/**
 * `passflow.requestInviteLink`: the `send_to_email` that goes out when the caller sets it or leaves it out.
 *
 * Calls run through the public facade, the real AxiosClient included, and stop at a recording adapter.
 */
import axios from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { Passflow, type RequestInviteLinkPayload } from '../../lib';
import { bodyOf, type Captured, recordingAdapter, where } from '../helpers/bank-lock-fixtures';
import { TEST_CONFIG } from '../helpers/fixtures';
import { pairOf } from '../refresh/sdk-tabs';

const EMAIL = 'new@example.test';
const DESTINATION = 'team@example.test';
const INVITE_LINK = { link: 'https://app.example.test/invite/tok', token: 'tok' };

describe('requestInviteLink', () => {
  let passflow: Passflow;
  let requests: Captured[];

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    requests = [];
    const adapter = recordingAdapter(requests, (config) => ({
      status: 200,
      data: config.url === '/app/settings' ? { id: TEST_CONFIG.appId, pkce_enabled: false } : INVITE_LINK,
    }));
    const create = axios.create.bind(axios);
    vi.spyOn(axios, 'create').mockImplementation((config) => create({ ...config, adapter }));
    passflow = new Passflow({ ...TEST_CONFIG, parseQueryParams: false, refreshCoordination: 'none' });
    passflow.setTokens(pairOf('user-1', { fresh: true }));
  });

  afterEach(() => {
    passflow.dispose();
    vi.restoreAllMocks();
  });

  /** The bodies of the invite requests sent for `payload`. */
  const sentFor = async (payload: RequestInviteLinkPayload): Promise<unknown[]> => {
    await expect(passflow.requestInviteLink(payload)).resolves.toEqual(INVITE_LINK);
    return requests.filter((config) => where(config).path === '/user/invite').map(bodyOf);
  };

  test.each<[string, RequestInviteLinkPayload, boolean]>([
    ['left out, no email', { tenant: 'tenant-1' }, false],
    ['left out, an empty email', { tenant: 'tenant-1', email: '' }, false],
    ['left out, with an email', { tenant: 'tenant-1', email: EMAIL }, true],
    ['left out, with a destination_email', { tenant: 'tenant-1', destination_email: DESTINATION }, true],
    ['false, with a destination_email', { destination_email: DESTINATION, send_to_email: false }, false],
    ['true, with an email', { email: EMAIL, send_to_email: true }, true],
    ['false, with an email', { email: EMAIL, send_to_email: false }, false],
    ['true, no email', { tenant: 'tenant-1', send_to_email: true }, true],
    ['false, no email', { tenant: 'tenant-1', send_to_email: false }, false],
    // Untyped callers: only a missing value gets the default.
    ['null, with an email', { email: EMAIL, send_to_email: null as never }, null as never],
  ])('send_to_email %s', async (_name, payload, expected) => {
    expect(await sentFor({ ...payload })).toEqual([{ ...payload, send_to_email: expected }]);
  });

  test("the caller's object is not changed", async () => {
    const payload: RequestInviteLinkPayload = { tenant: 'tenant-1', email: EMAIL };

    await sentFor(payload);

    expect(payload).toEqual({ tenant: 'tenant-1', email: EMAIL });
  });
});
