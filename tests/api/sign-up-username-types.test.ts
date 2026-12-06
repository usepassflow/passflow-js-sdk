/**
 * A sign-up by username alone. The server's registration request (`registrationData.user`)
 * takes the identity from `phone_number`, else `email`, else `username`, so a user with a
 * username and a password and no email or phone is a valid registration. `pnpm test` and
 * `tsc` type-check this file; the request itself runs through the real AxiosClient and stops
 * at a capturing adapter.
 */
import type { AxiosAdapter, InternalAxiosRequestConfig } from 'axios';
import { beforeEach, describe, expect, expectTypeOf, test } from 'vitest';
import { AuthAPI } from '../../lib/api';
import type { PassflowSignUpPayload, PassflowUserPayload } from '../../lib/index';
import { StorageManager } from '../../lib/storage';
import { TEST_CONFIG } from '../helpers/fixtures';

describe('sign-up by username alone', () => {
  let api: AuthAPI;
  let requests: InternalAxiosRequestConfig[];

  beforeEach(() => {
    localStorage.clear();
    api = new AuthAPI(TEST_CONFIG, new StorageManager({ prefix: '' }));
    requests = [];
    const adapter: AxiosAdapter = async (config) => {
      requests.push(config);
      return { data: {}, status: 200, statusText: '', headers: {}, config };
    };
    // The axios instance is private; reaching it is the point of this harness.
    (
      api as unknown as { axiosClient: { instance: { defaults: { adapter: unknown } } } }
    ).axiosClient.instance.defaults.adapter = adapter;
  });

  test('a user with only a username and a password is a PassflowUserPayload', () => {
    const user: PassflowUserPayload = { username: 'ann', password: 'pw' };
    const payload: PassflowSignUpPayload = { user };

    expectTypeOf(payload.user.username).toEqualTypeOf<string | undefined>();
  });

  test('a user with no identity at all is not a PassflowUserPayload', () => {
    // @ts-expect-error the server needs a phone number, an email or a username
    const user: PassflowUserPayload = { password: 'pw' };
    expect(user.password).toBe('pw');
  });

  test('signUp sends the username to /auth/register unchanged', async () => {
    await api.signUp({ user: { username: 'ann', password: 'pw' } });

    expect(requests).toHaveLength(1);
    const [request] = requests;
    expect(request?.url).toContain('/auth/register');
    const body = JSON.parse(request?.data as string) as { user: Record<string, unknown> };
    expect(body.user).toEqual({ username: 'ann', password: 'pw' });
  });
});
