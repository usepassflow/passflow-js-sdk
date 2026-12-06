/**
 * Joining a tenant invitation through the public Passflow method, on an app with
 * PKCE on and on one without. Only the HTTP layer is stubbed: the join is answered
 * by an axios adapter, so the test sees the exact body posted to the server.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { AppAPI, AuthAPI } from '../../lib/api';
import { Passflow } from '../../lib/passflow';
import { s256Challenge } from '../../lib/pkce';
import { TEST_CONFIG, VALID_ACCESS_TOKEN, VALID_TOKENS } from '../helpers/fixtures';

const INVITE_TOKEN = 'invite-token';
const SCOPES = ['id', 'offline'];
const EMAIL_PENDING = { email_verification_required: true, challenge_id: 'ch-1' };

type Adapter = (config: { url?: string; data?: string }) => Promise<unknown>;

describe('joinInvitation through Passflow', () => {
  // REGRESSION: joinInvitation on a PKCE app sent no code_challenge and never exchanged the code
  let pkceExchange: ReturnType<typeof vi.spyOn>;
  let joinBodies: Record<string, unknown>[];

  /** Answers every request of the tenant API's axios client; the join gets `joinAnswer`. */
  const stubJoin = (passflow: Passflow, joinAnswer: unknown) => {
    const adapter: Adapter = async (config) => {
      const isJoin = config.url === '/user/tenant/join';
      if (isJoin) joinBodies.push(JSON.parse(config.data ?? '{}'));
      return { data: isJoin ? joinAnswer : {}, status: 200, statusText: 'OK', headers: {}, config };
    };
    // The tenant API and its axios instance are private; only their adapter is replaced.
    (
      passflow as unknown as {
        tenant: { tenantApi: { axiosClient: { instance: { defaults: { adapter: unknown } } } } };
      }
    ).tenant.tenantApi.axiosClient.instance.defaults.adapter = adapter;
  };

  const newPassflow = (pkceEnabled: boolean) => {
    vi.spyOn(AppAPI.prototype, 'getAppSettings').mockResolvedValue({ pkce_enabled: pkceEnabled } as never);
    return new Passflow(TEST_CONFIG);
  };

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    joinBodies = [];
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({}) }));
    pkceExchange = vi.spyOn(AuthAPI.prototype, 'pkceExchange').mockImplementation(async () => ({ ...VALID_TOKENS }) as never);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  test('on a PKCE app the join carries a code challenge', async () => {
    const passflow = newPassflow(true);
    stubJoin(passflow, { code: 'join-code' });

    await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(joinBodies).toHaveLength(1);
    expect(joinBodies[0]?.code_challenge).toEqual(expect.any(String));
    expect(joinBodies[0]?.code_challenge).not.toBe('');
  });

  test('on a PKCE app the code is exchanged with the verifier and the tokens are saved', async () => {
    const passflow = newPassflow(true);
    stubJoin(passflow, { code: 'join-code' });

    const response = await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(pkceExchange).toHaveBeenCalledExactlyOnceWith('join-code', expect.any(String));
    const verifier = pkceExchange.mock.calls[0]?.[1] as string;
    expect(await s256Challenge(verifier)).toBe(joinBodies[0]?.code_challenge);
    expect(response.access_token).toBe(VALID_ACCESS_TOKEN);
    expect((await passflow.getTokens())?.access_token).toBe(VALID_ACCESS_TOKEN);
  });

  test('without PKCE the join sends only the invite token and scopes, and saves the tokens', async () => {
    const passflow = newPassflow(false);
    stubJoin(passflow, { ...VALID_TOKENS });

    const response = await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(joinBodies).toEqual([{ invite_token: INVITE_TOKEN, scopes: SCOPES }]);
    expect(pkceExchange).not.toHaveBeenCalled();
    expect(response.access_token).toBe(VALID_ACCESS_TOKEN);
    expect((await passflow.getTokens())?.access_token).toBe(VALID_ACCESS_TOKEN);
  });

  test('on a PKCE app an emailed code finishes the join with the verifier of the join challenge', async () => {
    const passflow = newPassflow(true);
    stubJoin(passflow, { ...EMAIL_PENDING });
    vi.spyOn(AuthAPI.prototype, 'validateEmailCode').mockResolvedValue({ code: 'validate-code' } as never);

    const pending = await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(pending).toMatchObject(EMAIL_PENDING);
    expect(pkceExchange).not.toHaveBeenCalled();
    expect(await passflow.getTokens()).toBeUndefined();

    await passflow.verifyEmailCode({ challenge_id: 'ch-1', otp: '123456' });

    expect(pkceExchange).toHaveBeenCalledExactlyOnceWith('validate-code', expect.any(String));
    const verifier = pkceExchange.mock.calls[0]?.[1] as string;
    expect(joinBodies[0]?.code_challenge).toEqual(expect.any(String));
    expect(await s256Challenge(verifier)).toBe(joinBodies[0]?.code_challenge);
    expect((await passflow.getTokens())?.access_token).toBe(VALID_ACCESS_TOKEN);
  });
});
