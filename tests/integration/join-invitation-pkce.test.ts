/**
 * Joining a tenant invitation through the public Passflow method, on an app with
 * PKCE on and on one without. Only the HTTP layer is stubbed: the join is answered
 * by an axios adapter, so the test sees the exact body posted to the server.
 *
 * The join issues an access token (and an ID token with `openid`), never a refresh
 * token: the session goes on with the stored refresh token and the sign-in's scopes.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { AppAPI, AuthAPI } from '../../lib/api';
import { DEFAULT_SCOPES } from '../../lib/constants';
import { Passflow } from '../../lib/passflow';
import { s256Challenge } from '../../lib/pkce';
import type { StorageManager } from '../../lib/storage';
import { TokenDeliveryMode } from '../../lib/token/delivery-manager';
import { TEST_CONFIG, VALID_ACCESS_TOKEN, VALID_ID_TOKEN, VALID_REFRESH_TOKEN, VALID_TOKENS } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const INVITE_TOKEN = 'invite-token';
const SCOPES = ['openid', 'offline'];
const TENANTS = [{ id: 't2', name: 'Joined', roles: ['member'], groups: [] }];
const claims = { sub: 'user-123', aud: ['test-app-id'], exp: 4102444800, iat: 1700000100, iss: 'test-issuer' };
const NEW_ACCESS = jwt({ ...claims, jti: 'access-joined', type: 'access', scope: 'openid tenant:t2' });
const NEW_ID = jwt({ ...claims, tenants: TENANTS });
/** What a join answers with: no refresh token. */
const JOIN_ANSWER = { access_token: NEW_ACCESS, id_token: NEW_ID };
/** The session the join goes on with, signed in with the default scopes. */
const SIGNED_IN = { ...VALID_TOKENS, scopes: DEFAULT_SCOPES };
const EMAIL_PENDING = { email_verification_required: true, challenge_id: 'ch-1' };

/** What the instance's storage holds (its token keys and scopes). */
const storedTokens = (passflow: Passflow) =>
  (passflow as unknown as { storageManager: StorageManager }).storageManager.getTokens();

/** Puts the instance in cookie mode, as a cookie-mode sign-in leaves it. */
const setCookieMode = (passflow: Passflow) =>
  (
    passflow as unknown as { authService: { tokenDeliveryManager: { setMode: (mode: TokenDeliveryMode) => void } } }
  ).authService.tokenDeliveryManager.setMode(TokenDeliveryMode.Cookie);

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
    return new Passflow({ ...TEST_CONFIG, refreshCoordination: 'none' });
  };

  /** A signed-in Passflow, and a spy on its refresh controller's `sessionStarted` set after the sign-in. */
  const signedIn = (pkceEnabled: boolean) => {
    const passflow = newPassflow(pkceEnabled);
    passflow.setTokens({ ...SIGNED_IN });
    const refresh = (passflow as unknown as { authService: { refresh: { sessionStarted: () => void } } }).authService.refresh;
    const sessionStarted = vi.spyOn(refresh, 'sessionStarted');
    return { passflow, sessionStarted };
  };

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    joinBodies = [];
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({}) }));
    pkceExchange = vi.spyOn(AuthAPI.prototype, 'pkceExchange').mockImplementation(async () => ({ ...JOIN_ANSWER }) as never);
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

  /** The join's access and ID tokens are stored and cached; the sign-in's refresh token and scopes stay. */
  const expectSessionKept = (passflow: Passflow) => {
    expect(storedTokens(passflow)).toEqual({
      access_token: NEW_ACCESS,
      id_token: NEW_ID,
      refresh_token: VALID_REFRESH_TOKEN,
      scopes: DEFAULT_SCOPES,
    });
    expect(passflow.getCachedTokens()).toMatchObject({
      access_token: NEW_ACCESS,
      id_token: NEW_ID,
      refresh_token: VALID_REFRESH_TOKEN,
      scopes: DEFAULT_SCOPES,
    });
    expect(passflow.getParsedTokens()?.scopes).toEqual(DEFAULT_SCOPES);
    expect(passflow.getMembership()?.tenants).toEqual([
      { tenant: { id: 't2', name: 'Joined' }, roles: ['member'], groups: [] },
    ]);
  };

  test('on a PKCE app the code is exchanged with the verifier and the session goes on', async () => {
    const { passflow, sessionStarted } = signedIn(true);
    stubJoin(passflow, { code: 'join-code' });

    const response = await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(pkceExchange).toHaveBeenCalledExactlyOnceWith('join-code', expect.any(String));
    const verifier = pkceExchange.mock.calls[0]?.[1] as string;
    expect(await s256Challenge(verifier)).toBe(joinBodies[0]?.code_challenge);
    expect(response.access_token).toBe(NEW_ACCESS);
    expectSessionKept(passflow);
    expect(sessionStarted).not.toHaveBeenCalled();
  });

  test('without PKCE the join sends only the invite token and scopes, and the session goes on', async () => {
    const { passflow, sessionStarted } = signedIn(false);
    stubJoin(passflow, { ...JOIN_ANSWER });

    const response = await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(joinBodies).toEqual([{ invite_token: INVITE_TOKEN, scopes: SCOPES }]);
    expect(pkceExchange).not.toHaveBeenCalled();
    expect(response.access_token).toBe(NEW_ACCESS);
    expectSessionKept(passflow);
    expect(sessionStarted).not.toHaveBeenCalled();
  });

  test('a refresh after the join sends the stored refresh token and the sign-in scopes', async () => {
    const { passflow } = signedIn(false);
    stubJoin(passflow, { ...JOIN_ANSWER });
    const issued = { access_token: VALID_ACCESS_TOKEN, refresh_token: VALID_REFRESH_TOKEN, id_token: VALID_ID_TOKEN };
    const refreshToken = vi.spyOn(AuthAPI.prototype, 'refreshToken').mockResolvedValue({ ...issued } as never);

    await passflow.joinInvitation(INVITE_TOKEN, SCOPES);
    await passflow.refreshToken();

    expect(refreshToken).toHaveBeenCalledTimes(1);
    expect(refreshToken.mock.calls[0]?.[0]).toBe(VALID_REFRESH_TOKEN);
    expect(refreshToken.mock.calls[0]?.[1]).toEqual(DEFAULT_SCOPES);
  });

  test('a field the answer leaves empty does not replace the cached one', async () => {
    const { passflow } = signedIn(false);
    stubJoin(passflow, { access_token: NEW_ACCESS, refresh_token: '' });

    await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(passflow.getCachedTokens()).toMatchObject({
      access_token: NEW_ACCESS,
      id_token: VALID_ID_TOKEN,
      refresh_token: VALID_REFRESH_TOKEN,
      scopes: DEFAULT_SCOPES,
    });
  });

  test('in cookie mode only the ID token is stored and cached', async () => {
    const passflow = newPassflow(false);
    stubJoin(passflow, { ...JOIN_ANSWER, token_delivery: TokenDeliveryMode.Cookie });

    await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(storedTokens(passflow)).toEqual({ id_token: NEW_ID });
    const cached = passflow.getCachedTokens();
    expect(cached).toMatchObject({ id_token: NEW_ID });
    expect(cached?.access_token).toBeUndefined();
    expect(cached?.refresh_token).toBeUndefined();
    expect(passflow.getMembership()?.tenants[0]?.tenant.id).toBe('t2');
  });

  test('in cookie mode a join over a signed-in session keeps the cached scopes', async () => {
    const passflow = newPassflow(false);
    setCookieMode(passflow);
    passflow.setTokens({ id_token: VALID_ID_TOKEN, scopes: DEFAULT_SCOPES });
    // Cookie mode: the access token is in a cookie, the body names the delivery and the ID token.
    stubJoin(passflow, { id_token: NEW_ID, token_delivery: TokenDeliveryMode.Cookie });

    await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(storedTokens(passflow)).toEqual({ id_token: NEW_ID });
    expect(passflow.getCachedTokens()).toMatchObject({ id_token: NEW_ID, scopes: DEFAULT_SCOPES });
    expect(passflow.getParsedTokens()?.scopes).toEqual(DEFAULT_SCOPES);
  });

  test('with no scopes given the join asks for the scopes the session signed in with', async () => {
    const passflow = newPassflow(false);
    const grant = ['openid', 'phone', 'offline'];
    passflow.setTokens({ ...VALID_TOKENS, scopes: grant });
    stubJoin(passflow, { ...JOIN_ANSWER });

    await passflow.joinInvitation(INVITE_TOKEN);

    expect(joinBodies).toEqual([{ invite_token: INVITE_TOKEN, scopes: grant }]);
  });

  test('in cookie mode with no scopes given the join asks for the cached sign-in scopes', async () => {
    const passflow = newPassflow(false);
    setCookieMode(passflow);
    const grant = ['openid', 'phone', 'offline'];
    passflow.setTokens({ id_token: VALID_ID_TOKEN, scopes: grant });
    stubJoin(passflow, { id_token: NEW_ID, token_delivery: TokenDeliveryMode.Cookie });

    await passflow.joinInvitation(INVITE_TOKEN);

    expect(joinBodies).toEqual([{ invite_token: INVITE_TOKEN, scopes: grant }]);
  });

  test('with no scopes given and none stored the join asks for the instance scopes', async () => {
    const passflow = newPassflow(false);
    stubJoin(passflow, { ...EMAIL_PENDING });

    await passflow.joinInvitation(INVITE_TOKEN);

    expect(joinBodies).toEqual([{ invite_token: INVITE_TOKEN, scopes: TEST_CONFIG.scopes }]);
  });

  // An emailed-code step finishes as a sign-in: its answer carries a refresh token, which is stored.
  test('on a PKCE app an emailed code finishes the join with the verifier of the join challenge', async () => {
    const passflow = newPassflow(true);
    stubJoin(passflow, { ...EMAIL_PENDING });
    vi.spyOn(AuthAPI.prototype, 'validateEmailCode').mockResolvedValue({ code: 'validate-code' } as never);

    const pending = await passflow.joinInvitation(INVITE_TOKEN, SCOPES);

    expect(pending).toMatchObject(EMAIL_PENDING);
    expect(pkceExchange).not.toHaveBeenCalled();
    expect(await passflow.getTokens()).toBeUndefined();

    pkceExchange.mockImplementation(async () => ({ ...VALID_TOKENS }) as never);
    await passflow.verifyEmailCode({ challenge_id: 'ch-1', otp: '123456' });

    expect(pkceExchange).toHaveBeenCalledExactlyOnceWith('validate-code', expect.any(String));
    const verifier = pkceExchange.mock.calls[0]?.[1] as string;
    expect(joinBodies[0]?.code_challenge).toEqual(expect.any(String));
    expect(await s256Challenge(verifier)).toBe(joinBodies[0]?.code_challenge);
    expect((await passflow.getTokens())?.access_token).toBe(VALID_ACCESS_TOKEN);
    expect((await passflow.getTokens())?.refresh_token).toBe(VALID_REFRESH_TOKEN);
  });
});
