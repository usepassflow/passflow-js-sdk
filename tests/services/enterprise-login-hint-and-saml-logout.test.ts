/**
 * Enterprise connections: the login hint on a federated start, and single logout.
 *
 * - `login_hint` goes on the federated start of a `conn_<id>` provider, in the POST body and in
 *   the GET query alike, with or without PKCE. A social provider never sends it, and neither does
 *   the enterprise start. PKCE and the verifier slot are unchanged by it.
 * - `logOut()` resolves with the `saml_logout_url` the logout answer carries, after the local
 *   session is cleared. It navigates there only with `followSamlLogout: true`.
 */
import { describe, expect, test } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import { BOT_FRIENDLY, type Harness, harness, NO_BOT_MODE, until } from '../anti-bot/harness';
import { VALID_TOKENS } from '../helpers/fixtures';

const CONN = 'conn_acme-okta' as const;
const START = `/auth/federated/start/${CONN}`;
const HINT = 'jane@acme.example';
const SLO = 'https://idp.acme.example/saml/slo?SAMLRequest=abc';
const FED_SLOT = 'passflow_federated_pkce';

const payload = (extra: Record<string, unknown> = {}) => ({
  provider: CONN,
  redirect_url: 'https://app.example/callback',
  ...extra,
});

async function redirect(h: Harness, p: Record<string, unknown>, options?: { agentTool: boolean }) {
  h.sdk.federatedAuthWithRedirect(p as never, options);
  await until(() => h.navigations.length > 0);
}

describe('login_hint on a conn_<id> federated start', () => {
  test.each([true, false])('GET (PKCE %s) carries login_hint when set, PKCE unchanged', async (pkce) => {
    const h = harness({ ...NO_BOT_MODE, pkce_enabled: pkce });
    await redirect(h, payload({ login_hint: HINT }));
    const url = new URL(h.navigations[0]);
    expect(url.pathname).toBe(START);
    expect(url.searchParams.get('login_hint')).toBe(HINT);
    expect(url.searchParams.has('code_challenge')).toBe(pkce);
    expect(sessionStorage.getItem(FED_SLOT) !== null).toBe(pkce);
  });

  test.each([true, false])('GET (PKCE %s) without login_hint sends none', async (pkce) => {
    const h = harness({ ...NO_BOT_MODE, pkce_enabled: pkce });
    await redirect(h, payload());
    const url = new URL(h.navigations[0]);
    expect(url.searchParams.has('login_hint')).toBe(false);
    expect(url.searchParams.has('code_challenge')).toBe(pkce);
  });

  test.each([true, false])('POST (PKCE %s) carries login_hint in the body when set', async (pkce) => {
    const h = harness({ ...BOT_FRIENDLY, pkce_enabled: pkce });
    h.reply(START, { auth_url: 'https://idp.acme.example/authorize?x=1' });
    await redirect(h, payload({ login_hint: HINT }), { agentTool: true });
    const [start] = h.wire(START);
    expect(start?.method).toBe('POST');
    const body = (start?.data ?? {}) as Record<string, unknown>;
    expect(body.login_hint).toBe(HINT);
    expect('code_challenge' in body).toBe(pkce);
    expect(h.navigations).toEqual(['https://idp.acme.example/authorize?x=1']);
  });

  test.each([true, false])('POST (PKCE %s) without login_hint sends none', async (pkce) => {
    const h = harness({ ...BOT_FRIENDLY, pkce_enabled: pkce });
    h.reply(START, { auth_url: 'https://idp.acme.example/authorize?x=1' });
    await redirect(h, payload(), { agentTool: true });
    const [start] = h.wire(START);
    const body = (start?.data ?? {}) as Record<string, unknown>;
    expect(start?.method).toBe('POST');
    expect(body).not.toHaveProperty('login_hint');
    expect('code_challenge' in body).toBe(pkce);
  });

  test('popup GET carries login_hint', async () => {
    const h = harness({ ...NO_BOT_MODE, pkce_enabled: true });
    h.sdk.federatedAuthWithPopup(payload({ login_hint: HINT }) as never);
    await until(() => h.opened.length > 0);
    expect(new URL(h.opened[0]).searchParams.get('login_hint')).toBe(HINT);
  });

  test('a social provider never sends login_hint', async () => {
    const h = harness({ ...NO_BOT_MODE, pkce_enabled: true });
    await redirect(h, { provider: 'google', redirect_url: 'https://app.example/callback', login_hint: HINT });
    expect(new URL(h.navigations[0]).searchParams.has('login_hint')).toBe(false);
  });

  test('the enterprise start never sends login_hint', async () => {
    const h = harness(NO_BOT_MODE);
    await h.sdk.enterpriseStart({ email: HINT, redirect_url: 'https://app.example/callback', login_hint: HINT } as never);
    expect(h.wire('/auth/enterprise/start')[0]?.data).not.toHaveProperty('login_hint');
  });
});

async function signedIn(h: Harness) {
  h.reply('/auth/login', { ...VALID_TOKENS });
  await h.sdk.signIn({ email: 'qa@example.com', password: 'Password123!' } as never);
  expect(h.sdk.isAuthenticated()).toBe(true);
}

describe('logOut() and saml_logout_url', () => {
  test('without saml_logout_url: resolves with none, no navigation', async () => {
    const h = harness(NO_BOT_MODE);
    await signedIn(h);
    const result = await h.sdk.logOut({ followSamlLogout: true });
    expect(result).toEqual({});
    expect(h.navigations).toEqual([]);
    expect(h.of(PassflowEvent.SignOut)).toHaveLength(1);
  });

  test('with saml_logout_url: returned after the local session is cleared, no navigation by default', async () => {
    const h = harness(NO_BOT_MODE);
    await signedIn(h);
    h.reply('/user/logout', { status: 'ok', saml_logout_url: SLO });
    const result = await h.sdk.logOut();
    expect(result).toEqual({ samlLogoutUrl: SLO });
    expect(h.sdk.isAuthenticated()).toBe(false);
    expect(h.navigations).toEqual([]);
    expect(h.of(PassflowEvent.SignOut)).toHaveLength(1);
  });

  test('with saml_logout_url and followSamlLogout: navigates there after SignOut', async () => {
    const h = harness(NO_BOT_MODE);
    await signedIn(h);
    h.reply('/user/logout', { status: 'ok', saml_logout_url: SLO });
    let signedOutBeforeNavigation = false;
    h.sdk.subscribe(
      {
        onAuthChange: () => {
          signedOutBeforeNavigation = h.navigations.length === 0 && !h.sdk.isAuthenticated();
        },
      },
      [PassflowEvent.SignOut],
    );
    const result = await h.sdk.logOut({ followSamlLogout: true });
    expect(result).toEqual({ samlLogoutUrl: SLO });
    expect(h.navigations).toEqual([SLO]);
    expect(signedOutBeforeNavigation).toBe(true);
  });

  test('a saml_logout_url that is not http or https is dropped', async () => {
    const h = harness(NO_BOT_MODE);
    await signedIn(h);
    h.reply('/user/logout', { status: 'ok', saml_logout_url: 'javascript:alert(1)' });
    const result = await h.sdk.logOut({ followSamlLogout: true });
    expect(result).toEqual({});
    expect(h.navigations).toEqual([]);
  });
});

describe('logOut() and post_logout_redirect_uri', () => {
  test('postLogoutRedirectUri is sent in the logout body', async () => {
    const h = harness(NO_BOT_MODE);
    await signedIn(h);
    await h.sdk.logOut({ postLogoutRedirectUri: 'https://app.example/bye' });
    const body = h.wire('/user/logout')[0]?.data;
    expect(body).toHaveProperty('post_logout_redirect_uri', 'https://app.example/bye');
    expect(body).toHaveProperty('refresh_token');
    expect(h.navigations).toEqual([]);
  });

  test('without postLogoutRedirectUri the logout body has no post_logout_redirect_uri', async () => {
    const h = harness(NO_BOT_MODE);
    await signedIn(h);
    await h.sdk.logOut();
    const sent = h.wire('/user/logout');
    expect(sent).toHaveLength(1);
    expect(sent[0]?.data).not.toHaveProperty('post_logout_redirect_uri');
  });
});
