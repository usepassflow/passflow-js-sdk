/**
 * Single logout of a session from a SAML connection.
 *
 * `logOut()` resolves with the `saml_logout_url` the logout answer carries, after the local
 * session is cleared. It navigates there only with `followSamlLogout: true`.
 */
import { describe, expect, test } from 'vitest';
import { PassflowEvent } from '../../lib/index';
import { type Harness, harness, NO_BOT_MODE } from '../anti-bot/harness';
import { VALID_TOKENS } from '../helpers/fixtures';

const SLO = 'https://idp.acme.example/saml/slo?SAMLRequest=abc';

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
