/**
 * `logOut()` after a hosted sign-in also ends the hosted login's own session.
 *
 * The hosted login keeps a session cookie on the Passflow host, which only a top-level visit to
 * `/oidc/end_session` can end. After the local sign-out and its one `SignOut`, the page goes there
 * with `client_id`, the stored ID token as `id_token_hint`, and `post_logout_redirect_uri`: the
 * address the hosted sign-in landed on, or `options.postLogoutRedirectUri`. When another user signed
 * in with the app's own form after the hosted sign-in, their sign-out ends the hosted session too,
 * with the ID token of the user who opened it, never their own. Without that ID token, or without a
 * hosted sign-in, nothing navigates.
 */
import { describe, expect, test, vi } from 'vitest';
import { PassflowEvent, parseToken } from '../../lib/index';
import { TEST_CONFIG, VALID_TOKENS } from '../helpers/fixtures';
import {
  landingUrl,
  type ModeClient,
  type ModeHarness,
  modeHarness,
  OIDC_CODE,
  PAGE,
  publishKey,
  SDK_APP,
  SIMPLE_APP,
  settle,
  startSdkSignIn,
  stubTokenEndpoint,
  tokenResponse,
} from '../helpers/oidc-harness';
import { body, fault, type Request, until } from '../helpers/pkce-harness';
import { issuedTokens, tokenParams } from '../helpers/signed-tokens';

const END_SESSION = `${TEST_CONFIG.url}/oidc/end_session`;

async function signedIn(c: ModeClient) {
  await until(() => c.of(PassflowEvent.SignIn).length + c.of(PassflowEvent.Error).length > 0);
  await settle();
  expect(c.of(PassflowEvent.Error)).toEqual([]);
  expect(c.sdk.isAuthenticated()).toBe(true);
}

/** An SDK-mode hosted sign-in that landed and was redeemed in this tab. `idClaims` go on its ID token. */
async function sdkModeSignIn(redirectUrl?: string, idClaims: Record<string, unknown> = {}) {
  const h = modeHarness(SDK_APP);
  h.reply('/user/logout', { status: 'ok' });
  const key = await publishKey(h);
  const starter = h.client();
  const { slot } = await startSdkSignIn(h, starter, redirectUrl ? { redirectUrl } : undefined);
  starter.sdk.dispose();
  const issued = await tokenResponse(key, { nonce: slot.nonce, ...idClaims });
  stubTokenEndpoint({ status: 200, body: issued });
  h.land(landingUrl({ code: OIDC_CODE, state: slot.state }));
  const c = h.client({ parseQueryParams: true });
  await signedIn(c);
  return { h, c, slot, tokens: issued, idToken: issued.id_token! };
}

/** A Simple-mode hosted sign-in: the hosted login returned the tokens in the URL. */
async function simpleModeSignIn({ withIdToken = true } = {}) {
  const h = modeHarness(SIMPLE_APP);
  h.reply('/user/logout', { status: 'ok' });
  const tokens = await issuedTokens(await publishKey(h));
  h.land(`${PAGE}?keep=1#${tokenParams(withIdToken ? tokens : { ...tokens, id_token: undefined })}`);
  const c = h.client({ parseQueryParams: true });
  await signedIn(c);
  return { h, c, idToken: tokens.id_token };
}

/** A sign-in with the app's own form, by default as another user than the hosted sign-in's. */
async function ownFormSignIn(h: ModeHarness, c: ModeClient, sub = 'another-user') {
  const tokens = await issuedTokens(await publishKey(h), { sub });
  h.reply('/auth/login', tokens);
  await c.sdk.signIn({ email: 'person@example.com', password: 'a-password' });
  await settle();
  expect(c.sdk.getCachedTokens()?.access_token).toBe(tokens.access_token);
  return tokens;
}

/** The address, headers and body of a request as one string. */
const sentWith = (request: Request) => JSON.stringify([request.url, request.params, request.headers, request.data]);

type Repeat = { url: string; init: RequestInit };

/** The logout requests sent with `fetch`, in the way that outlives the page. */
function repeatedLogouts() {
  const sent: Repeat[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    sent.push({ url: String(url), init });
    return new Response('{}');
  });
  return sent;
}

function expectLogoutOf({ url, init }: Repeat, tokens: { access_token: string; refresh_token: string }) {
  expect(url).toBe(`${TEST_CONFIG.url}/user/logout`);
  expect(init.keepalive).toBe(true);
  expect(new Headers(init.headers).get('Authorization')).toBe(`Bearer ${tokens.access_token}`);
  expect(JSON.parse(String(init.body))).toMatchObject({ refresh_token: tokens.refresh_token });
}

/** Every value now in localStorage and sessionStorage. The localStorage mock lists no keys, so they come from the writes. */
function stored(h: ModeHarness) {
  const local = [...new Set(h.writes.map((w) => w.key))].map((key) => localStorage.getItem(key));
  const session = Array.from({ length: sessionStorage.length }, (_, i) => sessionStorage.getItem(sessionStorage.key(i)!));
  return [...local, ...session].filter((value) => value !== null).join('\n');
}

async function logOut(h: ModeHarness, c: ModeClient, options?: { postLogoutRedirectUri?: string; followSamlLogout?: boolean }) {
  const before = h.navigations.length;
  let navigationsAtSignOut = -1;
  c.sdk.subscribe(
    {
      onAuthChange: () => {
        navigationsAtSignOut = h.navigations.length;
      },
    },
    [PassflowEvent.SignOut],
  );
  const result = await c.sdk.logOut(options);
  await settle();
  expect(c.of(PassflowEvent.SignOut)).toHaveLength(1);
  expect(c.sdk.isAuthenticated()).toBe(false);
  expect(h.wire('/user/logout')).toHaveLength(1);
  return { sent: h.navigations.slice(before), navigationsAtSignOut, before, result };
}

function expectEndSession(url: string, params: { idToken: string; redirect: string }) {
  const sent = new URL(url);
  expect(sent.origin + sent.pathname).toBe(END_SESSION);
  expect(sent.searchParams.get('client_id')).toBe(TEST_CONFIG.appId);
  expect(sent.searchParams.get('id_token_hint')).toBe(params.idToken);
  expect(sent.searchParams.get('post_logout_redirect_uri')).toBe(params.redirect);
}

describe('a hosted sign-in in SDK mode', () => {
  test('logOut ends the hosted session, returning to the redirect URI the sign-in used', async () => {
    const { h, c, slot, idToken } = await sdkModeSignIn();
    const { sent, navigationsAtSignOut, before } = await logOut(h, c);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
    // The local sign-out and its SignOut come first.
    expect(navigationsAtSignOut).toBe(before);
  });

  test('an explicit redirectUrl of the sign-in is where the user returns', async () => {
    const { h, c, idToken } = await sdkModeSignIn('https://app.example/registered');
    const { sent } = await logOut(h, c);
    expectEndSession(sent[0]!, { idToken, redirect: 'https://app.example/registered' });
  });

  test('options.postLogoutRedirectUri overrides the return address', async () => {
    const { h, c, idToken } = await sdkModeSignIn();
    const { sent } = await logOut(h, c, { postLogoutRedirectUri: 'https://app.example/bye' });
    expectEndSession(sent[0]!, { idToken, redirect: 'https://app.example/bye' });
  });

  test('a second logOut does not navigate again', async () => {
    const { h, c } = await sdkModeSignIn();
    await logOut(h, c);
    const before = h.navigations.length;
    await c.sdk.logOut();
    await settle();
    expect(h.navigations).toHaveLength(before);
  });
});

describe('a hosted sign-in in Simple mode', () => {
  test('logOut ends the hosted session, returning to the page the tokens landed on', async () => {
    const { h, c, idToken } = await simpleModeSignIn();
    const { sent } = await logOut(h, c);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: PAGE });
  });
});

describe('app code that throws during logOut', () => {
  test('a throwing SignOut subscriber does not keep the hosted session alive', async () => {
    const { h, c, slot, idToken } = await sdkModeSignIn();
    c.sdk.subscribe(
      {
        onAuthChange: () => {
          throw new Error('subscriber failed');
        },
      },
      [PassflowEvent.SignOut],
    );
    const before = h.navigations.length;
    await expect(c.sdk.logOut()).rejects.toThrow('subscriber failed');
    await settle();
    const sent = h.navigations.slice(before);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
  });

  test('a throwing expiredSession callback does not keep the hosted session alive', async () => {
    const { h, c, slot, idToken } = await sdkModeSignIn();
    await c.sdk.session({
      expiredSession: async () => {
        throw new Error('callback failed');
      },
    });
    const before = h.navigations.length;
    await expect(c.sdk.logOut()).rejects.toThrow('callback failed');
    await settle();
    const sent = h.navigations.slice(before);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
  });
});

describe('another app on the same storage', () => {
  test("logOut does not use the first app's hosted sign-in record", async () => {
    const { h } = await sdkModeSignIn();
    const other = h.client({ appId: 'another-app' });
    const before = h.navigations.length;
    await other.sdk.logOut();
    await settle();
    expect(h.navigations.slice(before)).toEqual([]);
  });
});

describe("a sign-in with the app's own form after a hosted one", () => {
  test("another user's sign-out ends the hosted session with the ID token of the user who opened it", async () => {
    const { h, c, slot, tokens, idToken } = await sdkModeSignIn();
    const own = await ownFormSignIn(h, c);
    const { sent, navigationsAtSignOut, before } = await logOut(h, c);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
    expect(navigationsAtSignOut).toBe(before);
    const request = h.wire('/user/logout')[0]!;
    expect(sentWith(request)).toContain(own.refresh_token);
    expect(sentWith(request)).not.toContain(tokens.refresh_token);
    expect(body(request)).not.toHaveProperty('post_logout_redirect_uri');
  });

  test("after a Simple-mode sign-in, another user's sign-out returns to the page the tokens landed on", async () => {
    const { h, c, idToken } = await simpleModeSignIn();
    await ownFormSignIn(h, c);
    const { sent } = await logOut(h, c);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: PAGE });
    expect(body(h.wire('/user/logout')[0]!)).not.toHaveProperty('post_logout_redirect_uri');
  });

  test("options.postLogoutRedirectUri overrides the return address of another user's sign-out", async () => {
    const { h, c, idToken } = await sdkModeSignIn();
    await ownFormSignIn(h, c);
    const { sent } = await logOut(h, c, { postLogoutRedirectUri: 'https://app.example/bye' });
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: 'https://app.example/bye' });
    expect(body(h.wire('/user/logout')[0]!)).toHaveProperty('post_logout_redirect_uri', 'https://app.example/bye');
  });

  test('an ID token that expired since the hosted sign-in is sent all the same', async () => {
    const exp = Math.floor(Date.now() / 1000) + 300;
    const { h, c, slot, idToken } = await sdkModeSignIn(undefined, { exp });
    vi.setSystemTime((exp + 300) * 1000);
    await ownFormSignIn(h, c);
    const { sent } = await logOut(h, c);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
  });

  test('a failing logout request still signs the other user out and ends the hosted session', async () => {
    const { h, c, slot, idToken } = await sdkModeSignIn();
    await ownFormSignIn(h, c);
    h.reply('/user/logout', fault('http', 500));
    const { sent } = await logOut(h, c);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
  });

  test('a logout request with no answer is sent once more for the other user, and the hosted session still ends', async () => {
    const { h, c, slot, tokens, idToken } = await sdkModeSignIn();
    const own = await ownFormSignIn(h, c);
    const repeats = repeatedLogouts();
    // WebKit cancels the request when the page navigates, before `pagehide`.
    h.reply('/user/logout', fault('network'));
    const { sent } = await logOut(h, c);
    expect(repeats).toHaveLength(1);
    expectLogoutOf(repeats[0]!, own);
    expect(JSON.stringify(repeats)).not.toContain(tokens.refresh_token);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
  });

  test("leaving the page right after logOut ends the other user's session and leaves no token of either user", async () => {
    const { h, c, tokens, idToken } = await sdkModeSignIn();
    const own = await ownFormSignIn(h, c);
    const repeats = repeatedLogouts();
    let leave = () => {};
    h.platform.onPageHide = (listener) => {
      leave = listener;
      return () => {};
    };
    h.reply('/user/logout', () => new Promise(() => {}));
    c.sdk.logOut();
    leave();
    expect(repeats).toHaveLength(1);
    expectLogoutOf(repeats[0]!, own);
    for (const token of [tokens.refresh_token, idToken, ...Object.values(own)]) expect(stored(h)).not.toContain(token);
  });

  test('the sign-out leaves no token of either user in storage, and a second logOut does not navigate', async () => {
    const { h, c, tokens, idToken } = await sdkModeSignIn();
    const own = await ownFormSignIn(h, c);
    // Both are there before the sign-out, so the check below looks in the right place.
    expect(stored(h)).toContain(idToken);
    expect(stored(h)).toContain(own.refresh_token);

    await logOut(h, c);

    const left = stored(h);
    for (const token of [tokens.access_token, tokens.refresh_token, idToken, ...Object.values(own)]) {
      expect(left).not.toContain(token);
    }
    const before = h.navigations.length;
    await c.sdk.logOut();
    await settle();
    expect(h.navigations).toHaveLength(before);
  });

  test("a hosted sign-in without an ID token: another user's sign-out does not navigate or send their ID token", async () => {
    const { h, c } = await simpleModeSignIn({ withIdToken: false });
    const own = await ownFormSignIn(h, c);
    const { sent } = await logOut(h, c);
    expect(sent).toEqual([]);
    for (const request of h.requests) expect(sentWith(request)).not.toContain(own.id_token);
  });

  test('the sign-out of the same user still ends the hosted session', async () => {
    const { h, c, slot } = await sdkModeSignIn();
    const { sub } = parseToken(c.sdk.getCachedTokens()!.access_token!) as { sub: string };
    const own = await ownFormSignIn(h, c, sub);
    const { sent } = await logOut(h, c);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken: own.id_token, redirect: slot.redirectUri });
  });
});

describe('a hosted sign-in in BFF mode', () => {
  test('the record of the sign-in holds no ID token', async () => {
    const h = modeHarness(SIMPLE_APP);
    const tokens = await issuedTokens(await publishKey(h));
    h.land(`${PAGE}#${tokenParams(tokens)}`);
    const c = h.client({ parseQueryParams: true, tokenExchange: { enabled: true, callbackUrl: '/bff/callback' } });
    await until(() => c.of(PassflowEvent.SignIn).length + c.of(PassflowEvent.Error).length > 0);
    await settle();
    const records = h.writes.filter((w) => w.key.endsWith('hosted_sign_in'));
    expect(records).toHaveLength(1);
    expect(records[0]!.value).toContain(PAGE);
    expect(records[0]!.value).not.toContain(tokens.id_token);
  });
});

describe('a session that did not come from the hosted login', () => {
  test('logOut does not navigate', async () => {
    const h = modeHarness(SIMPLE_APP);
    h.reply('/user/logout', { status: 'ok' });
    const c = h.client();
    c.sdk.setTokens(VALID_TOKENS);
    const { sent } = await logOut(h, c);
    expect(sent).toEqual([]);
  });

  test("logOut after a sign-in with only the app's own form does not navigate", async () => {
    const h = modeHarness(SDK_APP);
    const c = h.client();
    await ownFormSignIn(h, c);
    const { sent } = await logOut(h, c);
    expect(sent).toEqual([]);
  });
});

describe('a hosted sign-in through a SAML connection', () => {
  const SLO = 'https://idp.example/saml/slo?SAMLRequest=abc';
  const logoutBody = (h: ModeHarness) => body(h.wire('/user/logout')[0]!);

  test('followSamlLogout leaves for the SAML logout URL, not the hosted end-session URL', async () => {
    const { h, c } = await sdkModeSignIn();
    h.reply('/user/logout', { status: 'ok', saml_logout_url: SLO });
    const { sent, navigationsAtSignOut, before, result } = await logOut(h, c, { followSamlLogout: true });
    expect(sent).toEqual([SLO]);
    expect(result).toEqual({ samlLogoutUrl: SLO });
    expect(navigationsAtSignOut).toBe(before);
  });

  test("followSamlLogout of another user's sign-out leaves for the SAML logout URL only", async () => {
    const { h, c } = await sdkModeSignIn();
    await ownFormSignIn(h, c);
    h.reply('/user/logout', { status: 'ok', saml_logout_url: SLO });
    const { sent } = await logOut(h, c, { followSamlLogout: true });
    expect(sent).toEqual([SLO]);
  });

  test.each([
    ['false', { followSamlLogout: false }],
    ['absent', undefined],
  ])('followSamlLogout %s ends the hosted session and still returns the SAML logout URL', async (_, options) => {
    const { h, c, slot, idToken } = await sdkModeSignIn();
    h.reply('/user/logout', { status: 'ok', saml_logout_url: SLO });
    const { sent, result } = await logOut(h, c, options);
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
    expect(result).toEqual({ samlLogoutUrl: SLO });
  });

  test('followSamlLogout with postLogoutRedirectUri leaves for the SAML logout URL and sends the return address', async () => {
    const { h, c } = await sdkModeSignIn();
    h.reply('/user/logout', { status: 'ok', saml_logout_url: SLO });
    const { sent } = await logOut(h, c, { followSamlLogout: true, postLogoutRedirectUri: 'https://app.example/bye' });
    expect(logoutBody(h)).toHaveProperty('post_logout_redirect_uri', 'https://app.example/bye');
    expect(sent).toEqual([SLO]);
  });

  test('followSamlLogout without a SAML logout URL ends the hosted session', async () => {
    const { h, c, slot, idToken } = await sdkModeSignIn();
    const { sent, result } = await logOut(h, c, { followSamlLogout: true });
    expect(sent).toHaveLength(1);
    expectEndSession(sent[0]!, { idToken, redirect: slot.redirectUri });
    expect(result).toEqual({});
  });
});

describe('the logout request after a hosted sign-in', () => {
  const logoutBody = (h: ModeHarness) => body(h.wire('/user/logout')[0]!);

  test('without postLogoutRedirectUri it returns to the redirect URI the sign-in used', async () => {
    const { h, c, slot } = await sdkModeSignIn();
    await logOut(h, c);
    expect(logoutBody(h)).toHaveProperty('post_logout_redirect_uri', slot.redirectUri);
  });

  test('in Simple mode it returns to the page the tokens landed on', async () => {
    const { h, c } = await simpleModeSignIn();
    await logOut(h, c);
    expect(logoutBody(h)).toHaveProperty('post_logout_redirect_uri', PAGE);
  });
});
