/**
 * Step-up in BFF (token-exchange) mode: `authRedirect({ acrValues, maxAge })` sends the browser to
 * `/oidc/authorize` with both parameters, and the SDK-mode landing forwards the new token pair to
 * `tokenExchange.callbackUrl` as for any sign-in. The browser keeps only the ID token.
 */
import { describe, expect, test, vi } from 'vitest';
import { PassflowEvent, TokenDeliveryMode } from '../../lib/index';
import {
  AUTHORIZE_URL,
  everStored,
  expectLandingCleaned,
  landingUrl,
  type ModeClient,
  modeHarness,
  OIDC_CODE,
  OIDC_SLOT,
  PAGE,
  publishKey,
  SDK_APP,
  settle,
  startSdkSignIn,
  TOKEN_URL,
  tokenResponse,
} from '../helpers/oidc-harness';
import { until } from '../helpers/pkce-harness';

const CALLBACK_URL = '/api/auth/callback';
const BFF = { tokenExchange: { enabled: true, callbackUrl: CALLBACK_URL } };

type FetchCall = { url: string; init: { method?: string; credentials?: string; headers?: unknown; body?: unknown } };

function jsonResponse(status: number, body: unknown) {
  const text = JSON.stringify(body);
  const response = {
    ok: status >= 200 && status < 300,
    status,
    statusText: '',
    headers: {
      get: (name: string) => (name.toLowerCase() === 'content-type' ? 'application/json' : null),
      has: (name: string) => name.toLowerCase() === 'content-type',
    },
    json: async () => JSON.parse(text),
    text: async () => text,
    clone: () => response,
  };
  return response;
}

/** Global `fetch` answering the token endpoint with `tokens` and the BFF callback with `callbackStatus`. */
function stubFetch(tokens: unknown, callbackStatus = 200) {
  const calls: FetchCall[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: unknown, init: FetchCall['init'] = {}) => {
      const url = typeof input === 'string' ? input : String((input as { url?: string }).url ?? input);
      calls.push({ url, init });
      if (url === TOKEN_URL) return jsonResponse(200, tokens);
      if (url === CALLBACK_URL) return jsonResponse(callbackStatus, callbackStatus < 300 ? { ok: true } : { error: 'down' });
      return jsonResponse(404, {});
    }),
  );
  return { calls, callbacks: () => calls.filter((c) => c.url === CALLBACK_URL) };
}

/** A BFF-mode SDK app whose step-up redirect was started in this tab. */
async function steppedUp() {
  const h = modeHarness(SDK_APP);
  const key = await publishKey(h);
  const starter = h.client(BFF);
  const { url, slot } = await startSdkSignIn(h, starter, { acrValues: '2', maxAge: 600, redirectUrl: PAGE });
  starter.sdk.dispose(); // The page leaves for the hosted login.
  return { h, key, starter, url, slot };
}

async function outcome(c: ModeClient) {
  await until(() => c.of(PassflowEvent.SignIn).length + c.of(PassflowEvent.Error).length > 0);
  await settle();
}

describe('step-up in BFF mode', () => {
  test('the instance is in BFF mode and the redirect carries acr_values and max_age', async () => {
    const { starter, url, slot } = await steppedUp();
    expect(starter.sdk.getDeliveryMode()).toBe(TokenDeliveryMode.BFF);
    expect(url.origin + url.pathname).toBe(AUTHORIZE_URL);
    expect(url.searchParams.get('acr_values')).toBe('2');
    expect(url.searchParams.get('max_age')).toBe('600');
    expect(url.searchParams.get('redirect_uri')).toBe(PAGE);
    expect(slot.redirectUri).toBe(PAGE);
  });

  test('the landing forwards the new token pair to callbackUrl and keeps only the ID token', async () => {
    const { h, key, slot } = await steppedUp();
    const issued = await tokenResponse(key, { nonce: slot.nonce, acr: '2' });
    const fetches = stubFetch(issued);
    h.land(landingUrl({ code: OIDC_CODE, state: slot.state }));

    const c = h.client({ ...BFF, parseQueryParams: true });
    await outcome(c);

    expect(c.of(PassflowEvent.Error)).toEqual([]);
    expect(c.of(PassflowEvent.SignIn)).toEqual([expect.objectContaining({ source: 'oidc-landing' })]);
    expect(fetches.calls.filter((call) => call.url === TOKEN_URL)).toHaveLength(1);

    const callbacks = fetches.callbacks();
    expect(callbacks).toHaveLength(1);
    expect(callbacks[0].init).toMatchObject({ method: 'POST', credentials: 'include' });
    expect(JSON.parse(String(callbacks[0].init.body))).toEqual({
      access_token: issued.access_token,
      refresh_token: issued.refresh_token,
      id_token: issued.id_token,
      expires_in: 3600,
    });

    expect(everStored(h, issued.access_token)).toBe(false);
    expect(everStored(h, issued.refresh_token)).toBe(false);
    expect(everStored(h, issued.id_token!)).toBe(true);
    expect(sessionStorage.getItem(OIDC_SLOT)).toBeNull();
    expectLandingCleaned(h);
  });

  test('an error landing emits one oidc.redirect Error with its code and posts nothing to callbackUrl', async () => {
    const { h, key, slot } = await steppedUp();
    const fetches = stubFetch(await tokenResponse(key, { nonce: slot.nonce }));
    h.land(
      landingUrl({
        error: 'unmet_authentication_requirements',
        error_description: 'No factor reaches the asked level',
        state: slot.state,
      }),
    );

    const c = h.client({ ...BFF, parseQueryParams: true });
    await outcome(c);

    const errors = c.of(PassflowEvent.Error);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ operation: 'oidc.redirect', code: 'unmet_authentication_requirements' });
    expect(c.of(PassflowEvent.SignIn)).toEqual([]);
    expect(fetches.calls).toEqual([]);
    expectLandingCleaned(h);
  });

  test('callbackUrl answering 500: one Error, no SignIn, no token stored', async () => {
    const { h, key, slot } = await steppedUp();
    const issued = await tokenResponse(key, { nonce: slot.nonce, acr: '2' });
    const fetches = stubFetch(issued, 500);
    h.land(landingUrl({ code: OIDC_CODE, state: slot.state }));

    const c = h.client({ ...BFF, parseQueryParams: true });
    await outcome(c);

    expect(fetches.callbacks()).toHaveLength(1);
    const errors = c.of(PassflowEvent.Error);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ operation: 'oidc.redirect' });
    expect(c.of(PassflowEvent.SignIn)).toEqual([]);
    expect(everStored(h, issued.access_token)).toBe(false);
    expect(everStored(h, issued.refresh_token)).toBe(false);
  });
});
