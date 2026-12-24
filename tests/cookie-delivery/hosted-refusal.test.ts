// @vitest-environment jsdom
import { expect, test } from 'vitest';
import { PassflowEvent, PassflowOidcError } from '../../lib';
import { APP, fault, HOST, network, ok, PAGE, SETTINGS, world } from './wire';

test.each([
  { name: 'simple', settings: { pkce_enabled: false, type: 'web' }, args: undefined },
  { name: 'step-up on a simple app', settings: { pkce_enabled: false }, args: { acrValues: '2', maxAge: 0 } },
  { name: 'confidential client', settings: { pkce_enabled: true, public_client: false, type: 'web' }, args: undefined },
])('REQ-10 cookie delivery refuses hosted redirect before $name checks', async ({ settings, args }) => {
  const h = world({ settings: ok({ id: APP, token_delivery: 'cookie', ...settings }) });
  const t = h.open();
  const sessionEntries = () => [...h.storage.items].filter(([key]) => key !== 'passflowDeviceId');
  const before = sessionEntries();
  const sessionKeys = sessionStorage.length;

  const refusal = t.sdk.authRedirect(args);

  await expect(refusal).rejects.toBeInstanceOf(PassflowOidcError);
  await expect(refusal).rejects.toMatchObject({
    code: 'COOKIE_DELIVERY_NOT_SUPPORTED',
    message: expect.stringMatching(/own sign-in form.*token delivery to JSON.*passflow\.upgrade/),
  });
  expect(t.of(PassflowEvent.Error)).toEqual([
    expect.objectContaining({ code: 'COOKIE_DELIVERY_NOT_SUPPORTED', operation: 'auth-redirect' }),
  ]);
  expect(h.requests.map((r) => r.url.pathname)).toEqual([SETTINGS]);
  expect(t.navigations).toEqual([]);
  expect(t.popups).toEqual([]);
  expect(sessionEntries()).toEqual(before);
  expect(sessionStorage.length).toBe(sessionKeys);
});

test.each([fault(403, 'error.qa.settings_denied'), network])(
  'REQ-10 authRedirect rejects the settings read failure ($status) without navigation',
  async (answer) => {
    const h = world({ settings: answer });
    const t = h.open();
    const refusal = t.sdk.authRedirect();
    await expect(refusal).rejects.toBeDefined();
    if (answer.status) {
      await expect(refusal).rejects.toMatchObject({ status: 403, id: 'error.qa.settings_denied' });
    } else {
      await expect(refusal).rejects.not.toBeInstanceOf(PassflowOidcError);
    }
    expect(t.navigations).toEqual([]);
    expect(t.of(PassflowEvent.Error)).toEqual([expect.objectContaining({ operation: 'auth-redirect' })]);
  },
);

test.each([undefined, 'json_body'])('REQ-10 hosted redirect proceeds for top-level %s', async (delivery) => {
  const h = world({
    settings: ok({
      id: APP,
      type: 'web',
      pkce_enabled: false,
      token_delivery: delivery,
      google: { token_delivery: 'cookie' },
    }),
  });
  const t = h.open();

  await expect(t.sdk.authRedirect({ redirectUrl: PAGE })).resolves.toBeUndefined();

  expect(h.wire(SETTINGS)).toHaveLength(1);
  expect(t.navigations).toHaveLength(1);
  expect(new URL(t.navigations[0]!)).toMatchObject({ origin: HOST, pathname: '/web' });
  expect(t.of(PassflowEvent.Error)).toEqual([]);
});

test('REQ-10 authRedirectUrl builds an address without reading app settings', () => {
  const h = world({ settings: fault(403) });
  const t = h.open();

  const url = new URL(t.sdk.authRedirectUrl({ redirectUrl: PAGE }));

  expect(url).toMatchObject({ origin: HOST, pathname: '/web' });
  expect(h.wire(SETTINGS)).toEqual([]);
  expect(t.navigations).toEqual([]);
  expect(t.of(PassflowEvent.Error)).toEqual([]);
});
