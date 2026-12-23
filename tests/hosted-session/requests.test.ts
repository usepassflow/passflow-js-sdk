// @vitest-environment node
// First: it installs the storage the shared helpers read when they load.
import './harness';
import { expect, test } from 'vitest';
import { PATH } from '../helpers/pkce-harness';
import {
  ACCOUNT,
  APP,
  accountCall,
  CREDENTIALS,
  expectHeaders,
  fetchWire,
  hosted,
  INFO,
  LOGIN,
  SERVER,
  SESSION_APP,
  surfaces,
} from './harness';

const API = SERVER + ACCOUNT;
const BANK = '/user/bank-lock/keys';
const TRUSTED = '/v2/user/2fa/trusted-devices';
const METHODS = '/v2/user/2fa/methods';

test('REQ-9 core sends the config app on info, login, exchange and account calls', async () => {
  const h = hosted({ pkce: true });
  h.reply(LOGIN, { code: 'fixture-code' });
  h.reply(BANK, { keys: [] });
  h.reply(TRUSTED, { devices: [] });
  h.reply(METHODS, { methods: [] });
  h.reply(ACCOUNT, { enabled: true });
  await h.sdk.signIn(CREDENTIALS);
  await h.sdk.bankLock.listKeys();
  await h.sdk.getTrustedDevices();
  await h.sdk.twoFactor.getRegisteredMethods();
  await h.sdk.getTwoFactorStatus();
  expect(h.paths()).toEqual([LOGIN, PATH.exchange, INFO, BANK, TRUSTED, METHODS, ACCOUNT]);
  for (const request of h.requests) {
    expect(request.withCredentials).toBe(true);
    expectHeaders(request.headers, APP);
  }
});

const helperRows = surfaces
  .filter((surface) => surface !== 'core axios')
  .flatMap((surface) => [false, true].map((custom) => ({ surface, custom })));
test.each(helperRows)(
  'REQ-9 $surface sends hosted credentials and preserves caller headers (custom: $custom)',
  async ({ surface, custom }) => {
    const h = hosted();
    await h.session.refresh();
    h.reply(ACCOUNT, {});
    const wire = fetchWire([API], () => new Response('{}'));
    const headers = custom ? { 'X-Passflow-ClientID': 'caller-app', 'X-Passflow-CSRF': 'caller-csrf' } : undefined;
    await accountCall(h, surface, wire, API, headers);
    const request = wire.requests[0] ?? h.wire(ACCOUNT)[0]!;
    expect(wire.requests.length + h.wire(ACCOUNT).length).toBe(1);
    expectHeaders(request.headers, custom ? 'caller-app' : SESSION_APP, custom ? 'caller-csrf' : '1');
    if ('credentials' in request) expect(request.credentials).toBe('include');
    else expect(request.withCredentials).toBe(true);
  },
);

const otherRows = (['withAuth', 'attachAuth', 'createClient'] as const).flatMap((surface) =>
  [false, true].map((listed) => ({ surface, listed })),
);
test.each(otherRows)(
  'REQ-9 $surface gives another origin no hosted credentials (listed: $listed)',
  async ({ surface, listed }) => {
    const h = hosted();
    await h.session.refresh();
    h.reply(ACCOUNT, {});
    const other = 'https://outside.example';
    const wire = fetchWire([other + ACCOUNT], () => new Response('{}'));
    await accountCall(h, surface, wire, other + ACCOUNT, undefined, listed ? [other] : undefined);
    const request = wire.requests[0] ?? h.wire(ACCOUNT)[0]!;
    expect(wire.requests.length + h.wire(ACCOUNT).length).toBe(1);
    for (const name of ['X-Passflow-ClientID', 'X-Passflow-CSRF', 'X-Passflow-DeviceID', 'Authorization']) {
      expect(request.headers.get(name) ?? undefined).toBeUndefined();
    }
    if ('credentials' in request) expect(request.credentials).not.toBe('include');
    else expect(request.withCredentials).not.toBe(true);
  },
);

test.each(['withAuth', 'attachAuth', 'createClient'] as const)(
  'REQ-9 %s falls back to the config app before a read',
  async (surface) => {
    const h = hosted();
    h.reply(ACCOUNT, {});
    const wire = fetchWire([API], () => new Response('{}'));
    await accountCall(h, surface, wire);
    const request = wire.requests[0] ?? h.wire(ACCOUNT)[0]!;
    expectHeaders(request.headers, APP);
    expect(h.wire(INFO)).toEqual([]);
  },
);
