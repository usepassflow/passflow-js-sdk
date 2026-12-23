// @vitest-environment node
// First: it installs the storage the shared helpers read when they load.
import './harness';
import axios, { type InternalAxiosRequestConfig } from 'axios';
import { expect, test } from 'vitest';
import { PassflowEvent, UpgradeUnavailableError } from '../../lib';
import { OTP, rejected, TFA } from '../helpers/pkce-harness';
import {
  ACCOUNT,
  accountCall,
  CREDENTIALS,
  errorBody,
  failure,
  fetchWire,
  hosted,
  INFO,
  INVALID,
  LOGIN,
  REQUIRED,
  SERVER,
  surfaces,
  unexpectedFetch,
  upgradeHeader,
} from './harness';
import { FACTOR, RESET, reset } from './sign-in-paths';

const API = SERVER + ACCOUNT;

const kinds = [
  { name: 'missing hosted session', id: REQUIRED, ends: true },
  { name: 'missing cookie on account route', id: INVALID, ends: true },
  { name: 'step-up challenge', id: 'error.upgrade.required', ends: false, header: upgradeHeader },
  { name: 'wrong code', id: 'error.api.request.2fa_code.invalid', ends: false },
  { name: 'refused passkey', id: 'error.auth.passkey.refused', ends: false },
  { name: 'unknown id', id: 'error.fixture.unknown', ends: false },
  { name: 'empty body', id: undefined, ends: false },
];

test.each(surfaces.flatMap((surface) => kinds.map((kind) => ({ surface, ...kind }))))(
  'REQ-10 $surface surfaces the failure for $name (signs out: $ends)',
  async ({ surface, id, ends, header }) => {
    const h = hosted();
    const before = await h.session.refresh();
    h.events.length = 0;
    const payload = id ? errorBody(id, 401) : undefined;
    const headers: Record<string, string> = header ? { 'www-authenticate': header } : {};
    h.replyError(ACCOUNT, 401, payload ?? '', headers);
    const wire = fetchWire(
      [API],
      () =>
        new Response(payload ? JSON.stringify(payload) : null, {
          status: 401,
          headers: { ...headers, 'content-type': 'application/json' },
        }),
    );
    const call = accountCall(h, surface, wire);
    if (surface === 'withAuth' || surface === 'hostedSession.fetch') {
      const response = (await call) as Response;
      expect(response.status).toBe(401);
      if (payload) expect(await response.json()).toEqual(payload);
      else expect(await response.text()).toBe('');
    } else if (header && (surface === 'attachAuth' || surface === 'createClient')) {
      expect(await rejected(call)).toBeInstanceOf(UpgradeUnavailableError);
    } else {
      const error = (await rejected(call)) as { status?: number; response?: { status: number; data: unknown } };
      expect(error.status ?? error.response?.status).toBe(401);
      if (error.response && payload) expect(error.response.data).toEqual(payload);
    }
    expect(wire.requests.length + h.wire(ACCOUNT).length).toBe(1);
    expect(h.wire(INFO)).toHaveLength(1);
    expect(h.session.state).toEqual(ends ? { status: 'signed-out' } : before);
    expect(h.events.filter((e) => e.event === PassflowEvent.HostedSessionChanged)).toHaveLength(Number(ends));
  },
);

test.each([INVALID, REQUIRED])('REQ-10 a step with its own bearer handles %s without replay', async (id) => {
  const h = hosted();
  await h.session.refresh();
  h.reply(LOGIN, TFA);
  await h.sdk.signIn(CREDENTIALS);
  h.reply(FACTOR, failure(401, id));
  await expect(h.sdk.verifyTwoFactor(OTP)).rejects.toMatchObject({ id });
  expect(h.wire(FACTOR)[0]?.headers.get('Authorization')).toBe('Bearer ' + TFA.tfa_token);
  expect(h.paths()).toEqual([INFO, LOGIN, FACTOR]);
  expect(h.sdk.isAuthenticated()).toBe(id === INVALID);
});

test('REQ-10 a refused reset-link token does not end the cookie session', async () => {
  const h = hosted();
  await h.session.refresh();
  h.reply(RESET, failure(401, INVALID));
  await expect(reset(h)).rejects.toMatchObject({ id: INVALID });
  expect(h.wire(RESET)[0]?.headers.get('Authorization')).toBe('Bearer fixture-reset-link');
  expect(h.paths()).toEqual([INFO, RESET]);
  expect(h.sdk.isAuthenticated()).toBe(true);
});

test.each(['withAuth', 'attachAuth', 'createClient'] as const)(
  'REQ-10 %s keeps the session on token.invalid for a caller-supplied bearer',
  async (surface) => {
    const h = hosted();
    await h.session.refresh();
    h.reply(ACCOUNT, failure(401, INVALID));
    const wire =
      surface === 'withAuth'
        ? fetchWire([API], () => new Response(JSON.stringify(errorBody(INVALID, 401)), { status: 401 }))
        : unexpectedFetch();
    const call = accountCall(h, surface, wire, API, { Authorization: 'Bearer caller-fixture' });
    if (surface === 'withAuth') {
      expect(((await call) as Response).status).toBe(401);
      expect(wire.requests[0]?.headers.get('Authorization')).toBe('Bearer caller-fixture');
    } else {
      await rejected(call);
      expect(h.wire(ACCOUNT)[0]?.headers.get('Authorization')).toBe('Bearer caller-fixture');
    }
    expect(h.sdk.isAuthenticated()).toBe(true);
    expect(wire.requests.length + h.wire(ACCOUNT).length).toBe(1);
  },
);

test.each([
  { surface: 'attachAuth', id: REQUIRED, ends: true },
  { surface: 'attachAuth', id: INVALID, ends: true },
  { surface: 'attachAuth', id: 'error.fixture.unknown', ends: false },
  { surface: 'createClient', id: REQUIRED, ends: true },
])('REQ-10 $surface judges a 401 that resolves: $id (signs out: $ends)', async ({ surface, id, ends }) => {
  const h = hosted();
  await h.session.refresh();
  const config = {
    validateStatus: () => true,
    adapter: async (request: InternalAxiosRequestConfig) => ({
      data: errorBody(id, 401),
      status: 401,
      statusText: 'Unauthorized',
      headers: {},
      config: request,
    }),
  };
  const client = surface === 'attachAuth' ? axios.create(config) : h.sdk.createClient(config);
  if (surface === 'attachAuth') h.sdk.attachAuth(client);
  await expect(client.get(API)).resolves.toMatchObject({ status: 401, data: errorBody(id, 401) });
  expect(h.sdk.isAuthenticated()).toBe(!ends);
});
