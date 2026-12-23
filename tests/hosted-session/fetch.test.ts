// @vitest-environment node
import { expect, test, vi } from 'vitest';
import {
  errorBody,
  expectHeaders,
  failure,
  fetchWire,
  hosted,
  INFO,
  INFO_BODY,
  INVALID,
  REQUIRED,
  SERVER,
  SESSION_APP,
  UNSUPPORTED,
  upgradeHeader,
} from './harness';

const PUSH = '/user/device/push';
const prefix = SERVER + '/prefix';

test('REQ-13 fetch uses the server prefix and session app, and drops caller authorization', async () => {
  const h = hosted({ config: { url: prefix } });
  await h.session.refresh();
  const response = new Response('push response');
  const wire = fetchWire([prefix + PUSH], () => response);
  vi.stubGlobal('fetch', wire.fetch);

  await expect(
    h.session.fetch(PUSH, {
      method: 'PUT',
      body: 'push payload',
      redirect: 'follow',
      headers: { Authorization: 'Bearer caller-token', 'X-Passflow-CSRF': 'consent-csrf' },
    }),
  ).resolves.toBe(response);

  expect(wire.requests).toHaveLength(1);
  const request = wire.requests[0]!;
  expect(request.credentials).toBe('include');
  expect(request.redirect).toBe('error');
  expect(request.method).toBe('PUT');
  expectHeaders(request.headers, SESSION_APP, 'consent-csrf');
  expect(await request.text()).toBe('push payload');
});

test.each(['loading', 'signed-out', 'error', 'signed-in without app'] as const)(
  'REQ-13 fetch refuses %s without reaching the network',
  async (state) => {
    const h = hosted();
    if (state === 'signed-out') h.reply(INFO, failure(401, REQUIRED));
    if (state === 'error') h.reply(INFO, failure(500));
    if (state === 'signed-in without app') h.reply(INFO, { ...INFO_BODY, app_id: undefined });
    if (state !== 'loading') await h.session.refresh();
    const wire = fetchWire([], () => new Response('unexpected'));
    vi.stubGlobal('fetch', wire.fetch);
    await expect(h.session.fetch(PUSH)).rejects.toMatchObject({ id: UNSUPPORTED });
    expect(wire.requests).toEqual([]);
  },
);

test.each(['/relative', '//outside.example/x', '/\\outside.example', '@outside.example/x', 'https://outside.example/x'])(
  'REQ-13 path %s cannot send credentials to another origin',
  async (path) => {
    const h = hosted({ config: { url: prefix } });
    await h.session.refresh();
    const allowed = path.startsWith('/') ? [new URL(prefix + path).href] : [];
    const wire = fetchWire(allowed, () => new Response('same-origin'));
    vi.stubGlobal('fetch', wire.fetch);
    if (!path.startsWith('/')) {
      await expect(h.session.fetch(path)).rejects.toMatchObject({ id: UNSUPPORTED });
      expect(wire.requests).toEqual([]);
    } else {
      await expect(h.session.fetch(path)).resolves.toMatchObject({ status: 200 });
      expect(wire.requests.map((r) => new URL(r.url).origin)).toEqual([SERVER]);
    }
  },
);

test('REQ-13 a redirect fails instead of sending a second request', async () => {
  const h = hosted();
  await h.session.refresh();
  const wire = fetchWire([SERVER + PUSH], (request) => {
    if (request.redirect === 'error') throw new TypeError('Redirect not permitted');
    return Response.redirect(SERVER + '/target');
  });
  vi.stubGlobal('fetch', wire.fetch);
  await expect(h.session.fetch(PUSH, { redirect: 'follow' })).rejects.toBeInstanceOf(TypeError);
  expect(wire.requests).toHaveLength(1);
});

test('REQ-10 REQ-13 discarded caller authorization does not stop token.invalid from ending the session', async () => {
  const h = hosted();
  await h.session.refresh();
  const body = errorBody(INVALID, 401);
  const wire = fetchWire([SERVER + PUSH], () => Response.json(body, { status: 401 }));
  vi.stubGlobal('fetch', wire.fetch);
  const result = await h.session.fetch(PUSH, { headers: { Authorization: 'Bearer caller-token' } });
  expect(result.status).toBe(401);
  expect(await result.json()).toEqual(body);
  expect(wire.requests[0]?.headers.has('Authorization')).toBe(false);
  expect(h.session.state).toEqual({ status: 'signed-out' });
});

test('REQ-13 push gets the original challenge without opening step-up', async () => {
  const h = hosted();
  await h.session.refresh();
  const prompts: unknown[] = [];
  const challenge = new Response('step up', {
    status: 403,
    headers: { 'www-authenticate': upgradeHeader },
  });
  const wire = fetchWire([SERVER + PUSH], () => challenge);
  vi.stubGlobal('fetch', wire.fetch);
  const disable = h.sdk.upgrade.enable({
    interceptFetch: true,
    prompt: async (request) => {
      prompts.push(request.challenge);
      return { type: 'cancel' };
    },
  });
  try {
    expect(await h.session.fetch(PUSH)).toBe(challenge);
    expect(prompts).toEqual([]);
    expect(h.paths()).toEqual([INFO]);
    expect(wire.requests).toHaveLength(1);
  } finally {
    disable();
  }
});
