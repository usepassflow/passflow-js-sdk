import axios, { type InternalAxiosRequestConfig } from 'axios';
import { afterEach, expect, test } from 'vitest';
import { ACCOUNT, expectHeaders, hosted, SERVER, SESSION_APP } from './harness';

const HEADERS = ['X-Passflow-ClientID', 'X-Passflow-CSRF', 'X-Passflow-DeviceID'];

const setBase = (href: string) => {
  const base = document.createElement('base');
  base.href = href;
  document.head.append(base);
};
afterEach(() => {
  for (const base of document.querySelectorAll('base')) base.remove();
});

/** The headers and credentials a call to a relative address goes out with. */
async function relativeCall(h: ReturnType<typeof hosted>, surface: 'withAuth' | 'attachAuth') {
  if (surface === 'withAuth') {
    let sent: RequestInit | undefined;
    await h.sdk.withAuth(async (_input, init) => {
      sent = init;
      return new Response('{}');
    })(ACCOUNT);
    return { headers: new Headers(sent?.headers), credentials: sent?.credentials === 'include' };
  }
  let sent: InternalAxiosRequestConfig | undefined;
  const client = axios.create({
    adapter: async (config) => {
      sent = config;
      return { data: {}, status: 200, statusText: 'OK', headers: {}, config };
    },
  });
  h.sdk.attachAuth(client);
  await client.get(ACCOUNT);
  return { headers: sent!.headers, credentials: sent!.withCredentials === true };
}

test.each(['withAuth', 'attachAuth'] as const)('REQ-9 %s resolves a relative address against <base href>', async (surface) => {
  const h = hosted();
  await h.session.refresh();
  setBase(SERVER + '/web/');
  const { headers, credentials } = await relativeCall(h, surface);
  expectHeaders(headers, SESSION_APP);
  expect(credentials).toBe(true);
});

test.each(['withAuth', 'attachAuth'] as const)(
  'REQ-9 %s adds nothing when <base href> takes a relative address off the server',
  async (surface) => {
    const h = hosted({ config: { url: location.origin } });
    await h.session.refresh();
    setBase('https://outside.example/');
    const { headers, credentials } = await relativeCall(h, surface);
    for (const name of HEADERS) expect(headers.get(name) ?? undefined).toBeUndefined();
    expect(credentials).toBe(false);
  },
);
