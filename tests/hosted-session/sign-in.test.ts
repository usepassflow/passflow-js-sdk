import { expect, test } from 'vitest';
import { PassflowEvent } from '../../lib';
import { body, CODE, FED_SLOT, PATH, proves, rejected, TFA } from '../helpers/pkce-harness';
import {
  CREDENTIALS,
  expectNoSecrets,
  failure,
  HOSTED,
  hosted,
  INFO,
  INFO_BODY,
  LOGIN,
  REQUIRED,
  recordWrites,
} from './harness';
import { paths } from './sign-in-paths';

const rows = paths.flatMap((row) => row.apps.map((app) => ({ row, app, name: row.name })));

test('REQ-5 includes every sign-in path', () => {
  expect(paths.map((row) => row.name)).toEqual([
    'password',
    'sign-up',
    'passkey sign-in',
    'passkey registration',
    'security-key sign-in',
    'security-key registration',
    'native Google',
    'e-mail one-time code',
    'phone one-time code',
    'magic-link completion',
    'passwordless registration',
    'magic-link poll (code)',
    'magic-link poll (hosted answer)',
    'magic-link poll (factor then code)',
    'e-mailed code after sign-in',
    'e-mailed code after sign-up',
    'e-mailed code after reset',
    'federated code landing',
    'password reset',
    'password reset (factor after exchange)',
    'registration continuation',
    'v1 code (factor before exchange)',
    'v1 code (factor after exchange)',
    'v1 recovery code (factor before exchange)',
    'v1 recovery code (factor after exchange)',
    'v2 code (factor before exchange)',
    'v2 code (factor after exchange)',
    'v2 recovery code (factor before exchange)',
    'v2 recovery code (factor after exchange)',
  ]);
});

function setup({ row, app }: (typeof rows)[number]) {
  const pkce = app === 'pkce';
  const h = hosted({ pkce });
  const writes = recordWrites(h);
  row.arrange?.(h);
  h.reply(row.completing, {
    ...(row.answer ?? (pkce ? { code: CODE } : HOSTED)),
    ...(row.redirect ? { redirect_url: row.redirect } : {}),
  });
  return { h, pkce, writes };
}

test.each(rows)('REQ-3 REQ-5 REQ-16 $name ($app) reads before success without storing credentials', async (entry) => {
  const { row } = entry;
  const { h, pkce, writes } = setup(entry);
  const result = await row.run(h);
  if (row.result === 'poll') expect(result).toMatchObject({ status: 'signed-in' });
  else if (row.result !== 'landing') expect(result).toMatchObject(HOSTED);
  if (row.redirect) expect(result).toMatchObject({ redirect_url: row.redirect });
  expect(h.wire(INFO)).toHaveLength(1);
  expect(h.paths().at(-1)).toBe(INFO);
  const factorRequests = h.requests.filter((request) => /\/auth\/2fa\//.test(request.url ?? ''));
  for (const request of factorRequests) {
    expect(request.headers.get('Authorization')).toBe('Bearer ' + TFA.tfa_token);
    expect(request.withCredentials).toBe(true);
  }
  const finish = h.events.filter(({ event }) => event === PassflowEvent.SignIn || event === PassflowEvent.Register);
  expect(finish.map(({ event }) => event)).toEqual(row.events);
  expect(finish.map(({ authenticated }) => authenticated)).toEqual(row.events.map(() => true));
  expect(finish.at(-1)?.payload).toMatchObject({ tokens: HOSTED });
  expect(finish.at(-1)?.payload).not.toHaveProperty('parsedTokens.access_token');

  const exchanges = h.wire(PATH.exchange);
  expect(exchanges).toHaveLength(row.exchanges ?? Number(pkce));
  for (const request of exchanges) {
    expect(request.withCredentials).toBe(true);
    expect(body(request)).toMatchObject({ authz_code: CODE, verifier: expect.any(String) });
  }
  if (row.startsWithChallenge) {
    const request = h.wire(row.startsWithChallenge)[0];
    expect(request).toBeDefined();
    if (pkce && row.exchanges !== 0) await proves(h, body(request!).code_challenge);
    else if (!pkce) expect(body(request!)).not.toHaveProperty('code_challenge');
  }
  for (const { store, key } of writes()) {
    expect(
      store === 'sessionStorage'
        ? [FED_SLOT, 'passflow_pwless_pending', 'passflow_2fa_pkce']
        : store === 'localStorage' || store === 'platform'
          ? ['passflowDeviceId']
          : [],
      'Unexpected browser write: ' + store + '/' + key,
    ).toContain(key);
  }
  expectNoSecrets(writes(), [CODE, TFA.tfa_token, 'access_token', 'refresh_token', 'id_token', INFO_BODY.sub]);
  expect(h.sdk.getCachedTokens()).toBeUndefined();
});

test.each(rows)('REQ-5 $name ($app) reports info 500 without signing in', async (entry) => {
  const { h } = setup(entry);
  h.reply(INFO, failure(500));
  if (entry.row.result === 'landing') await entry.row.run(h);
  else {
    const error = await rejected(entry.row.run(h));
    expect(h.session.state).toEqual({ status: 'error', error });
  }
  expect(h.wire(INFO)).toHaveLength(1);
  expect(h.events.filter((e) => e.event === PassflowEvent.Error)).toHaveLength(1);
  expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
  expect(h.sdk.isAuthenticated()).toBe(false);
});

test('REQ-5 a completion with a missing cookie rejects without SignIn', async () => {
  const h = hosted();
  h.reply(LOGIN, HOSTED);
  h.reply(INFO, failure(401, REQUIRED));
  await expect(h.sdk.signIn(CREDENTIALS)).rejects.toMatchObject({ id: REQUIRED });
  expect(h.wire(INFO)).toHaveLength(1);
  expect(h.events.filter((e) => e.event === PassflowEvent.SignIn)).toEqual([]);
});
