import { afterEach, describe, expect, test } from 'vitest';
import { type IdentityCredentialRequest, NativeSignInError, WebAdapter } from '../../lib/index';
import { GOOGLE, GOOGLE_TOKEN } from '../helpers/google-native';

type Mode = IdentityCredentialRequest['mode'];
type BrowserRequest = {
  signal?: AbortSignal;
  identity: { mode?: string; providers: Array<{ params?: unknown }> };
};
const request = (mode: Mode): IdentityCredentialRequest => ({
  mode,
  configURL: mode === 'active' ? GOOGLE.fedcm_active_config_url : GOOGLE.fedcm_passive_config_url,
  clientId: GOOGLE.client_id,
  nonce: 'nonce-for-this-attempt',
  signal: new AbortController().signal,
});

const restore: Array<() => void> = [];
function browserProperty(target: object, key: string, value?: unknown) {
  const original = Object.getOwnPropertyDescriptor(target, key);
  restore.push(() => {
    if (original) Object.defineProperty(target, key, original);
    else Reflect.deleteProperty(target, key);
  });
  if (value === undefined) Reflect.deleteProperty(target, key);
  else Object.defineProperty(target, key, { configurable: true, value });
}
afterEach(() => {
  for (const reset of restore.splice(0).reverse()) reset();
});

type Brands = Array<{ brand: string; version: string }>;
const CHROME_158: Brands = [
  { brand: 'Not;A=Brand', version: '99' },
  { brand: 'Chromium', version: '158' },
  { brand: 'Google Chrome', version: '158' },
];

function browser(
  options: {
    hasInterface?: boolean;
    hasGet?: boolean;
    brands?: Brands | 'missing';
    userAgent?: string;
    activation?: boolean | 'missing';
    choose?: () => Promise<unknown>;
  } = {},
) {
  const requests: BrowserRequest[] = [];
  browserProperty(window, 'IdentityCredential', options.hasInterface === false ? undefined : class IdentityCredential {});
  browserProperty(
    navigator,
    'userActivation',
    options.activation === 'missing' ? undefined : { isActive: options.activation ?? true },
  );
  browserProperty(
    navigator,
    'userAgentData',
    options.brands === 'missing' ? undefined : { brands: options.brands ?? CHROME_158 },
  );
  if (options.userAgent !== undefined) browserProperty(navigator, 'userAgent', options.userAgent);
  browserProperty(navigator, 'credentials', {
    get:
      options.hasGet === false
        ? undefined
        : (input: BrowserRequest) => {
            requests.push(input);
            return options.choose ? options.choose() : Promise.resolve({ type: 'identity', token: GOOGLE_TOKEN });
          },
  });
  return { requests };
}

function supported() {
  const capability = new WebAdapter().identityCredentials;
  if (!capability) throw new Error('Expected a supported identity credential picker');
  return capability;
}
async function expectReason(promise: Promise<unknown>, reason: NativeSignInError['reason']) {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(NativeSignInError);
  expect(error).toMatchObject({ reason });
}

describe('WebAdapter identity credential capability', () => {
  const desktop = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)';
  const chromium = (version: string): Brands => [
    { brand: 'Not;A=Brand', version: '99' },
    { brand: 'Chromium', version },
  ];
  test.each([
    ['Chromium 158 brands', { brands: chromium('158') }, true],
    ['Chromium 132 brands', { brands: chromium('132') }, true],
    ['Chromium 131 brands', { brands: chromium('131') }, false],
    ['Chrome 132 user agent', { brands: 'missing', userAgent: `${desktop} Chrome/132.0.0.0 Safari/537.36` }, true],
    ['Chrome 131 user agent', { brands: 'missing', userAgent: `${desktop} Chrome/131.0.0.0 Safari/537.36` }, false],
    ['Edge user agent', { brands: 'missing', userAgent: `${desktop} Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0` }, true],
    ['Opera user agent', { brands: 'missing', userAgent: `${desktop} Chrome/138.0.0.0 Safari/537.36 OPR/124.0.0.0` }, true],
    [
      'Opera-shaped user agent on Chromium 131',
      { brands: 'missing', userAgent: `${desktop} Chrome/131.0.0.0 Safari/537.36 OPR/200.0.0.0` },
      false,
    ],
    [
      'Firefox user agent',
      { brands: 'missing', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0' },
      false,
    ],
    [
      'Safari user agent',
      {
        brands: 'missing',
        userAgent:
          'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15',
      },
      false,
    ],
    [
      'Chrome on iOS user agent',
      {
        brands: 'missing',
        userAgent:
          'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0.0.0 Mobile/15E148 Safari/604.1',
      },
      false,
    ],
    [
      'brands without Chromium and a Chrome 158 user agent',
      {
        brands: [{ brand: 'Not;A=Brand', version: '99' }],
        userAgent: `${desktop} Chrome/158.0.0.0 Safari/537.36`,
      },
      true,
    ],
    [
      'an empty Chromium version and a Firefox user agent',
      {
        brands: chromium(''),
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0',
      },
      false,
    ],
  ] as const)('TEST-21 REQ-16 detects without calling get (%s ⇒ available %s)', (_label, environment, available) => {
    const b = browser(environment as Parameters<typeof browser>[0]);
    const adapter = new WebAdapter();
    for (const read of [adapter, adapter]) {
      if (available) expect(read.identityCredentials?.get).toBeTypeOf('function');
      else expect(read.identityCredentials).toBeUndefined();
    }
    expect(b.requests).toEqual([]);
  });

  test('TEST-21 REQ-16 checks lazily once per instance', () => {
    const b = browser({ brands: chromium('158') });
    const first = new WebAdapter();
    expect(first.identityCredentials?.get).toBeTypeOf('function');
    browserProperty(navigator, 'userAgentData', { brands: chromium('131') });
    expect(first.identityCredentials?.get).toBeTypeOf('function');
    expect(new WebAdapter().identityCredentials).toBeUndefined();
    expect(b.requests).toEqual([]);
  });

  test('TEST-22 REQ-16 without IdentityCredential there is no capability', () => {
    const b = browser({ hasInterface: false });
    expect('IdentityCredential' in window).toBe(false);
    expect(new WebAdapter().identityCredentials).toBeUndefined();
    expect(b.requests).toEqual([]);
  });

  test('TEST-22 REQ-16 without a navigator.credentials.get function there is no capability', () => {
    const b = browser({ hasGet: false });
    expect(typeof navigator.credentials?.get).not.toBe('function');
    expect(new WebAdapter().identityCredentials).toBeUndefined();
    expect(b.requests).toEqual([]);
  });

  test('TEST-30 REQ-16 detects FedCM when an extension wraps navigator.credentials.get and forwards it later', async () => {
    const b = browser();
    browserProperty(navigator, 'userAgentData', {
      brands: [
        { brand: 'Not;A=Brand', version: '99' },
        { brand: 'Chromium', version: '158' },
        { brand: 'Google Chrome', version: '158' },
      ],
    });
    // A password manager replaces get with its own function and calls the browser's get a microtask later.
    const inner = navigator.credentials;
    const get = (input: BrowserRequest) => Promise.resolve().then(() => inner.get(input as CredentialRequestOptions));
    get.toString = () => 'function get(input) { return forward(input); }';
    browserProperty(navigator, 'credentials', { get });

    const capability = new WebAdapter().identityCredentials;
    expect(capability).toBeDefined();
    await expect(capability?.get(request('active'))).resolves.toBe(GOOGLE_TOKEN);
    expect(b.requests).toHaveLength(1);
    expect(b.requests[0]).toMatchObject({
      mediation: 'required',
      identity: { mode: 'active', providers: [{ params: { nonce: 'nonce-for-this-attempt' } }] },
    });
  });
});

describe('browser identity credentials', () => {
  test.each(['active', 'passive'] as const)('TEST-24 REQ-17 requests the %s picker with required mediation', async (mode) => {
    const b = browser();
    const input = request(mode);
    await expect(supported().get(input)).resolves.toBe(GOOGLE_TOKEN);
    expect(b.requests).toEqual([
      {
        mediation: 'required',
        signal: input.signal,
        identity: {
          mode,
          context: 'signin',
          providers: [
            {
              configURL: input.configURL,
              clientId: input.clientId,
              fields: ['name', 'email', 'picture'],
              params: {
                nonce: input.nonce,
                response_type: 'id_token',
                scope: 'email profile openid',
                ss_domain: window.location.origin,
              },
            },
          ],
        },
      },
    ]);
    expect(b.requests[0].signal).toBe(input.signal);
  });

  test.each([
    ['raw string', GOOGLE_TOKEN],
    ['JSON string', JSON.stringify({ id_token: GOOGLE_TOKEN })],
  ] as const)('TEST-25 REQ-18 extracts the ID token from a %s', async (_label, token) => {
    browser({ choose: async () => ({ type: 'identity', token }) });
    await expect(supported().get(request('active'))).resolves.toBe(GOOGLE_TOKEN);
  });

  test.each([
    ['IdentityCredentialError', 'provider'],
    ['NotAllowedError', 'unsupported'],
    ['TypeError', 'unsupported'],
    ['SecurityError', 'unsupported'],
    ['NetworkError', 'dismissed'],
    ['AbortError', 'dismissed'],
    ['SomeFutureError', 'dismissed'],
  ] as const)('TEST-27 REQ-19 maps a browser error named %s to %s', async (name, reason) => {
    browser({
      choose: async () => {
        throw Object.assign(new Error('picker failed'), { name });
      },
    });
    await expectReason(supported().get(request('active')), reason);
  });

  test.each([
    ['active', false, false],
    ['passive', false, true],
    ['active', 'missing', true],
  ] as const)('TEST-28 REQ-20 %s mode with activation %s opens the picker: %s', async (mode, activation, opens) => {
    const b = browser({ activation });
    const result = supported().get(request(mode));
    if (opens) await expect(result).resolves.toBe(GOOGLE_TOKEN);
    else await expectReason(result, 'unsupported');
    expect(b.requests).toHaveLength(opens ? 1 : 0);
  });

  test.each([
    ['no credential', null],
    ['empty token', { token: '' }],
    ['empty wrapped token', { token: { id_token: '' } }],
  ] as const)('TEST-29 REQ-18 rejects %s as a provider failure', async (_label, credential) => {
    browser({ choose: async () => credential });
    await expectReason(supported().get(request('active')), 'provider');
  });
});
