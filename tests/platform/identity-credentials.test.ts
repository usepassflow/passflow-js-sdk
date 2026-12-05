import { setImmediate as nextTurn } from 'node:timers/promises';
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

function browser(
  options: {
    hasInterface?: boolean;
    readsMode?: boolean;
    readsParams?: boolean;
    activation?: boolean | 'missing';
    choose?: () => Promise<unknown>;
  } = {},
) {
  const probes: BrowserRequest[] = [];
  const requests: BrowserRequest[] = [];
  const cancellation = new DOMException('Probe already aborted', 'AbortError');
  browserProperty(window, 'IdentityCredential', options.hasInterface === false ? undefined : class IdentityCredential {});
  browserProperty(
    navigator,
    'userActivation',
    options.activation === 'missing' ? undefined : { isActive: options.activation ?? true },
  );
  browserProperty(navigator, 'credentials', {
    get(input: BrowserRequest) {
      if (input.signal?.aborted) {
        probes.push(input);
        // WebIDL dictionary conversion reads the supported members synchronously, even on abort.
        if (options.readsMode !== false) Reflect.get(input.identity, 'mode');
        if (options.readsParams !== false) Reflect.get(input.identity.providers[0], 'params');
        return Promise.reject(cancellation);
      }
      requests.push(input);
      return options.choose ? options.choose() : Promise.resolve({ type: 'identity', token: GOOGLE_TOKEN });
    },
  });
  return { probes, requests, cancellation };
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
  test.each([
    [true, true, true],
    [true, false, false],
    [false, true, false],
    [false, false, false],
  ])(
    'TEST-21 REQ-16 probes lazily once per instance (reads mode %s, params %s ⇒ available %s)',
    (readsMode, readsParams, available) => {
      const b = browser({ readsMode, readsParams });
      const first = new WebAdapter();
      const second = new WebAdapter();
      expect(b.probes).toHaveLength(0);
      for (const adapter of [first, first, second, second]) {
        if (available) expect(adapter.identityCredentials?.get).toBeTypeOf('function');
        else expect(adapter.identityCredentials).toBeUndefined();
        expect(b.probes).toHaveLength(adapter === first ? 1 : 2);
      }
      expect(b.requests).toEqual([]);
    },
  );

  test('TEST-22 REQ-16 without IdentityCredential there is no capability or probe', () => {
    const b = browser({ hasInterface: false });
    expect('IdentityCredential' in window).toBe(false);
    expect(new WebAdapter().identityCredentials).toBeUndefined();
    expect(b.probes).toEqual([]);
    expect(b.requests).toEqual([]);
  });

  test('TEST-23 REQ-16 the aborted capability check does not emit an unhandled rejection', async () => {
    const b = browser();
    const leaked: unknown[] = [];
    const record = (reason: unknown) => {
      if (reason === b.cancellation) leaked.push(reason);
    };
    const fromWindow = (event: PromiseRejectionEvent) => record(event.reason);
    process.on('unhandledRejection', record);
    window.addEventListener('unhandledrejection', fromWindow);
    try {
      supported();
      expect(b.probes).toHaveLength(1);
      await nextTurn();
      expect(leaked).toEqual([]);
    } finally {
      process.off('unhandledRejection', record);
      window.removeEventListener('unhandledrejection', fromWindow);
    }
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
    ['object', { id_token: GOOGLE_TOKEN }],
  ] as const)('TEST-25 REQ-18 extracts the ID token from a %s', async (_label, token) => {
    browser({ choose: async () => ({ type: 'identity', token }) });
    await expect(supported().get(request('active'))).resolves.toBe(GOOGLE_TOKEN);
  });

  test('TEST-26 REQ-18 discards an auto-selected passive credential even if its token is usable', async () => {
    browser({ choose: async () => ({ type: 'identity', isAutoSelected: true, token: GOOGLE_TOKEN }) });
    await expectReason(supported().get(request('passive')), 'dismissed');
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
