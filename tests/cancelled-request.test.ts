// @vitest-environment jsdom
/** What `Passflow` reports when a request ends without an answer, through axios's real XHR adapter. */
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { Passflow, PassflowEvent } from '../lib/index';

type Ending = 'abort' | 'loadend' | 'timeout' | 'error';
let ending: Ending;

/** An XMLHttpRequest that ends as `ending` says, always with status 0 and no answer. */
class EndingXhr {
  onabort: (() => void) | null = null;
  onloadend: (() => void) | null = null;
  ontimeout: (() => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  upload = { addEventListener: () => {} };
  status = 0;
  readyState = 4;
  responseURL = '';
  responseText = '';
  open() {}
  setRequestHeader() {}
  addEventListener() {}
  abort() {}
  getAllResponseHeaders() {
    return '';
  }
  send() {
    setTimeout(() => {
      if (ending === 'abort') this.onabort?.();
      if (ending === 'loadend') this.onloadend?.();
      if (ending === 'timeout') this.ontimeout?.();
      if (ending === 'error') this.onerror?.({});
    });
  }
}

const run = async (how: Ending) => {
  ending = how;
  const sdk = new Passflow({ url: 'https://auth.example', appId: 'app', parseQueryParams: false });
  const errors: unknown[] = [];
  sdk.subscribe({ onAuthChange: (_event, payload) => errors.push(payload) }, [PassflowEvent.Error]);
  const rejection: unknown = await sdk.getPasswordPolicySettings().then(
    () => undefined,
    (error: unknown) => error,
  );
  sdk.dispose();
  return { errors, rejection };
};

beforeEach(() => {
  vi.stubGlobal('XMLHttpRequest', EndingXhr);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

test.each(['abort', 'loadend'] as const)('a request the browser cancelled (%s) rejects and emits no Error', async (how) => {
  const { errors, rejection } = await run(how);
  expect(rejection).toMatchObject({ code: 'ECONNABORTED', message: 'Request aborted' });
  expect(errors).toEqual([]);
});

test('a timeout carries the same code and is reported once', async () => {
  const { errors, rejection } = await run('timeout');
  expect(rejection).toMatchObject({ code: 'ECONNABORTED', message: 'timeout exceeded' });
  expect(errors).toEqual([expect.objectContaining({ operation: 'settings.password-policy', originalError: rejection })]);
});

test('a failed network is reported once', async () => {
  const { errors, rejection } = await run('error');
  expect(rejection).toMatchObject({ id: 'error.service.unavailable', status: 0 });
  expect(errors).toEqual([expect.objectContaining({ operation: 'settings.password-policy', originalError: rejection })]);
});
