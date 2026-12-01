/**
 * Landing with tokens in the URL: the tokens and the sign-in's own parameters
 * (`client_challenge`, `state`, `user_state`) leave the address bar in one
 * history replace; the app's other parameters stay.
 */
import { URLSearchParams as NodeURLSearchParams } from 'node:url';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { Passflow } from '../../lib/passflow';
import { TEST_CONFIG, VALID_ACCESS_TOKEN } from '../helpers/fixtures';

const landOn = (search: string, hash: string) => {
  Object.defineProperty(window, 'location', {
    value: {
      origin: 'https://app.example.com',
      hostname: 'app.example.com',
      pathname: '/callback',
      search,
      hash,
      href: `https://app.example.com/callback${search}${hash}`,
    },
    writable: true,
  });
};

describe('handleTokensRedirect — URL cleanup', () => {
  let replaceState: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    replaceState = vi.fn();
    window.history.replaceState = replaceState;
  });

  test('tokens in the query: user_state leaves with the tokens, other parameters stay', () => {
    // No leading `?`: tests/setup.ts swaps in a URLSearchParams that does not strip it.
    landOn(`access_token=${VALID_ACCESS_TOKEN}&client_challenge=c&state=s&user_state=u&tab=home`, '');
    const passflow = new Passflow({ ...TEST_CONFIG, parseQueryParams: false });

    passflow.handleTokensRedirect();

    expect(replaceState).toHaveBeenCalledWith({}, expect.anything(), '/callback?tab=home');
  });

  test('tokens in the fragment: user_state leaves the query and the fragment', () => {
    landOn('user_state=u&tab=home', `#access_token=${VALID_ACCESS_TOKEN}&state=s&user_state=u&view=list`);
    const passflow = new Passflow({ ...TEST_CONFIG, parseQueryParams: false });

    passflow.handleTokensRedirect();

    expect(replaceState).toHaveBeenCalledWith({}, expect.anything(), '/callback?tab=home#view=list');
  });

  describe('with the platform URLSearchParams', () => {
    // tests/setup.ts keeps parameters in a Map, which cannot hold a repeated key.
    const mocked = globalThis.URLSearchParams;
    beforeEach(() => {
      globalThis.URLSearchParams = NodeURLSearchParams as unknown as typeof URLSearchParams;
    });
    afterEach(() => {
      globalThis.URLSearchParams = mocked;
    });

    test('a repeated parameter and an empty value survive', () => {
      landOn(`?tag=a&access_token=${VALID_ACCESS_TOKEN}&tag=b&user_state=u&empty=&state=s`, '');
      const passflow = new Passflow({ ...TEST_CONFIG, parseQueryParams: false });

      passflow.handleTokensRedirect();

      expect(replaceState).toHaveBeenCalledWith({}, expect.anything(), '/callback?tag=a&tag=b&empty=');
    });
  });
});
