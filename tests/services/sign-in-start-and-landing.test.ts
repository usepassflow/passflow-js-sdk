import { describe, expect, test } from 'vitest';
import { Providers } from '../../lib/api/model';
import { PassflowEvent } from '../../lib/index';
import { CODE, FED_SLOT, fedPayload, harness, until } from '../helpers/pkce-harness';

describe('first-factor provider events', () => {
  test.each([
    ['redirect', Providers.google],
    ['redirect', Providers.facebook],
    ['popup navigation fallback', Providers.google],
    ['legacy slot', Providers.google],
  ] as const)('TEST-19 REQ-14 %s landing reports the saved provider (%s) after a reload', async (flow, provider) => {
    const h = harness();
    const payload = { ...fedPayload(), provider };
    if (flow === 'popup navigation fallback') {
      h.popup((url) => {
        h.navigations.push(url);
        // A navigation unloads the opener; no popup callback will resolve in it.
        return new Promise<never>(() => {});
      });
      h.sdk.federatedAuthWithPopup(payload);
    } else {
      h.sdk.federatedAuthWithRedirect(payload);
    }
    await until(() => h.navigations.length === 1);
    h.sdk.dispose();
    if (flow === 'legacy slot') {
      // A page opened by an older SDK has a valid proof but no provider metadata.
      const slot = JSON.parse(sessionStorage.getItem(FED_SLOT)!);
      delete slot.provider;
      sessionStorage.setItem(FED_SLOT, JSON.stringify(slot));
    }
    h.land(`https://app.example/callback?code=${CODE}&user_state=returning&appid=test-app-id`);
    const next = h.client({ parseQueryParams: true, deferFederatedLanding: true });
    expect(next.sdk.completeFederatedLanding()).toBe(true);
    await until(() => next.of(PassflowEvent.SignIn).length > 0);

    const events = next.of(PassflowEvent.SignIn);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ source: 'federated-landing' });
    if (flow === 'legacy slot') expect(events[0]).not.toHaveProperty('provider');
    else expect(events[0]).toHaveProperty('provider', provider);
  });

  test.each([
    [{ connection_id: 'corp-42' }, { provider: 'conn_corp-42' }],
    [{ email: 'person@example.org' }, { email: 'person@example.org' }],
  ] as const)('TEST-20 REQ-15 enterpriseStart announces %j before sending its request', async (target, expected) => {
    const h = harness({ pkce: false });
    const answer = { auth_url: 'https://api.example/continue' };
    let eventsAtRequest: unknown[] = [];
    h.reply('/auth/enterprise/start', () => {
      eventsAtRequest = h.of(PassflowEvent.SignInStart);
      return answer;
    });
    await expect(h.sdk.enterpriseStart({ ...target, redirect_url: 'https://rp.example/callback' })).resolves.toEqual(answer);
    expect(eventsAtRequest).toEqual([expected]);
    expect(h.of(PassflowEvent.SignInStart)).toEqual([expected]);
  });
});
