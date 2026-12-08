/**
 * The ids of the browser risk providers an app has on (`attack_protection` in its settings): the
 * Fingerprint agent's `event_id`, the Stytch telemetry id and the Castle request token, sent on
 * `signIn` and `signUp` only.
 *
 * The SDK loads no vendor script: the app gives a function that returns each id. Without one, or
 * when it fails, the request goes out without that provider's header and the server applies the
 * app's policy for a missing id. Nothing here ever throws.
 *
 * @module attack-protection/risk-ids
 */

import type { AntiBotOperation } from '../anti-bot/types';
import type { AppSettings } from '../api/model';
import { CASTLE_REQUEST_TOKEN_HEADER_KEY, FINGERPRINT_EVENT_HEADER_KEY, STYTCH_TELEMETRY_HEADER_KEY } from '../constants';
import { getDefaultLogger } from '../services/logger';

/** The requests whose answer the server's risk providers judge. */
export type RiskIdOperation = 'sign-in' | 'sign-up';

/** What a risk id function is asked for: one provider that is on, with its public values. */
export type RiskIdContext =
  | { provider: 'fingerprint'; publicKey: string; region: string; operation: RiskIdOperation }
  | { provider: 'stytch'; publicToken: string; operation: RiskIdOperation }
  | { provider: 'castle'; publishableKey: string; operation: RiskIdOperation };

/**
 * Resolves with the provider's id for this request: the Fingerprint agent's `event_id`, the
 * Stytch telemetry id, or the Castle request token. Called once per provider per request; a resend calls it again. The request
 * waits for it, so it should resolve quickly.
 */
export type RiskIdProvider = (context: RiskIdContext) => Promise<string>;

export type RiskIds = {
  setProvider(provider: RiskIdProvider | undefined): void;
  /** The provider-id headers of one request; `{}` for any other operation. Never rejects. */
  headersFor(operation: AntiBotOperation): Promise<Record<string, string>>;
};

export type RiskIdsDeps = {
  /** This app's settings; `undefined` while there is no app id. */
  readSettings: () => Promise<AppSettings | undefined>;
};

const isRiskIdOperation = (operation: AntiBotOperation): operation is RiskIdOperation =>
  operation === 'sign-in' || operation === 'sign-up';

export function createRiskIds(deps: RiskIdsDeps): RiskIds {
  let riskIdProvider: RiskIdProvider | undefined;

  /** One provider's header, or none when the function rejects or gives no id. */
  const headerFrom = async (
    provider: RiskIdProvider,
    context: RiskIdContext,
    header: string,
  ): Promise<[string, string] | undefined> => {
    try {
      const id = await provider(context);
      if (typeof id === 'string' && id !== '') return [header, id];
      getDefaultLogger().warn(`Passflow: the risk id function gave no ${context.provider} id; ${header} is not sent.`);
    } catch (error) {
      getDefaultLogger().warn(`Passflow: the risk id function failed for ${context.provider}; ${header} is not sent.`, error);
    }
    return undefined;
  };

  return {
    setProvider(provider) {
      riskIdProvider = provider;
    },

    async headersFor(operation) {
      if (!isRiskIdOperation(operation)) return {};
      const settings = (await deps.readSettings().catch(() => undefined))?.attack_protection;
      if (!(settings?.fingerprint || settings?.stytch || settings?.castle)) return {};

      const provider = riskIdProvider;
      if (!provider) {
        getDefaultLogger().warn(
          'Passflow: this app has a browser risk provider on. Call setRiskIdProvider() to send its id with each sign-in.',
        );
        return {};
      }

      const headers = await Promise.all([
        settings.fingerprint
          ? headerFrom(
              provider,
              {
                provider: 'fingerprint',
                publicKey: settings.fingerprint.public_key,
                region: settings.fingerprint.region,
                operation,
              },
              FINGERPRINT_EVENT_HEADER_KEY,
            )
          : undefined,
        settings.stytch
          ? headerFrom(
              provider,
              { provider: 'stytch', publicToken: settings.stytch.public_token, operation },
              STYTCH_TELEMETRY_HEADER_KEY,
            )
          : undefined,
        settings.castle
          ? headerFrom(
              provider,
              { provider: 'castle', publishableKey: settings.castle.publishable_key, operation },
              CASTLE_REQUEST_TOKEN_HEADER_KEY,
            )
          : undefined,
      ]);
      return Object.fromEntries(headers.filter((header) => header !== undefined));
    },
  };
}
