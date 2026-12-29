/**
 * The types of single sign-on, and the enterprise types that are gone. `expectTypeOf` and
 * `@ts-expect-error` check nothing at run time: `pnpm test` runs tsc over `*-types.test.ts` files.
 */
import { describe, expect, expectTypeOf, test } from 'vitest';
import type * as publicApi from '../../lib/index';
import type {
  AppSettingsSso,
  AppSettingsSsoConnection,
  Passflow,
  PassflowAuthOptions,
  PassflowError,
  PassflowFederatedAuthPayload,
  PassflowOperation,
  PassflowResponseError,
  PassflowSsoAuthPayload,
  PassflowSsoCompanyLogin,
  PassflowSsoLoginPage,
} from '../../lib/index';

describe('single sign-on types', () => {
  test('TEST-28 REQ-2 REQ-3 REQ-4 the new types describe the contract', () => {
    type Settings = Awaited<ReturnType<Passflow['getAppSettings']>>;
    expectTypeOf<AppSettingsSsoConnection>().toEqualTypeOf<{ id: string; name: string; provider: string }>();
    expectTypeOf<AppSettingsSso>().toEqualTypeOf<{
      enabled: boolean;
      only: boolean;
      connections: AppSettingsSsoConnection[];
    }>();
    expectTypeOf<Settings['sso']>().toEqualTypeOf<AppSettingsSso | undefined>();
    expectTypeOf<PassflowSsoLoginPage>().toEqualTypeOf<{ company?: string; connection: AppSettingsSsoConnection }>();
    expectTypeOf<Passflow['ssoLoginPage']>().parameters.toEqualTypeOf<[connectionId: string]>();
    expectTypeOf<Passflow['ssoLoginPage']>().returns.toEqualTypeOf<Promise<PassflowSsoLoginPage>>();
    expectTypeOf<Passflow['ssoWithRedirect']>().parameters.toEqualTypeOf<
      [payload: PassflowSsoAuthPayload, options?: PassflowAuthOptions]
    >();
    expectTypeOf<Passflow['ssoWithRedirect']>().returns.toEqualTypeOf<void>();
    expectTypeOf<PassflowSsoAuthPayload['connection_id']>().toEqualTypeOf<string>();
    expectTypeOf<PassflowSsoAuthPayload['login_hint']>().toEqualTypeOf<string | undefined>();
    expectTypeOf<PassflowSsoAuthPayload>().not.toHaveProperty('provider');
    // The SDK makes the PKCE pair itself.
    expectTypeOf<Extract<keyof PassflowSsoAuthPayload, 'code_challenge' | 'code_challenge_method'>>().toBeNever();
  });

  test('TEST-31 ssoCompanyLogin has a connection id exactly when a company login is offered', () => {
    expectTypeOf<PassflowSsoCompanyLogin>().toEqualTypeOf<
      { company_login: 'none' } | { company_login: 'possible' | 'required'; connection_id: string }
    >();
    expectTypeOf<Passflow['ssoCompanyLogin']>().parameters.toEqualTypeOf<[email: string]>();
    expectTypeOf<Passflow['ssoCompanyLogin']>().returns.toEqualTypeOf<Promise<PassflowSsoCompanyLogin>>();
    expectTypeOf<'sso.company-login'>().toMatchTypeOf<PassflowOperation>();
    expectTypeOf<PassflowError['connection_id']>().toEqualTypeOf<string | undefined>();
    expectTypeOf<PassflowResponseError['error']['connection_id']>().toEqualTypeOf<string | undefined>();
  });

  test('TEST-29 REQ-1 the removed types and fields are type errors', () => {
    const federated: PassflowFederatedAuthPayload = {
      redirect_url: 'https://app.example/callback',
      // @ts-expect-error a connection is not a federated provider
      provider: 'conn_x',
    };
    expect(federated.redirect_url).toBe('https://app.example/callback');
    expectTypeOf<PassflowFederatedAuthPayload>().not.toHaveProperty('login_hint');
    expectTypeOf<Awaited<ReturnType<Passflow['getAppSettings']>>>().not.toHaveProperty('connections');

    type Removed = [
      // @ts-expect-error removed
      publicApi.AppSettingsConnection,
      // @ts-expect-error removed
      publicApi.PassflowEnterpriseAuthPayload,
      // @ts-expect-error removed
      publicApi.PassflowEnterpriseConnection,
      // @ts-expect-error removed
      publicApi.PassflowEnterpriseProtocol,
      // @ts-expect-error removed
      publicApi.PassflowEnterpriseResolveResponse,
      // @ts-expect-error removed
      publicApi.PassflowEnterpriseStartBody,
      // @ts-expect-error removed
      publicApi.PassflowEnterpriseTarget,
    ];
    expectTypeOf<Removed['length']>().toEqualTypeOf<7>();
  });
});
