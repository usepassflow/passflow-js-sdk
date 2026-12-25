import { expect, expectTypeOf, test } from 'vitest';
import {
  type HostedSession,
  type HostedSessionInfo,
  type HostedSessionState,
  type Passflow,
  type PassflowAuthorizationResponse,
  type PassflowConfig,
  PassflowEvent,
  type PassflowValidationResponse,
  type UpgradeSessionChangedError,
} from '../../lib';

test('REQ-18 exposes hosted configuration, state, responses and events from the package root', () => {
  expect(PassflowEvent.HostedSessionChanged).toBe('hostedSessionChanged');
  expectTypeOf<PassflowConfig['hostedSession']>().toEqualTypeOf<boolean | undefined>();
  expectTypeOf<Passflow['hostedSession']>().toEqualTypeOf<HostedSession | undefined>();
  expectTypeOf<HostedSession['state']>().toEqualTypeOf<HostedSessionState>();
  expectTypeOf<HostedSession['refresh']>().returns.toEqualTypeOf<Promise<HostedSessionState>>();
  expectTypeOf<HostedSession['fetch']>().returns.toEqualTypeOf<Promise<Response>>();
  expectTypeOf<Extract<HostedSessionState, { status: 'signed-in' }>['session']>().toEqualTypeOf<HostedSessionInfo>();
  expectTypeOf<HostedSessionInfo['authTime']>().toEqualTypeOf<number>();
  expectTypeOf<HostedSessionInfo['expiresAt']>().toEqualTypeOf<number>();
  expectTypeOf<HostedSessionInfo['appId']>().toEqualTypeOf<string | undefined>();
  expectTypeOf<HostedSessionInfo['accountHint']>().toEqualTypeOf<string | undefined>();
  expectTypeOf<PassflowAuthorizationResponse['hosted_session']>().toEqualTypeOf<true | undefined>();
  expectTypeOf<PassflowAuthorizationResponse['tenant_id']>().toEqualTypeOf<string | undefined>();
  expectTypeOf<PassflowValidationResponse['hosted_session']>().toEqualTypeOf<true | undefined>();
  expectTypeOf<PassflowValidationResponse['sign_in_method']>().toEqualTypeOf<string | undefined>();
  expectTypeOf<UpgradeSessionChangedError['cause']>().toEqualTypeOf<unknown>();
});
