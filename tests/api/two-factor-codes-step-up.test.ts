/**
 * Recovery codes for a code user with the step-up installed: the 403
 * `error.2fa.recovery_codes.step_up_required` opens the prompt, and after a step-up the setup
 * request is sent once more with the same body. When the step-up does not act or is cancelled, the
 * caller gets the typed error or the step-up's own error.
 * Real Axios interceptors run; the step-up's start and commit calls are stubbed.
 */
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { AuthAPI } from '../../lib/api';
import { UpgradeAPI } from '../../lib/api/upgrade';
import {
  Passflow,
  PassflowRecoveryCodesStepUpRequiredError,
  type Tokens,
  totpFactor,
  UpgradeCancelledError,
} from '../../lib/index';
import { TEST_CONFIG } from '../helpers/fixtures';
import { jwt } from '../refresh/jwt';

const CONFIG = {
  ...TEST_CONFIG,
  url: 'https://passflow.example.test',
  keyStoragePrefix: '',
  parseQueryParams: false,
  refreshCoordination: 'none' as const,
};
const START = '/v2/user/2fa/setup/start';
const CHALLENGE = 'Bearer error="insufficient_user_authentication", acr_values="2"';
const STARTED = { setup_id: 'setup-1', method: 'recovery_codes', code_sent_to: '+1 ***-***-1234' };

let issued = 0;
const pairOf = (iat: number): Tokens => {
  issued += 1;
  return {
    access_token: jwt({ sub: 'user-1', sid: 's1', exp: 4_102_444_800, iat, acr: '1', jti: `a-${issued}`, type: 'access' }),
    refresh_token: jwt({ sub: 'user-1', sid: 's1', exp: 4_102_444_800, iat, jti: `r-${issued}`, type: 'refresh' }),
    scopes: TEST_CONFIG.scopes,
  };
};

let instance: Passflow | undefined;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  instance?.dispose();
  instance = undefined;
  vi.restoreAllMocks();
});

/** The first setup start is refused below level 2; any later one is answered. */
function setup(before: Tokens) {
  const starts: InternalAxiosRequestConfig[] = [];
  const adapter: AxiosAdapter = async (config) => {
    const answer = (status: number, data: unknown, headers: Record<string, string> = {}) => ({
      config,
      data,
      headers: new AxiosHeaders({ 'content-type': 'application/json', ...headers }),
      status,
      statusText: '',
    });
    if (config.url === '/app/settings') return answer(200, { id: CONFIG.appId, pkce_enabled: false });
    // A replay carries the absolute URL of the request it repeats.
    if (new URL(axios.getUri(config)).pathname !== START) {
      throw new Error('Unexpected SDK request: ' + axios.getUri(config));
    }
    starts.push(config);
    if (starts.length > 1) return answer(200, STARTED);
    const refused = answer(
      403,
      {
        error: {
          id: 'error.2fa.recovery_codes.step_up_required',
          status: 403,
          message: 'Sign in with a stronger second factor to get recovery codes.',
          time: '2026-12-01T00:00:00Z',
        },
      },
      { 'www-authenticate': CHALLENGE },
    );
    throw new AxiosError('HTTP 403', AxiosError.ERR_BAD_REQUEST, config, {}, refused);
  };
  const create = axios.create.bind(axios);
  vi.spyOn(axios, 'create').mockImplementation((config) => create({ ...config, adapter }));
  const passflow = new Passflow(CONFIG);
  passflow.setTokens(before);
  instance = passflow;
  return { passflow, starts };
}

function stubStepUp(after: Tokens) {
  const start = vi.spyOn(UpgradeAPI.prototype, 'startUpgrade').mockResolvedValue({
    challenge_id: 'upgrade-1',
    method: 'totp',
    expires_at: '2099-01-01T00:00:00Z',
  } as never);
  const commit = vi.spyOn(AuthAPI.prototype, 'refreshToken').mockResolvedValue({ ...after } as never);
  return { start, commit };
}

const submitTotp = async (request: { onFactorSelected: (factor: 'totp') => void }) => {
  request.onFactorSelected('totp');
  return { type: 'submit' as const, factor: 'totp' as const, code: '123456' };
};

async function rejection(result: Promise<unknown>): Promise<unknown> {
  try {
    await result;
  } catch (error) {
    return error;
  }
  throw new Error('expected the call to reject');
}

describe('startRecoveryCodesByCode with the step-up installed', () => {
  test('after a step-up the start is sent once more, with the same body and the new token, and resolves', async () => {
    const before = pairOf(1_700_000_000);
    const after = pairOf(1_700_000_060);
    const { commit } = stubStepUp(after);
    const { passflow, starts } = setup(before);
    const prompt = vi.fn(submitTotp);
    const disable = passflow.upgrade.enable({ factors: [totpFactor], prompt });
    try {
      const started = await passflow.twoFactor.startRecoveryCodesByCode('sms_otp');

      expect(started).toEqual(STARTED);
      expect(prompt).toHaveBeenCalledTimes(1);
      expect(commit).toHaveBeenCalledTimes(1);
      expect(starts).toHaveLength(2);
      expect(starts.map((s) => JSON.parse(String(s.data)))).toEqual([
        { method: 'recovery_codes', via: 'sms_otp' },
        { method: 'recovery_codes', via: 'sms_otp' },
      ]);
      expect(starts.map((s) => s.headers.get('Authorization'))).toEqual([
        `Bearer ${before.access_token}`,
        `Bearer ${after.access_token}`,
      ]);
    } finally {
      disable();
    }
  });

  test('a cancelled step-up rejects with the step-up error and sends nothing more', async () => {
    const { commit } = stubStepUp(pairOf(1_700_000_060));
    const { passflow, starts } = setup(pairOf(1_700_000_000));
    const disable = passflow.upgrade.enable({ factors: [totpFactor], prompt: async () => ({ type: 'cancel' as const }) });
    try {
      const error = await rejection(passflow.twoFactor.startRecoveryCodesByCode('sms_otp'));

      expect(error).toBeInstanceOf(UpgradeCancelledError);
      expect(commit).not.toHaveBeenCalled();
      expect(starts).toHaveLength(1);
    } finally {
      disable();
    }
  });

  test('a replay policy that refuses POST leaves the typed error, with the level to step up to', async () => {
    stubStepUp(pairOf(1_700_000_060));
    const { passflow, starts } = setup(pairOf(1_700_000_000));
    const prompt = vi.fn(submitTotp);
    const disable = passflow.upgrade.enable({ factors: [totpFactor], prompt, replay: 'idempotent-only' });
    try {
      const error = await rejection(passflow.twoFactor.startRecoveryCodesByCode('sms_otp'));

      expect(error).toBeInstanceOf(PassflowRecoveryCodesStepUpRequiredError);
      expect((error as PassflowRecoveryCodesStepUpRequiredError).challenge).toMatchObject({
        acrValues: '2',
        requiredLevel: 2,
      });
      expect(prompt).not.toHaveBeenCalled();
      expect(starts).toHaveLength(1);
    } finally {
      disable();
    }
  });
});
