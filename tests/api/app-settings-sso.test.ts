/**
 * `AppSettings.sso` as `GET /app/settings` answers it, read through a real `Passflow`
 * over the stubbed transport.
 */
import { describe, expect, expectTypeOf, test } from 'vitest';
import type { AppSettings, AppSettingsSso, AppSettingsSsoConnection } from '../../lib/index';
import { harness, NO_BOT_MODE, SETTINGS_PATH } from '../anti-bot/harness';

describe('getAppSettings: sso', () => {
  test('returns the sso block the server answered, unchanged', async () => {
    const answered: AppSettingsSso = {
      enabled: true,
      only: false,
      connections: [
        { id: 'acme', name: 'Acme Corp', provider: 'okta' },
        { id: '01hzy3', name: 'Globex', provider: 'entra' },
      ],
    };
    const h = harness({ ...NO_BOT_MODE, sso: answered });

    const { sso } = await h.sdk.getAppSettings();

    expect(sso).toEqual({
      enabled: true,
      only: false,
      connections: [
        { id: 'acme', name: 'Acme Corp', provider: 'okta' },
        { id: '01hzy3', name: 'Globex', provider: 'entra' },
      ],
    });
    expect(h.wire(SETTINGS_PATH)).toHaveLength(1);
  });

  test('keeps an empty list as an empty list', async () => {
    const h = harness({ ...NO_BOT_MODE, sso: { enabled: false, only: false, connections: [] } });

    const settings = await h.sdk.getAppSettings();

    expect(settings.sso).toEqual({ enabled: false, only: false, connections: [] });
  });

  test('leaves sso undefined when the server omits the block', async () => {
    const h = harness({ ...NO_BOT_MODE });

    const settings = await h.sdk.getAppSettings();

    expect(settings.sso).toBeUndefined();
    expect('sso' in settings).toBe(false);
    expect(h.wire(SETTINGS_PATH)).toHaveLength(1);
  });

  test('the block is typed, and the list of connections beside it is gone', () => {
    expectTypeOf<AppSettings['sso']>().toEqualTypeOf<AppSettingsSso | undefined>();
    expectTypeOf<AppSettingsSso>().toEqualTypeOf<{
      enabled: boolean;
      only: boolean;
      connections: AppSettingsSsoConnection[];
    }>();
    expectTypeOf<AppSettingsSsoConnection>().toEqualTypeOf<{ id: string; name: string; provider: string }>();
    expectTypeOf<AppSettings>().not.toHaveProperty('connections');
  });
});
