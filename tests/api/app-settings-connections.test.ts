/**
 * `AppSettings.connections` as `GET /app/settings` answers it, read through a real `Passflow`
 * over the stubbed transport.
 */
import { describe, expect, test } from 'vitest';
import type { AppSettingsConnection } from '../../lib/index';
import { harness, NO_BOT_MODE, SETTINGS_PATH } from '../anti-bot/harness';

describe('getAppSettings: connections', () => {
  test('returns the connections the server answered, unchanged', async () => {
    const h = harness({
      ...NO_BOT_MODE,
      connections: [
        { id: 'acme', name: 'Acme Corp', provider: 'okta' },
        { id: '01hzy3', name: 'Globex', provider: 'entra' },
      ],
    });

    const settings = await h.sdk.getAppSettings();
    const connections: AppSettingsConnection[] | undefined = settings.connections;

    expect(connections).toEqual([
      { id: 'acme', name: 'Acme Corp', provider: 'okta' },
      { id: '01hzy3', name: 'Globex', provider: 'entra' },
    ]);
    expect(h.wire(SETTINGS_PATH)).toHaveLength(1);
  });

  test('keeps an empty list as an empty list', async () => {
    const h = harness({ ...NO_BOT_MODE, connections: [] });

    const settings = await h.sdk.getAppSettings();

    expect(settings.connections).toEqual([]);
  });

  test('leaves connections undefined when the server omits the field', async () => {
    const h = harness({ ...NO_BOT_MODE });

    const settings = await h.sdk.getAppSettings();
    const connections: AppSettingsConnection[] | undefined = settings.connections;

    expect(connections).toBeUndefined();
    expect('connections' in settings).toBe(false);
    expect(h.wire(SETTINGS_PATH)).toHaveLength(1);
  });
});
