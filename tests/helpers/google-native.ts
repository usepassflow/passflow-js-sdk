import type { AppSettingsGoogle } from '../../lib/index';

export const START = '/auth/federated/native/start/google';
export const COMPLETE = '/auth/federated/native/complete/google';
export const GOOGLE_TOKEN = 'fixture.google.assertion';
export const CHALLENGE = { challenge_id: 'native-challenge', nonce: 'server-nonce', expires_in: 600 };
export const GOOGLE: AppSettingsGoogle = {
  client_id: 'app-client.apps.googleusercontent.com',
  fedcm_active_config_url: 'https://accounts.google.com/gsi/fedcm/config/active.json',
  fedcm_passive_config_url: 'https://accounts.google.com/gsi/fedcm/config/passive.json',
  token_delivery: 'json_body',
};
