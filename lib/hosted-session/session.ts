import { PassflowError } from '../api/model';
import { unpatchedFetch } from '../interceptors/fetch-registry';
import { getDefaultLogger } from '../services/logger';
import { PassflowEvent, type PassflowStore } from '../store';
import { UpgradeErrorIds, UpgradeSessionChangedError } from '../upgrade/errors';
import { addHostedHeaders, attachHostedAxios, headersFetch, observeFetch } from './requests';
import {
  HOSTED_SESSION_REQUIRED_ERROR_ID,
  type HostedSessionCore,
  type HostedSessionInfoWire,
  type HostedSessionState,
  unsupported,
} from './types';

const INFO_LOCATION = 'hostedSession.refresh';

export type HostedSessionDeps = {
  /** The server's address: the config's `url`, or the default one. */
  url: string;
  readInfo: () => Promise<HostedSessionInfoWire>;
  configAppId: () => string | undefined;
  deviceId: () => string;
  store: PassflowStore;
};

const sessionError = (id: string, message: string, status: number): PassflowError =>
  new PassflowError({ id, message, status, location: INFO_LOCATION, time: new Date().toISOString() });

/** A 200 that is not the session's info (a proxy's page, say) is a failed read, not a signed-out session. */
const toState = (info: HostedSessionInfoWire | undefined): HostedSessionState => {
  if (
    typeof info?.sub !== 'string' ||
    info.sub === '' ||
    typeof info.acr !== 'string' ||
    typeof info.auth_time !== 'number' ||
    typeof info.expires_at !== 'number'
  ) {
    return {
      status: 'error',
      error: sessionError('error.hosted_session.info', 'The server did not answer with a session', 200),
    };
  }
  return {
    status: 'signed-in',
    session: {
      sub: info.sub,
      acr: info.acr,
      amr: info.amr ?? [],
      methods: info.methods ?? [],
      authTime: info.auth_time,
      expiresAt: info.expires_at,
      ...(info.app_id ? { appId: info.app_id } : {}),
      ...(info.account ? { account: info.account } : {}),
    },
  };
};

const toFailure = (error: unknown): HostedSessionState => {
  if (error instanceof PassflowError) {
    const signedOut = error.status === 401 && error.id === HOSTED_SESSION_REQUIRED_ERROR_ID;
    return signedOut ? { status: 'signed-out' } : { status: 'error', error };
  }
  return { status: 'error', error: sessionError('error.hosted_session.info', 'The session could not be read', 0) };
};

/** The hosted login page's cookie session: its state, the read, the 401 rule and the requests. */
export const createHostedSession = (deps: HostedSessionDeps): HostedSessionCore => {
  const { url, readInfo, configAppId, deviceId, store } = deps;
  const serverOrigin = new URL(url).origin;
  let state: HostedSessionState = { status: 'loading' };
  let started = 0;
  let latest: Promise<HostedSessionState>;

  const set = (next: HostedSessionState): void => {
    const unchanged = next.status === state.status && (next.status === 'signed-out' || next.status === 'loading');
    state = next;
    if (unchanged) return;
    try {
      store.notify(PassflowEvent.HostedSessionChanged, { state });
    } catch (error) {
      // A subscriber's failure is not the read's: `refresh()` never rejects.
      getDefaultLogger().warn('Passflow: a HostedSessionChanged subscriber threw', error);
    }
  };

  const refresh = (): Promise<HostedSessionState> => {
    if (state.status === 'error') set({ status: 'loading' });
    started += 1;
    const mine = started;
    latest = readInfo()
      .then(toState, toFailure)
      .then((next) => {
        // A newer read decides, for this caller too.
        if (mine !== started) return latest;
        set(next);
        return next;
      });
    return latest;
  };

  const session = () => (state.status === 'signed-in' ? state.session : undefined);
  const sessionSub = () => session()?.sub;
  const setSignedOut = (): void => set({ status: 'signed-out' });

  const onUnauthorized = (errorId: string | undefined, ownBearer: boolean): void => {
    // The second id is the server's answer when the cookie is gone and the request had no token.
    if (errorId === HOSTED_SESSION_REQUIRED_ERROR_ID || (errorId === UpgradeErrorIds.tokenInvalid && !ownBearer)) {
      setSignedOut();
    }
  };

  const helperValues = () => ({ deviceId: deviceId(), appId: session()?.appId ?? configAppId() });

  return {
    get state() {
      return state;
    },
    refresh,

    async fetch(path, init) {
      const appId = session()?.appId;
      if (!appId || !path.startsWith('/')) throw unsupported('hostedSession.fetch');
      let target: URL;
      try {
        target = new URL(url.replace(/\/+$/, '') + path);
      } catch {
        throw unsupported('hostedSession.fetch');
      }
      if (target.origin !== serverOrigin) throw unsupported('hostedSession.fetch');
      const headers = new Headers(init?.headers);
      headers.delete('authorization');
      addHostedHeaders(headers, { deviceId: deviceId(), appId });
      // Past the SDK's own global patch, which would open a step-up on a challenge.
      const send = observeFetch(unpatchedFetch(), serverOrigin, { onUnauthorized });
      return await send(target.href, { ...init, headers, credentials: 'include', redirect: 'error' });
    },

    requests: {
      headersFetch: (next) => headersFetch(next, serverOrigin, helperValues),
      observeFetch: (next) => observeFetch(next, serverOrigin, { onUnauthorized }),
      attachAxios: (host) => attachHostedAxios(host, serverOrigin, helperValues, { onUnauthorized, sessionSub }),
    },
    sessionAppId: () => session()?.appId,
    sessionSub,
    setSignedOut,
    onUnauthorized,

    async refreshAfterSignIn() {
      const next = await refresh();
      if (next.status === 'signed-in') return undefined;
      return next.status === 'error'
        ? next.error
        : sessionError(HOSTED_SESSION_REQUIRED_ERROR_ID, 'The sign-in finished, but the server has no session for it', 401);
    },

    async confirmAfterStepUp(startedWithSub) {
      // Never read: a sign-in for a request of another Passflow app or an OAuth app is under way, and its page does not
      // read the session.
      // A person known when the step-up began is checked even while a read is pending.
      if (state.status === 'loading' && startedWithSub === undefined) return;
      const next = await refresh();
      if (next.status === 'error') throw new UpgradeSessionChangedError(undefined, next.error);
      if (next.status !== 'signed-in' || next.session.sub !== startedWithSub) throw new UpgradeSessionChangedError();
    },
  };
};
