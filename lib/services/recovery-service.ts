import {
  ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID,
  ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID,
  type AccountRecoveryCodeSent,
  type AccountRecoveryIdentifier,
  type AccountRecoveryProof,
  type AccountRecoveryResult,
  type AccountRecoverySecondProof,
  type AccountRecoveryStart,
  type AccountRecoveryStep,
  type PassflowAuthOptions,
  PassflowError,
  type PassflowSuccessResponse,
} from '../api/model';
import type { AccountRecoveryStepAnswer, RecoveryAPI } from '../api/recovery';
import { notifyError } from '../error-report';
import type { PlatformAdapter } from '../platform';
import type { PassflowOperation, PassflowStore } from '../store';
import { normalizeRecoveryCode } from '../utils/validation';

/** The errors after which the server no longer takes the recovery session. */
const SESSION_OVER_IDS = [ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID, ACCOUNT_RECOVERY_INCOMPLETE_ERROR_ID];

/** The code in the form the server saved it in. One that cannot be read goes as typed: the server refuses it. */
const savedCode = (code: string): string => normalizeRecoveryCode(code) ?? code;

/** What the server answers when the recovery session is over. */
const sessionEnded = (): PassflowError =>
  new PassflowError({
    id: ACCOUNT_RECOVERY_SESSION_ENDED_ERROR_ID,
    message: 'Your time to set up a new login is over. Start again.',
    status: 401,
    location: 'passflow.recovery',
    time: new Date().toISOString(),
  });

/**
 * Recovers an account for a person who cannot log in: prove who you are, then set up a new passkey
 * or password. It signs nobody in, and does not touch the session the SDK stores.
 *
 * The recovery session of the steps in between is kept in this object only. It is never in an
 * answer, an event, an error or the storage, and a reload loses it.
 */
export class RecoveryService {
  private session?: { token: string; expiresAt: number };
  /** Names the current recovery. An answer to a call of an older one changes nothing here. */
  private recovery!: number;

  constructor(
    private api: RecoveryAPI,
    private subscribeStore: PassflowStore,
    private platform: PlatformAdapter,
    /** Drops an older sign-in that waits for its second factor: it began with a login that is gone. */
    private loginChanged: () => void,
  ) {
    // Out of logs and JSON of this object. Not a `#` field: that breaks when an app wraps the SDK in a Proxy.
    Object.defineProperty(this, 'session', { value: undefined, writable: true, enumerable: false });
    Object.defineProperty(this, 'recovery', { value: 0, writable: true, enumerable: false });
  }

  /** Emails a code. The answer is the same for a known and an unknown account. */
  start(who: AccountRecoveryIdentifier, options?: PassflowAuthOptions): Promise<AccountRecoveryStart> {
    this.cancel();
    return this.reported('recovery.start', () => this.api.start(who, options));
  }

  /** Asks the app's administrator for help. */
  requestAdmin(who: AccountRecoveryIdentifier, options?: PassflowAuthOptions): Promise<PassflowSuccessResponse> {
    return this.reported('recovery.request-admin', () => this.api.requestAdmin(who, options));
  }

  /** Sends the first proof. The answer's `next` says what the person does next. */
  verify(proof: AccountRecoveryProof): Promise<AccountRecoveryStep> {
    // A recovery by a saved code or a token begins here, without `start`.
    this.cancel();
    return this.reported('recovery.verify', async (recovery) => {
      const sent = proof.method === 'email_code' ? proof : { ...proof, code: savedCode(proof.code) };
      return this.keepSession(await this.api.verify(sent), recovery);
    });
  }

  /** Sends a code for the second proof to the person's phone or email. */
  sendSecondFactor(method: 'sms_otp' | 'email_otp'): Promise<AccountRecoveryCodeSent> {
    return this.reported('recovery.second-factor.send', () => this.api.sendSecondFactor(this.sessionToken(), method));
  }

  /** Sends the second proof. After a wrong one the person can try again. */
  verifySecondFactor(proof: AccountRecoverySecondProof): Promise<AccountRecoveryStep> {
    return this.reported('recovery.second-factor.verify', async (recovery) => {
      const sent = proof.method === 'recovery_code' ? { ...proof, code: savedCode(proof.code) } : proof;
      return this.keepSession(await this.api.verifySecondFactor(this.sessionToken(), sent), recovery);
    });
  }

  /**
   * Creates a passkey as the new login, which ends the recovery.
   * @param options.relyingPartyId - default: the page's host name
   */
  addPasskey(options: { relyingPartyId?: string } = {}): Promise<AccountRecoveryResult> {
    return this.reported('recovery.passkey.add', async (recovery) => {
      const session = this.sessionToken();
      if (!this.platform.passkeys) throw new Error('Passkeys are not supported on this platform');
      const relyingPartyId = options.relyingPartyId || this.platform.getCurrentUrl()?.hostname;
      const { challenge_id, publicKey } = await this.api.passkeyStart(session, relyingPartyId);
      const passkey = await this.platform.passkeys.startRegistration(publicKey);
      if (!passkey) throw new Error('Passkey registration was not completed');
      // Read again: the recovery can be cancelled, replaced, or its time over, while the prompt is open.
      const result = await this.api.passkeyComplete(this.sessionToken(recovery), challenge_id, passkey);
      this.loginChanged();
      if (recovery === this.recovery) this.cancel();
      return result;
    });
  }

  /** Sets a password as the new login, which ends the recovery. */
  setPassword(password: string): Promise<AccountRecoveryResult> {
    return this.reported('recovery.password.set', async (recovery) => {
      const result = await this.api.setPassword(this.sessionToken(), password);
      this.loginChanged();
      if (recovery === this.recovery) this.cancel();
      return result;
    });
  }

  /** Forgets the recovery session. Nothing is sent. */
  cancel(): void {
    this.recovery += 1;
    this.session = undefined;
  }

  /** Keeps the answer's session, which replaces the one before, and returns the answer without it. A late answer rejects. */
  private keepSession({ recovery_session, ...step }: AccountRecoveryStepAnswer, recovery: number): AccountRecoveryStep {
    if (recovery !== this.recovery) throw sessionEnded();
    this.session =
      recovery_session && step.next !== 'admin'
        ? { token: recovery_session, expiresAt: Date.now() + step.expires_in * 1000 }
        : undefined;
    return step;
  }

  /** The bearer of the next call of `recovery`. Without one it throws what the server would answer. */
  private sessionToken(recovery = this.recovery): string {
    if (recovery === this.recovery && this.session && Date.now() < this.session.expiresAt) return this.session.token;
    throw sessionEnded();
  }

  private async reported<T>(operation: PassflowOperation, call: (recovery: number) => Promise<T>): Promise<T> {
    const { recovery } = this;
    try {
      return await call(recovery);
    } catch (error) {
      const over = error instanceof PassflowError && SESSION_OVER_IDS.includes(error.id);
      // Not `cancel()`: a `verify()` on its way goes on.
      if (over && recovery === this.recovery) this.session = undefined;
      notifyError(this.subscribeStore, {
        operation,
        message: error instanceof Error ? error.message : 'Account recovery failed',
        originalError: error,
        code: error instanceof PassflowError ? error.id : undefined,
      });
      throw error;
    }
  }
}
