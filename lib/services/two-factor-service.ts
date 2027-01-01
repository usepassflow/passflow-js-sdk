import {
  RegisteredTwoFactorMethod,
  RegisteredTwoFactorMethodsQuery,
  TwoFactorAlternativeRequest,
  TwoFactorChallengeRequest,
  TwoFactorChallengeResponse,
  TwoFactorCodeMethod,
  TwoFactorCompletionOptions,
  TwoFactorConfirmResponse,
  TwoFactorDisableResponse,
  TwoFactorEnrollmentConfirmOptions,
  TwoFactorEnrollmentConfirmResponse,
  TwoFactorEnrollmentResponse,
  TwoFactorMethod,
  TwoFactorPushStatusResponse,
  TwoFactorRecoveryCodesByCodeCompleteResponse,
  TwoFactorRecoveryCodesByCodeStartResponse,
  TwoFactorRecoveryResponse,
  TwoFactorRegenerateResponse,
  TwoFactorSetupLinkResponse,
  TwoFactorSetupMagicLinkSession,
  TwoFactorSetupMagicLinkValidationResponse,
  TwoFactorSetupResponse,
  TwoFactorStatusResponse,
  TwoFactorTrustedDevice,
  TwoFactorVerifyRequestV2,
  TwoFactorVerifyResponse,
  TwoFactorVerifyResponseV2,
} from '../api/model';
import { TwoFactorApiClient } from '../api/two-factor';
import { notifyError } from '../error-report';
import { type OperationErrorPayload, PassflowEvent, type PassflowOperation, PassflowStore } from '../store';
import type { Tokens } from '../types';
import { isValidTOTPCode, normalizeRecoveryCode } from '../utils/validation';

/**
 * Partial auth state for 2FA verification flow
 */
interface PartialAuthState {
  email?: string;
  challengeId?: string;
  tfaToken?: string;
  timestamp: number;
  expiresAt: number;
}

/**
 * The pending sign-in with `stepTokenInMemory`: the only copy, shared by every instance on the page.
 * A reload loses it.
 */
let pendingInMemory: PartialAuthState | undefined;

/** Payload for TwoFactorRequired event */
interface TwoFactorRequiredPayload {
  email: string;
  challengeId: string;
  tfaToken: string;
}

/** Awaited before a finished sign-in is announced. `sessionStored`: whether its session is stored already. */
type BeforeSignIn = (sessionStored: boolean) => void | Promise<void>;

/**
 * Owns what a second factor's answer turns into: this service never stores tokens
 * or holds the PKCE verifier. `AuthService` implements it.
 *
 * With cookie delivery the session is stored before `beforeSignIn`, because the cookies are set with
 * the answer; when it rejects, the session stays. In every other mode nothing is stored or forwarded
 * until it settles; when it rejects, nothing is.
 */
export interface SignInCompleter {
  /** Redeems the code a second factor answered with on a PKCE sign-in, and applies the tokens. */
  completePkceSignIn(code: string, beforeSignIn?: BeforeSignIn): Promise<Tokens>;
  /** Applies the tokens a second factor answered with directly. */
  applyTokens(tokens: Tokens, beforeSignIn?: BeforeSignIn): Promise<void>;
  hasPendingPkceSignIn(): boolean;
  forgetPkceSignIn(): void;
  /** Reports a finished sign-in: emits `SignIn` with these tokens, then runs the session check. */
  notifySignedIn(tokens: Tokens): Promise<void>;
  /** Runs once the second factor's tokens are applied (device-key enrolment). Must not reject. */
  secondFactorCompleted?(): Promise<void>;
}

/** Error with optional id field */
interface ErrorWithId extends Error {
  id?: string;
}

/**
 * Service for managing Two-Factor Authentication
 */
export class TwoFactorService {
  private ownPartialAuthState?: PartialAuthState;
  private readonly PARTIAL_AUTH_TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes timeout
  private readonly SESSION_STORAGE_KEY = 'passflow_2fa_challenge';

  // Digits in the user's TOTP code, from the last server answer that carried them.
  // Undefined until then; cleared with the pending sign-in.
  private totpDigits?: 6 | 8;

  // Magic link session storage (in-memory only for security - no persistence)
  private magicLinkSession?: TwoFactorSetupMagicLinkSession;

  constructor(
    private twoFactorApi: TwoFactorApiClient,
    private subscribeStore: PassflowStore,
    private signInCompleter?: SignInCompleter,
    /** `stepTokenInMemory`: the pending sign-in, its token included, never reaches sessionStorage. */
    private options: { stepTokenInMemory?: boolean } = {},
  ) {
    // Listen for TwoFactorRequired event from AuthService
    // Create a subscriber that handles the TwoFactorRequired event
    const eventSubscriber = {
      onAuthChange: (event: PassflowEvent, payload?: unknown) => {
        if (event === PassflowEvent.TwoFactorRequired) {
          const tfPayload = payload as TwoFactorRequiredPayload;
          this.setPartialAuthState(tfPayload.email, tfPayload.challengeId, tfPayload.tfaToken);
        }
        // A completed sign-in supersedes any pending second factor: one left
        // from an abandoned attempt, or planted with a `#tfa_token=` link,
        // must not send the signed-in user to the 2FA screen.
        if (event === PassflowEvent.SignIn || event === PassflowEvent.Register) {
          this.clearPartialAuthState();
          this.clearMagicLinkSession();
        }
      },
    };

    this.subscribeStore.subscribe(eventSubscriber, [
      PassflowEvent.TwoFactorRequired,
      PassflowEvent.SignIn,
      PassflowEvent.Register,
    ]);
  }

  private get partialAuthState(): PartialAuthState | undefined {
    return this.options.stepTokenInMemory ? pendingInMemory : this.ownPartialAuthState;
  }

  private set partialAuthState(state: PartialAuthState | undefined) {
    if (this.options.stepTokenInMemory) {
      pendingInMemory = state;
    } else {
      this.ownPartialAuthState = state;
    }
  }

  /**
   * Emit error event and throw the error
   * Helper method to ensure errors are properly emitted to subscribers
   */
  private emitErrorAndThrow(error: unknown, operation: PassflowOperation, context: string): never {
    const errorWithId = error as ErrorWithId;
    const errorPayload: OperationErrorPayload = {
      operation,
      message: error instanceof Error ? error.message : `${context} failed`,
      originalError: error,
      code: errorWithId?.id || undefined,
    };
    notifyError(this.subscribeStore, errorPayload);
    throw error;
  }

  /**
   * Get 2FA enrollment status for current user
   */
  async getStatus(): Promise<TwoFactorStatusResponse> {
    try {
      const response = await this.twoFactorApi.getStatus(this.getMagicLinkSessionToken() ?? undefined);
      this.storeTotpDigits(response.totp_digits);
      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.status', 'Get 2FA status');
    }
  }

  /**
   * Begin 2FA setup process
   * Returns secret and QR code for authenticator app
   *
   * With a setup link's session active the call runs on that session, whoever is signed in here.
   */
  async beginSetup(): Promise<TwoFactorSetupResponse> {
    try {
      return this.setupStarted(await this.twoFactorApi.beginSetup(this.getMagicLinkSessionToken() ?? undefined));
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.setup.begin', 'Begin 2FA setup');
    }
  }

  /**
   * Confirm 2FA setup with TOTP code
   * Returns recovery codes that MUST be displayed to user
   *
   * With a setup link's session active the call runs on that session, which it then ends.
   */
  async confirmSetup(code: string): Promise<TwoFactorConfirmResponse> {
    this.assertTotpCode(code);

    try {
      const response = await this.twoFactorApi.confirmSetup({ code }, this.getMagicLinkSessionToken() ?? undefined);
      this.clearMagicLinkSession();
      return this.setupConfirmed(response);
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.setup.confirm', 'Confirm 2FA setup');
    }
  }

  /**
   * What the sign-in waiting on its second factor can do next. Read this before asking for a code:
   * the server decides, and only `verify` means the user has a factor to enter a code from.
   * With a TOTP enrolment the answer carries `totp_digits`, which `verify` then expects.
   */
  async getEnrollment(): Promise<TwoFactorEnrollmentResponse> {
    try {
      const response = await this.twoFactorApi.getEnrollment(this.requirePendingTfaToken());
      this.storeTotpDigits(response.totp_digits);
      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.enrollment.read', 'Read 2FA enrollment');
    }
  }

  /**
   * Email the user a link to set up 2FA (`email_link`). They sign in again after enrolling.
   */
  async sendSetupLink(): Promise<TwoFactorSetupLinkResponse> {
    try {
      return await this.twoFactorApi.sendSetupLink(this.requirePendingTfaToken());
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.enrollment.setup-link', 'Send 2FA setup link');
    }
  }

  /**
   * Begin 2FA setup on the sign-in itself (`direct`).
   */
  async beginEnrollment(): Promise<TwoFactorSetupResponse> {
    try {
      return this.setupStarted(await this.twoFactorApi.beginEnrollment(this.requirePendingTfaToken()));
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.setup.begin', 'Begin 2FA enrollment');
    }
  }

  /**
   * Confirm 2FA setup on the sign-in itself (`direct`). The sign-in stays pending:
   * show the recovery codes, then `verify` with the next authenticator code finishes it.
   *
   * With `completeLogin` the same code finishes the sign-in when the server answers
   * `login_completed`. The order is `TwoFactorEnabled` with the recovery codes, `beforeSignIn`, the
   * session stored, `TwoFactorVerified`, `SignIn`. Without `login_completed` it stays pending.
   *
   * With cookie delivery the session is stored before `beforeSignIn`, because the cookies are set with
   * the answer: only `TwoFactorVerified` and `SignIn` wait, and when it rejects the session stays.
   *
   * @param options.completeLogin - ask the server to finish the sign-in with this code too
   * @param options.trustDevice - with `completeLogin`, ask the server to trust this device
   * @param options.beforeSignIn - with `completeLogin`, awaited with the codes before `SignIn` is sent
   */
  async confirmEnrollment(
    code: string,
    options?: TwoFactorEnrollmentConfirmOptions,
  ): Promise<TwoFactorEnrollmentConfirmResponse> {
    this.assertTotpCode(code);

    try {
      const tfaToken = this.requirePendingTfaToken();
      if (!options?.completeLogin) {
        return this.setupConfirmed(await this.twoFactorApi.confirmEnrollment(tfaToken, { code }));
      }

      // The recovery codes come off first: the rest is stored, forwarded and sent in events.
      const { enabled, recovery_codes, login_completed, ...answer } = await this.twoFactorApi.confirmEnrollment(tfaToken, {
        code,
        complete_login: true,
        ...(options.trustDevice ? { trust_device: true } : {}),
      });
      const confirmed = { enabled, recovery_codes: recovery_codes ?? [] };
      // Before finishing, so the codes reach a subscriber even when finishing fails. The event gets its own
      // copy: a subscriber that clears it must not take the codes from `beforeSignIn` and the result.
      if (enabled !== false) {
        this.setupConfirmed({ ...confirmed, recovery_codes: [...confirmed.recovery_codes] });
      }
      if (login_completed !== true) {
        return { ...answer, ...confirmed };
      }

      const { beforeSignIn } = options;
      const completed = await this.finishSignIn(
        answer,
        beforeSignIn && confirmed.recovery_codes.length > 0
          ? (sessionStored) => {
              // A reload would find the stored session and this spent step together, and ask for a code again.
              if (sessionStored) this.removeStoredStep();
              return beforeSignIn({ recovery_codes: confirmed.recovery_codes });
            }
          : undefined,
      );
      this.subscribeStore.notify(PassflowEvent.TwoFactorVerified, {
        tokens: {
          access_token: completed.access_token,
          refresh_token: completed.refresh_token,
        },
      });
      await this.signInCompleter?.notifySignedIn(completed);
      return { ...completed, ...confirmed, login_completed };
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.setup.confirm', 'Confirm 2FA enrollment');
    }
  }

  /**
   * Refuses a code of the wrong shape before any request: exactly the known digit count, or
   * 6 or 8 digits while the count is unknown (the server then decides).
   */
  private assertTotpCode(code: string): void {
    const digits = this.totpDigits;
    if (digits) {
      if (!isValidTOTPCode(code, digits)) {
        throw new Error(`Invalid TOTP code format. Code must be exactly ${digits} digits.`);
      }
    } else if (!isValidTOTPCode(code, 6) && !isValidTOTPCode(code, 8)) {
      throw new Error('Invalid TOTP code format. Code must be 6 or 8 digits.');
    }
  }

  private requirePendingTfaToken(): string {
    const tfaToken = this.pendingTfaToken();
    if (!tfaToken) {
      throw new Error('2FA verification expired or not required. User must sign in first.');
    }
    return tfaToken;
  }

  /** Keeps the TOTP digit count the server sent; an answer without one leaves it unchanged. */
  private storeTotpDigits(digits: 6 | 8 | undefined): void {
    if (digits) {
      this.totpDigits = digits;
    }
  }

  private setupStarted(response: TwoFactorSetupResponse): TwoFactorSetupResponse {
    this.storeTotpDigits(response.totp_digits);
    this.subscribeStore.notify(PassflowEvent.TwoFactorSetupStarted, { secret: response.secret });
    return response;
  }

  private setupConfirmed(response: TwoFactorConfirmResponse): TwoFactorConfirmResponse {
    // Emit event with recovery codes and cleanup callback
    // The clearRecoveryCodes callback modifies the original response.recovery_codes array.
    // The server issues codes on every enrolment; an answer from a server that omits them gets none.
    const recoveryCodes = response.recovery_codes ?? [];
    this.subscribeStore.notify(PassflowEvent.TwoFactorEnabled, {
      recoveryCodes,
      clearRecoveryCodes: () => {
        // Clear the array in place to ensure all references are cleared
        recoveryCodes.length = 0;
      },
    });

    // Return response with recovery codes intact
    // Apps must handle secure storage/display of codes
    return response;
  }

  /**
   * Verify TOTP code during login
   * Completes authentication if successful
   *
   * @param options.trustDevice - ask the server to trust this device for later sign-ins
   */
  async verify(code: string, options?: TwoFactorCompletionOptions): Promise<TwoFactorVerifyResponse> {
    this.assertTotpCode(code);

    // Attempt to recover partial auth state from sessionStorage
    this.recoverPartialAuthState();

    if (!this.isVerificationRequired()) {
      throw new Error('2FA verification expired or not required. User must sign in first.');
    }

    // Validate that tfa_token exists (now required)
    if (!this.partialAuthState?.tfaToken) {
      throw new Error('No TFA token found. User must sign in first.');
    }

    try {
      const response = await this.twoFactorApi.verify({
        code,
        tfa_token: this.partialAuthState.tfaToken,
        ...(options?.trustDevice ? { trust_device: true } : {}),
      });

      const completed = await this.finishSignIn(response);

      this.subscribeStore.notify(PassflowEvent.TwoFactorVerified, { tokens: completed });

      return completed;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.verify', 'Verify 2FA code');
    }
  }

  /**
   * Use recovery code for authentication
   * Completes authentication if successful
   *
   * @param options.trustDevice - ask the server to trust this device for later sign-ins
   */
  async useRecoveryCode(code: string, options?: TwoFactorCompletionOptions): Promise<TwoFactorRecoveryResponse> {
    try {
      // Normalize and validate recovery code format
      const normalizedCode = normalizeRecoveryCode(code);
      if (!normalizedCode) {
        throw new Error('Invalid recovery code format. Expected letters, digits and dashes, such as XXXX-XXXX-XXXX.');
      }

      // Attempt to recover partial auth state from sessionStorage
      this.recoverPartialAuthState();

      if (!this.isVerificationRequired()) {
        throw new Error('2FA verification expired or not required. User must sign in first.');
      }

      // Validate that tfa_token exists (now required)
      if (!this.partialAuthState?.tfaToken) {
        throw new Error('No TFA token found. User must sign in first.');
      }

      const response = await this.finishSignIn(
        await this.twoFactorApi.useRecoveryCode({
          recovery_code: normalizedCode,
          tfa_token: this.partialAuthState.tfaToken,
          ...(options?.trustDevice ? { trust_device: true } : {}),
        }),
      );

      // The low and exhausted warnings need the count, which the server may leave out
      const remaining = response.remaining_recovery_codes;
      if (remaining === 0) {
        this.subscribeStore.notify(PassflowEvent.TwoFactorRecoveryCodesExhausted, { tokens: response });
      } else if (typeof remaining === 'number' && remaining <= 2) {
        this.subscribeStore.notify(PassflowEvent.TwoFactorRecoveryCodesLow, {
          tokens: response,
          remainingCodes: remaining,
        });
      }

      this.subscribeStore.notify(PassflowEvent.TwoFactorRecoveryUsed, {
        tokens: response,
        remainingCodes: response.remaining_recovery_codes,
      });

      this.subscribeStore.notify(PassflowEvent.TwoFactorVerified, { tokens: response });

      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.recovery.use', 'Use recovery code');
    }
  }

  /**
   * Disable 2FA (requires TOTP verification)
   */
  async disable(code: string): Promise<TwoFactorDisableResponse> {
    this.assertTotpCode(code);

    try {
      const response = await this.twoFactorApi.disable({ code });
      this.subscribeStore.notify(PassflowEvent.TwoFactorDisabled, {});
      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.disable', 'Disable 2FA');
    }
  }

  /**
   * Regenerate recovery codes
   */
  async regenerateRecoveryCodes(code: string): Promise<TwoFactorRegenerateResponse> {
    this.assertTotpCode(code);

    try {
      const response = await this.twoFactorApi.regenerateRecoveryCodes({ code });

      // Create a copy of recovery codes for potential event handling
      const codesCopy = [...response.recovery_codes];

      // Clear recovery codes from response immediately (security)
      response.recovery_codes = [];

      // Note: No event is emitted for regeneration, but we clear codes from response
      // as a security measure. Apps should extract codes synchronously from the return value.

      // Restore codes to the copy so they can be returned
      response.recovery_codes = codesCopy;

      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.recovery.regenerate', 'Regenerate recovery codes');
    }
  }

  /**
   * Check if 2FA verification is required (local state check)
   * Returns true if user has signed in but needs 2FA verification
   */
  isVerificationRequired(): boolean {
    // Attempt to recover partial auth state from sessionStorage
    // This is needed when the Passflow instance is recreated (e.g., due to React state changes)
    // but the 2FA challenge data was stored by a previous instance
    this.recoverPartialAuthState();

    if (!this.partialAuthState) return false;

    // Check if expired
    if (Date.now() > this.partialAuthState.expiresAt) {
      this.clearPartialAuthState();
      return false;
    }

    return true;
  }

  /**
   * Set partial auth state when login requires 2FA
   * Called internally via event listener when AuthService emits TwoFactorRequired
   */
  setPartialAuthState(email?: string, challengeId?: string, tfaToken?: string): void {
    // A new second-factor step: the digit count of an earlier, abandoned one does not apply.
    this.totpDigits = undefined;
    this.partialAuthState = {
      email,
      challengeId,
      tfaToken,
      timestamp: Date.now(),
      expiresAt: Date.now() + this.PARTIAL_AUTH_TIMEOUT_MS,
    };

    // Persist to sessionStorage for page refresh recovery
    // SECURITY NOTE: Storing tfaToken in sessionStorage is acceptable because:
    // 1. The tfaToken is a JWT with short expiration (5 minutes)
    // 2. It cannot be used alone - requires a valid TOTP code (6-digit from authenticator app)
    // 3. It expires after 5 minutes (PARTIAL_AUTH_TIMEOUT_MS and JWT expiration)
    // 4. It's session-scoped (cleared on tab close)
    // 5. Storing it enables better UX (page refresh recovery during 2FA flow)
    // The security boundary is the TOTP code, not the TFA token.
    if (!this.options.stepTokenInMemory && typeof sessionStorage !== 'undefined') {
      try {
        sessionStorage.setItem(this.SESSION_STORAGE_KEY, JSON.stringify(this.partialAuthState));
      } catch {
        // Ignore sessionStorage errors (e.g., quota exceeded, disabled)
      }
    }
  }

  /**
   * Clear partial auth state
   * Called on logout or successful verification
   */
  clearPartialAuthState(): void {
    this.partialAuthState = undefined;
    this.totpDigits = undefined;
    this.signInCompleter?.forgetPkceSignIn();
    this.removeStoredStep();
  }

  /** Removes the sessionStorage copy of the pending sign-in; the one in memory stays. */
  private removeStoredStep(): void {
    if (!this.options.stepTokenInMemory && typeof sessionStorage !== 'undefined') {
      try {
        sessionStorage.removeItem(this.SESSION_STORAGE_KEY);
      } catch {
        // Ignore sessionStorage errors
      }
    }
  }

  /**
   * Ends the pending sign-in with the second factor's answer. On a PKCE app that
   * answer is a code, redeemed and replaced by the tokens, so no caller or
   * subscriber ever gets a code where tokens belong. Tokens are applied once, by
   * the completer, in the app's delivery mode. The pending state goes only after
   * that has worked, except when no verifier can ever redeem the code.
   * `beforeSignIn` is awaited after the code is redeemed: see `SignInCompleter`.
   */
  private async finishSignIn<T extends { code?: string }>(response: T, beforeSignIn?: BeforeSignIn): Promise<T & Tokens> {
    const { code, ...rest } = response;
    if (code && !this.signInCompleter?.hasPendingPkceSignIn()) {
      this.clearPartialAuthState();
      const error: ErrorWithId = new Error('The sign-in answered with a PKCE code, but its verifier is gone');
      error.id = 'PKCE_VERIFIER_MISSING';
      throw error;
    }

    let completed = response as T & Tokens;
    if (code && this.signInCompleter) {
      const tokens = await this.signInCompleter.completePkceSignIn(code, beforeSignIn);
      completed = { ...rest, ...tokens } as unknown as T & Tokens;
    } else {
      await this.signInCompleter?.applyTokens(completed, beforeSignIn);
    }
    await this.signInCompleter?.secondFactorCompleted?.();

    this.clearPartialAuthState();
    return completed;
  }

  /**
   * The 2FA token of the sign-in waiting on its second factor, if any.
   */
  private pendingTfaToken(): string | undefined {
    return this.isVerificationRequired() ? this.partialAuthState?.tfaToken || undefined : undefined;
  }

  /**
   * Attempt to recover partial auth state from sessionStorage
   * Called before verification operations to handle page refresh
   */
  private recoverPartialAuthState(): void {
    if (this.partialAuthState || this.options.stepTokenInMemory) return; // Already in memory, or only ever there

    if (typeof sessionStorage === 'undefined') return;

    try {
      const storedState = sessionStorage.getItem(this.SESSION_STORAGE_KEY);
      if (!storedState) return;

      const parsed = JSON.parse(storedState) as PartialAuthState;

      // Check if expired
      if (Date.now() < parsed.expiresAt) {
        this.partialAuthState = parsed;
      } else {
        // Expired - clean up
        sessionStorage.removeItem(this.SESSION_STORAGE_KEY);
      }
    } catch {
      // Invalid data - clean up
      try {
        sessionStorage.removeItem(this.SESSION_STORAGE_KEY);
      } catch {
        // Ignore cleanup errors
      }
    }
  }

  // ============================================
  // Magic Link 2FA Setup Methods
  // ============================================

  /**
   * Validate magic link token for 2FA setup
   *
   * This method validates an admin-generated magic link token and
   * creates a scoped session (scope: "2fa_setup") that can ONLY be
   * used for completing 2FA setup operations.
   *
   * Session characteristics:
   * - Stored in memory only (no persistence across page reloads)
   * - Short-lived (typically 1 hour expiration)
   * - Cannot be refreshed
   * - Cannot be promoted to full authentication
   * - Only valid for 2FA setup endpoints
   *
   * @param token - Magic link token from URL parameter
   * @returns Validation response with session details
   */
  async validateTwoFactorSetupMagicLink(token: string): Promise<TwoFactorSetupMagicLinkValidationResponse> {
    // Call backend validation endpoint (API client handles all error cases)
    const response = await this.twoFactorApi.validateTwoFactorSetupMagicLink(token);

    // If validation successful, store session in memory
    if (response.success && response.sessionToken && response.userId) {
      this.magicLinkSession = {
        sessionToken: response.sessionToken,
        userId: response.userId,
        appId: response.appId,
        scope: '2fa_setup',
        reset: response.reset === true,
        timestamp: Date.now(),
        expiresAt: Date.now() + (response.expiresIn || 3600) * 1000,
      };

      // Emit success event
      this.subscribeStore.notify(PassflowEvent.TwoFactorSetupMagicLinkValidated, {
        userId: response.userId,
        appId: response.appId,
        expiresIn: response.expiresIn || 3600,
        sessionToken: response.sessionToken,
        reset: response.reset === true,
      });
    } else if (response.error) {
      // Emit failure event
      this.subscribeStore.notify(PassflowEvent.TwoFactorSetupMagicLinkFailed, {
        error: response.error,
      });
    }

    return response;
  }

  /**
   * Get current magic link session (if any)
   * Used by React SDK to access session token for API calls
   *
   * @returns Active magic link session or null if none/expired
   */
  getMagicLinkSession(): TwoFactorSetupMagicLinkSession | null {
    if (!this.magicLinkSession) return null;

    // Check if expired
    if (Date.now() > this.magicLinkSession.expiresAt) {
      this.clearMagicLinkSession();
      return null;
    }

    return this.magicLinkSession;
  }

  /**
   * Clear magic link session
   * Called after successful setup completion or on error
   */
  clearMagicLinkSession(): void {
    this.magicLinkSession = undefined;
  }

  /**
   * Check if magic link session is active
   * Used by React SDK to determine if form can use magic link auth
   */
  hasMagicLinkSession(): boolean {
    return this.getMagicLinkSession() !== null;
  }

  /**
   * Get the session token from magic link session (if active)
   * `getStatus`, `beginSetup` and `confirmSetup` send it as their bearer while it is active
   */
  getMagicLinkSessionToken(): string | null {
    const session = this.getMagicLinkSession();
    return session?.sessionToken || null;
  }

  /**
   * Get configured TOTP digit count
   * Returns the number of digits (6 or 8) for TOTP codes; 6 until a server answer gives the count
   * Useful for UI components that need to render the correct number of input fields
   */
  getTotpDigits(): 6 | 8 {
    return this.totpDigits ?? 6;
  }

  // ============================================
  // v2 Multi-Method 2FA Service Methods
  // ============================================

  /**
   * Get available 2FA methods for current user
   */
  async getAvailableMethods(): Promise<TwoFactorMethod[]> {
    try {
      return await this.twoFactorApi.getAvailableMethods();
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.methods.available', 'Get available 2FA methods');
    }
  }

  /**
   * Get registered 2FA methods for current user, in the order sign-in challenges them.
   * `query` narrows the answer to a purpose; without it the request is the plain list.
   */
  async getRegisteredMethods(query?: RegisteredTwoFactorMethodsQuery): Promise<RegisteredTwoFactorMethod[]> {
    try {
      return await this.twoFactorApi.getRegisteredMethods(query);
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.methods.registered', 'Get registered 2FA methods');
    }
  }

  /**
   * Send a code to the user's verified email or phone, to issue recovery codes with.
   * Needs a session at level 2; below it rejects with `PassflowRecoveryCodesStepUpRequiredError`.
   */
  async startRecoveryCodesByCode(via: TwoFactorCodeMethod): Promise<TwoFactorRecoveryCodesByCodeStartResponse> {
    try {
      return await this.twoFactorApi.startRecoveryCodesByCode(via);
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.recovery-codes.start', 'Start recovery codes by code');
    }
  }

  /**
   * Issue recovery codes without a code. They replace any older ones and are shown once.
   * Asks for a recent login: without it, it rejects with `PassflowRecoveryCodesStepUpRequiredError`.
   */
  async issueRecoveryCodes(): Promise<TwoFactorRecoveryCodesByCodeCompleteResponse> {
    try {
      return await this.twoFactorApi.issueRecoveryCodes();
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.recovery-codes.issue', 'Issue recovery codes');
    }
  }

  /**
   * Exchange the sent code for new recovery codes. They replace any older ones and are shown once.
   */
  async completeRecoveryCodesByCode(setupId: string, code: string): Promise<TwoFactorRecoveryCodesByCodeCompleteResponse> {
    try {
      return await this.twoFactorApi.completeRecoveryCodesByCode(setupId, code);
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.recovery-codes.complete', 'Complete recovery codes by code');
    }
  }

  /**
   * Start 2FA method setup
   */
  async startMethodSetup(method: TwoFactorMethod, payload?: Record<string, unknown>): Promise<unknown> {
    try {
      const response = await this.twoFactorApi.startMethodSetup(method, payload);
      this.subscribeStore.notify(PassflowEvent.TwoFactorSetupStarted, { secret: '', method });
      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.method.setup.start', 'Start 2FA method setup');
    }
  }

  /**
   * Complete 2FA method setup
   */
  async completeMethodSetup(method: TwoFactorMethod, payload: Record<string, unknown>): Promise<unknown> {
    try {
      const response = await this.twoFactorApi.completeMethodSetup(method, payload);
      this.subscribeStore.notify(PassflowEvent.TwoFactorEnabled, {
        recoveryCodes: [],
        clearRecoveryCodes: () => {
          // No-op: v2 multi-method setup doesn't return recovery codes
        },
      });
      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.method.setup.complete', 'Complete 2FA method setup');
    }
  }

  /**
   * Remove registered 2FA method
   */
  async removeMethod(methodId: string): Promise<void> {
    try {
      await this.twoFactorApi.removeMethod(methodId);
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.method.remove', 'Remove 2FA method');
    }
  }

  /**
   * Request 2FA challenge during login
   */
  async requestChallenge(payload: TwoFactorChallengeRequest): Promise<TwoFactorChallengeResponse> {
    try {
      const response = await this.twoFactorApi.requestChallenge(payload, this.pendingTfaToken());
      this.storeTotpDigits(response.totp_digits);
      this.subscribeStore.notify(PassflowEvent.TwoFactorChallengeReceived, {
        challengeId: response.challenge_id,
        method: response.method,
        alternativeMethods: response.alternative_methods ?? [],
      });
      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.challenge.request', 'Request 2FA challenge');
    }
  }

  /**
   * Verify 2FA challenge (v2)
   * Set `trust_device` on the payload to ask the server to trust this device.
   */
  async verifyV2(payload: TwoFactorVerifyRequestV2): Promise<TwoFactorVerifyResponseV2> {
    try {
      const response = await this.twoFactorApi.verifyV2(payload, this.pendingTfaToken());
      const completed = await this.finishSignIn(response);
      this.subscribeStore.notify(PassflowEvent.TwoFactorVerified, {
        tokens: {
          access_token: completed.access_token,
          refresh_token: completed.refresh_token,
        },
      });
      await this.signInCompleter?.notifySignedIn(completed);
      return completed;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.challenge.verify', 'Verify 2FA challenge');
    }
  }

  /**
   * Switch to alternative 2FA method during challenge
   */
  async switchToAlternative(payload: TwoFactorAlternativeRequest): Promise<TwoFactorChallengeResponse> {
    try {
      const response = await this.twoFactorApi.switchToAlternative(payload, this.pendingTfaToken());
      this.storeTotpDigits(response.totp_digits);
      this.subscribeStore.notify(PassflowEvent.TwoFactorMethodSwitched, {
        challengeId: response.challenge_id,
        method: response.method,
        alternativeMethods: response.alternative_methods ?? [],
      });
      return response;
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.method.switch', 'Switch to alternative 2FA method');
    }
  }

  /**
   * The state of this sign-in's push approval: `pending` with the seconds left, or `approved`
   * (then finish with `verifyV2({ challenge_id, method: 'push_webpush' })`). A denied push rejects
   * with 403 `error.2fa.push.denied`, an expired one with 401 `error.2fa.push.expired`.
   */
  async pushStatus(challengeId: string): Promise<TwoFactorPushStatusResponse> {
    try {
      return await this.twoFactorApi.pushStatus(challengeId, this.pendingTfaToken());
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.push.status', 'Read 2FA push status');
    }
  }

  /**
   * List the devices the user trusted to skip the second factor on this app.
   * The one this request came from has `current: true`.
   */
  async getTrustedDevices(): Promise<TwoFactorTrustedDevice[]> {
    try {
      return await this.twoFactorApi.getTrustedDevices();
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.trusted-devices.list', 'Get trusted devices');
    }
  }

  /**
   * Revoke a trusted device; its next sign-in asks for the second factor again.
   * Rejects with the server's 404 when the user has no such device.
   */
  async revokeTrustedDevice(deviceId: string): Promise<void> {
    try {
      await this.twoFactorApi.revokeTrustedDevice(deviceId);
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.trusted-devices.revoke', 'Revoke trusted device');
    }
  }

  /**
   * Turn off sign-in approvals on a trusted device. It stays trusted and keeps its device
   * key. Rejects with the server's 404 when the user has no such device.
   */
  async removeTrustedDevicePush(deviceId: string): Promise<void> {
    try {
      await this.twoFactorApi.removeTrustedDevicePush(deviceId);
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.trusted-devices.push.remove', 'Remove trusted device push');
    }
  }

  /**
   * The method the user prefers as their second factor on this app, or `null` when there is
   * none the app can use now.
   */
  async getPreferredMethod(): Promise<TwoFactorMethod | null> {
    try {
      return await this.twoFactorApi.getPreferredMethod();
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.preferred-method.read', 'Get preferred 2FA method');
    }
  }

  /**
   * Store the user's preferred second factor; resolves the method the server stored.
   * Rejects with the server's 400 `error.2fa.preferred_method.unavailable` for `recovery_codes`
   * and for a method the user cannot present at this app.
   */
  async setPreferredMethod(method: TwoFactorMethod): Promise<TwoFactorMethod> {
    try {
      return await this.twoFactorApi.setPreferredMethod(method);
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.preferred-method.set', 'Set preferred 2FA method');
    }
  }

  /**
   * Remove the user's preferred second factor. Resolves also when none was stored.
   */
  async clearPreferredMethod(): Promise<void> {
    try {
      await this.twoFactorApi.clearPreferredMethod();
    } catch (error) {
      this.emitErrorAndThrow(error, '2fa.preferred-method.clear', 'Clear preferred 2FA method');
    }
  }
}
