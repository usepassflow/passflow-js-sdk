import { type FederatedSignInMode, PassflowError } from './api';
import { NativeSignInError } from './platform';

const ID_TOKEN_INVALID_ERROR_ID = 'error.federated.idtoken.invalid';

/** Decides between the browser's Google picker and a redirect. */
export class GoogleSignInRule {
  private clicksRedirect = false;

  constructor(private readonly mode: FederatedSignInMode) {}

  method(trigger: 'click' | 'page-open'): 'native' | 'redirect' | 'none' {
    if (trigger === 'page-open') return this.mode === 'redirect' ? 'none' : 'native';
    return this.mode === 'redirect' || this.clicksRedirect ? 'redirect' : 'native';
  }

  needsRedirect(error: unknown): boolean {
    return error instanceof NativeSignInError && (error.reason === 'unsupported' || error.reason === 'provider');
  }

  clickFailed(error: unknown): void {
    if (
      (error instanceof PassflowError && error.id === ID_TOKEN_INVALID_ERROR_ID) ||
      (this.mode === 'native-then-redirect' && error instanceof NativeSignInError)
    ) {
      this.clicksRedirect = true;
    }
  }
}
