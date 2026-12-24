import { OwnerApiError } from '../../admin-api'

// Setting or replacing the log destination seals a secret, so the server asks
// for a recent sign-in and answers 403 step-up-required when the session's
// confirmation has aged. The console's in-place prompt confirms with the
// identity provider and replays the request, so nothing signs the user out and
// the draft is never lost.

/** True for the server's 403 step-up-required refusal. */
export function isStepUpRequired(error: unknown): boolean {
  return (
    error instanceof OwnerApiError &&
    error.status === 403 &&
    error.failure !== null &&
    error.failure.cause.kind === 'http-status' &&
    error.failure.cause.code === 'step-up-required'
  )
}

export function stepUpFailureText(error: unknown): string | null {
  if (isStepUpRequired(error))
    return 'Your sign-in was not confirmed. Your changes are kept: save again to retry.'
  return null
}
