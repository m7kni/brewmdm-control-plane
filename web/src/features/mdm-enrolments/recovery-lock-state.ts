import {
  OwnerApiError,
  type MDMRecoveryLockChange,
  type MDMRecoveryLockCredential,
  type MDMRecoveryLockReadinessCredential,
  type MDMRecoveryLockState,
  type MDMRecoveryLockStatus,
  type MDMRecoveryLockSupport,
  type MDMRecoveryLockVersionOperation,
} from '../../admin-api'
import { consoleAPIErrorIsStepUp } from '../../lib/console-api-error'

// The wording follows the server's own contract for each custody state
// (GET .../recovery-lock in the OpenAPI document). The server decides every
// change; this module only names what the status already says.

export const stateLabels: Record<MDMRecoveryLockState, string> = {
  pending: 'Pending',
  verifying: 'Verifying',
  current: 'Current',
  superseded: 'Superseded',
  failed: 'Failed',
  uncertain: 'Uncertain',
  cleared: 'Cleared',
  retiring: 'Retiring',
}

export const stateDescriptions: Record<MDMRecoveryLockState, string> = {
  pending: 'The Mac has not yet answered the request to set this password.',
  verifying:
    'The Mac accepted the change and BrewMDM is asking it to confirm the password.',
  current: 'The Mac confirmed this password.',
  superseded: 'A later change replaced it. It can no longer be revealed.',
  failed:
    'The change did not take effect. Any earlier password stays as it was.',
  uncertain:
    'The Mac may hold either this password or the earlier one. Verify it, or request a new change.',
  cleared:
    'The Mac accepted the request to remove the lock. This version holds no password.',
  retiring:
    'The Mac accepted a clear that removed this password. It stays revealable until the Mac reports the lock off.',
}

export const stateTones: Record<
  MDMRecoveryLockState,
  'neutral' | 'info' | 'success' | 'warn' | 'danger'
> = {
  pending: 'info',
  verifying: 'info',
  current: 'success',
  superseded: 'neutral',
  failed: 'danger',
  uncertain: 'warn',
  cleared: 'neutral',
  retiring: 'warn',
}

export const readinessLabels: Record<
  MDMRecoveryLockReadinessCredential,
  string
> = {
  none: 'None held',
  pending: 'Pending',
  current: 'Current',
  uncertain: 'Uncertain',
  cleared: 'Cleared',
  stale: 'Stale',
  'device-disagrees': 'Device disagrees',
}

export const readinessDescriptions: Record<
  MDMRecoveryLockReadinessCredential,
  string
> = {
  none: 'No Recovery Lock password is held for this Mac.',
  pending: 'A change is waiting for the Mac, so nothing is relied on yet.',
  current:
    'A verified password from the Mac’s current enrolment is held, and the Mac’s later report does not contradict it.',
  uncertain: 'The Mac may hold either of two passwords, so none is relied on.',
  cleared: 'The Recovery Lock was cleared. No password is needed.',
  stale:
    'The held password is from an earlier enrolment or authentication of this Mac, so it is not relied on.',
  'device-disagrees':
    'The Mac’s own later report contradicts the held password, so it is not relied on.',
}

export const operationLabels: Record<MDMRecoveryLockVersionOperation, string> =
  {
    set: 'Set',
    rotate: 'Rotation',
    clear: 'Clear',
    adopt: 'Adoption',
  }

const supportLead: Record<MDMRecoveryLockSupport, string> = {
  supported: 'Supported.',
  unsupported: 'Not supported.',
  'not-applicable': 'Not applicable.',
  unknown: 'Unknown.',
}

export function recoveryLockSupportText(
  status: Pick<MDMRecoveryLockStatus, 'support' | 'reason'>,
): string {
  return status.reason === null
    ? supportLead[status.support]
    : `${supportLead[status.support]} ${status.reason}`
}

export interface RecoveryLockAvailability {
  readonly available: boolean
  readonly reason: string | null
}

const ok: RecoveryLockAvailability = { available: true, reason: null }
const no = (reason: string): RecoveryLockAvailability => ({
  available: false,
  reason,
})

function openChange(status: MDMRecoveryLockStatus): boolean {
  return status.credentials.some(
    (credential) =>
      credential.state === 'pending' || credential.state === 'verifying',
  )
}

export type CurrentVersion =
  | { readonly kind: 'held'; readonly credential: MDMRecoveryLockCredential }
  | { readonly kind: 'none' }
  | { readonly kind: 'unknown' }

// The server lists every version the Mac may hold and bounds only the failed,
// superseded and cleared history, so a list with no current version proves none
// is held unless the readiness verdict names one the list does not show.
export function currentVersion(status: MDMRecoveryLockStatus): CurrentVersion {
  const credential = status.credentials.find(
    (item) => item.state === 'current' && item.generationCurrent,
  )
  if (credential !== undefined) return { kind: 'held', credential }
  if (status.readiness.credential === 'current') return { kind: 'unknown' }
  return { kind: 'none' }
}

const unknownCurrentReason =
  'Whether a verified password is held cannot be told from this status, which names one it does not list. Refresh and try again.'

const openReason =
  'A change is already open for this Mac. Wait for the Mac to answer it, then refresh.'

// What the console can prove from the status. The server still decides every
// request and answers with its own refusal.
export function recoveryLockChangeAvailability(
  operation: 'set' | 'rotate' | 'clear',
  status: MDMRecoveryLockStatus,
): RecoveryLockAvailability {
  if (status.support !== 'supported')
    return no(`Unavailable. ${recoveryLockSupportText(status)}`)
  if (openChange(status)) return no(openReason)
  const current = currentVersion(status)
  if (current.kind === 'unknown') return no(unknownCurrentReason)
  if (operation === 'set') {
    if (current.kind === 'held')
      return no(
        'A verified password is already held for this Mac. Rotate it instead.',
      )
    if (status.enabled === true)
      return no(
        'The Mac reports a Recovery Lock that has no verified password held for it, so a set is refused.',
      )
    return ok
  }
  if (current.kind === 'none')
    return no(
      'No verified password from the Mac’s current enrolment is held, so there is nothing to present to the Mac.',
    )
  return ok
}

export function recoveryLockVersionAvailability(
  action: 'reveal' | 'verify' | 'adopt',
  credential: MDMRecoveryLockCredential,
  status: MDMRecoveryLockStatus,
): RecoveryLockAvailability {
  if (action === 'reveal')
    return credential.revealable
      ? ok
      : no('This version holds no password that can be shown.')
  if (status.support !== 'supported')
    return no(`Unavailable. ${recoveryLockSupportText(status)}`)
  if (openChange(status)) return no(openReason)
  if (action === 'verify') {
    if (credential.state !== 'uncertain' || credential.operation === 'clear')
      return no('Only an uncertain set, rotation or adoption can be verified.')
    if (!credential.generationCurrent)
      return no(
        'This version is from an earlier enrolment, so it cannot be verified in place. Adopt it instead.',
      )
    return ok
  }
  if (
    credential.generationCurrent ||
    !credential.revealable ||
    credential.operation === 'clear'
  )
    return no(
      'Only a stored password from an earlier enrolment of this Mac can be adopted.',
    )
  const current = currentVersion(status)
  if (current.kind === 'held')
    return no('A verified password is already held for this Mac.')
  if (current.kind === 'unknown') return no(unknownCurrentReason)
  if (status.enabled !== true)
    return no(
      'Adopting needs the Mac to report its Recovery Lock as set after it last enrolled.',
    )
  return ok
}

const names: Record<MDMRecoveryLockChange['operation'], string> = {
  set: 'set',
  rotate: 'rotation',
  clear: 'clear',
  verify: 'verification',
  adopt: 'adoption',
}

export interface RecoveryLockRefusal {
  readonly message: string
  // A session refusal closes the dialog. An OIDC step-up refusal stays in the
  // dialog so the Owner can retry the same intent with its inputs intact.
  readonly session: boolean
  // The refusal says the stored state is out of date; the caller refreshes it
  // and appends refreshingState or refreshedState as that refresh progresses.
  readonly refreshes: boolean
}

export const refreshingState = 'Refreshing the state.'
export const refreshedState = 'The state has been refreshed.'

function status(error: unknown): number | null {
  return error instanceof OwnerApiError ? error.status : null
}

function isStepUp(error: unknown): boolean {
  return (
    error instanceof OwnerApiError &&
    error.failure !== null &&
    consoleAPIErrorIsStepUp(error.failure)
  )
}

const providerRetry =
  'Try again and confirm with your identity provider when asked. You stay signed in.'

// Every answer is shown in plain words. An answer that does not settle whether
// the server queued the change (a transport failure, an unparseable body, a
// 5xx) is reported as an unknown outcome, never as "not queued".
export function recoveryLockChangeRefusal(
  operation: MDMRecoveryLockChange['operation'],
  error: unknown,
): RecoveryLockRefusal {
  const name = names[operation]
  const code = status(error)
  if (code === 401)
    return {
      session: true,
      refreshes: false,
      message: `The ${name} was not completed because this browser session is no longer active. Sign in again with your organisation account, then retry. Nothing was queued.`,
    }
  if (code === 403) {
    const retryInPlace = isStepUp(error)
    return {
      session: !retryInPlace,
      refreshes: false,
      message: retryInPlace
        ? `Nothing was queued. ${providerRetry}`
        : `Not authorised. This session is not permitted to complete the ${name}. Only Owners and Admins can change the Recovery Lock. Nothing was queued.`,
    }
  }
  if (code === 409)
    return {
      session: false,
      refreshes: true,
      message: `The ${name} conflicts with the current custody. Another change may be open, a verified password may already be held or may be missing, or the state changed since this page loaded. Nothing was queued.`,
    }
  if (code === 400)
    return {
      session: false,
      refreshes: true,
      message: `The ${name} request was refused as invalid or ineligible. The target must be an active Apple silicon Mac whose enrolment allows Recovery Lock changes, and an adoption needs the Mac to report its lock set after it last enrolled. Nothing was queued.`,
    }
  return {
    session: false,
    refreshes: false,
    message: `The outcome of the ${name} is unknown. The request may or may not have been queued. Refresh the Recovery Lock state to check it. Retrying sends the same request, which the server applies only once.`,
  }
}

// After a reveal POST, an unknown outcome must not deny a possible server-side
// reveal and audit event.
export function recoveryLockRevealRefusal(error: unknown): RecoveryLockRefusal {
  const code = status(error)
  if (code === 401)
    return {
      session: true,
      refreshes: false,
      message: `The reveal was not completed because this browser session is no longer active. Sign in again with your organisation account, then retry. Nothing was revealed.`,
    }
  if (code === 403) {
    const retryInPlace = isStepUp(error)
    return {
      session: !retryInPlace,
      refreshes: false,
      message: retryInPlace
        ? `Nothing was revealed. ${providerRetry}`
        : 'Not authorised. This session is not permitted to reveal the password. Only Owners and Admins can reveal a Recovery Lock password. Nothing was revealed.',
    }
  }
  if (code === 409)
    return {
      session: false,
      refreshes: true,
      message:
        'This password can no longer be revealed. Its version may have been replaced or cleared since this page loaded. Nothing was revealed.',
    }
  if (code === 400)
    return {
      session: false,
      refreshes: false,
      message:
        'The reveal request was refused as invalid. Nothing was revealed.',
    }
  return {
    session: false,
    refreshes: false,
    message:
      'The reveal outcome is unknown. The password was not shown. The server may have recorded the reveal in the audit log.',
  }
}

export const changeAccepted =
  'Request accepted into the queue. Device acknowledgement is still pending and does not prove the effect.'

export function shortCredentialId(credentialId: string): string {
  return credentialId.slice(0, 8)
}
