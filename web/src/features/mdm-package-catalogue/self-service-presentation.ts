import { OwnerApiError } from '../../admin-api'
import { appNotListedHint } from '../../lib/app-list-hint'
import { installWaitingReasons } from '../mdm-apps-catalogue/install-waiting-reasons'
import { catalogueRefusal } from './delivery-route-presentation'
import type {
  FailureReason,
  SelfServiceRequest,
  SelfServiceRequestPage,
  SelfServiceState,
  StoreRequest,
  StoreRequestPage,
  StoreRequestState,
  WaitingReason,
} from './self-service-api'

// Words for a self-service request (issue 1573). Only confirmed reads as installed.
export const selfServiceStateText: Record<SelfServiceState, string> = {
  'awaiting-approval': 'Awaiting approval',
  'awaiting-inventory': 'Awaiting device inventory',
  queued: 'Queued',
  'awaiting-confirmation': 'Awaiting device confirmation',
  confirmed: 'Confirmed installed',
  failed: 'Failed',
  rejected: 'Rejected',
}

const failureText: Record<FailureReason, string> = {
  'install-refused': 'The Mac refused the install.',
  'delivery-lost': 'The install command was lost before the Mac answered.',
  'not-verified': `The Mac did not report the expected version. ${appNotListedHint}.`,
  're-enrolled':
    'The Mac enrolled again, so nothing current confirms the install.',
  'offer-withdrawn': 'The offer was withdrawn before the install was queued.',
  'preinstall-script-failed':
    'The pre-install script did not pass, so the package was not sent.',
  'not-sent':
    'The package was not sent: the Mac did not run the script in time, the item changed first, or the agent credential that approved it ended.',
  'postinstall-script-failed':
    'The version is installed, but the post-install script did not pass.',
}

const waitingText: Record<WaitingReason, string> = {
  'awaiting-inventory':
    'Nothing is queued: the Mac has no recent app inventory. It is asked when the app is requested or approved.',
  'ask-again':
    'The Mac has answered. Nothing is queued until the person asks again.',
  'awaiting-script':
    'The package is sent once the pre-install script has passed on the Mac.',
}

export function selfServiceReason(request: SelfServiceRequest): string | null {
  if (request.state === 'awaiting-confirmation')
    return `The Mac accepted the install command. Waiting for a later inventory report listing version ${request.targetVersion}.`
  if (request.state === 'failed')
    return failureText[request.reason as FailureReason]
  if (request.state === 'rejected' || request.reason === null)
    return request.reason
  return waitingText[request.reason as WaitingReason]
}

// Words for an App Store request (issue 4321). Only confirmed reads as installed.
export const storeRequestStateText: Record<StoreRequestState, string> = {
  'awaiting-licence': 'Awaiting a licence',
  'on-hold': 'On hold',
  queued: 'Queued',
  'awaiting-confirmation': 'Awaiting device confirmation',
  confirmed: 'Confirmed installed',
  failed: 'Failed',
}

const storeFailureText: Readonly<Record<string, string>> = {
  're-enrolled':
    'The Mac enrolled again, so nothing current confirms the install.',
  'offer-withdrawn': 'The app is no longer offered to this Mac.',
  'delivery-lost': 'The install command was lost before the Mac answered.',
  superseded: 'A later request took over.',
  'licence-failed': 'No licence could be assigned to this Mac.',
  'licence-rejected': 'Apple refused the licence for this Mac.',
}

/** A device or producer reason without words of its own is shown as sent. */
export function storeRequestReason(request: StoreRequest): string | null {
  if (request.state === 'awaiting-confirmation')
    return 'The Mac accepted the install. Waiting for the Mac to report the app.'
  if (request.reason === null) return null
  return (
    storeFailureText[request.reason] ??
    installWaitingReasons[request.reason] ??
    request.reason
  )
}

export function appendStoreRequests(
  previous: StoreRequestPage,
  page: StoreRequestPage,
): StoreRequestPage {
  return {
    items: [...previous.items, ...page.items],
    nextCursor: page.nextCursor,
  }
}

// The pages read so far as one. A request decided between two pages comes back in
// the later one: its new place and state are the ones shown.
export function appendSelfServiceRequests(
  previous: SelfServiceRequestPage,
  page: SelfServiceRequestPage,
): SelfServiceRequestPage {
  const again = new Set(page.items.map((request) => request.id))
  return {
    items: [
      ...previous.items.filter((request) => !again.has(request.id)),
      ...page.items,
    ],
    nextCursor: page.nextCursor,
  }
}

// A repeated approval returns the current state, not a new delivery.
export function selfServiceApproved(request: SelfServiceRequest): string {
  switch (request.state) {
    case 'awaiting-approval':
      return 'Not approved yet. The Mac has no recent app inventory, so it was asked for one. Approve again once it answers.'
    case 'queued':
      return `Approved. ${selfServiceReason(request) ?? 'The install is queued for that Mac.'}`
    case 'awaiting-confirmation':
      return selfServiceReason(request) ?? selfServiceStateText[request.state]
    case 'confirmed':
      return 'The install was confirmed by device inventory.'
    case 'failed': {
      const reason = selfServiceReason(request)
      return reason ? `The install failed. ${reason}` : 'The install failed.'
    }
    default:
      return selfServiceStateText[request.state]
  }
}

export function selfServiceFailure(
  error: unknown,
  decision?: 'approve' | 'reject',
): string {
  const refusal = catalogueRefusal(error)
  if (refusal !== null) return refusal
  switch (error instanceof OwnerApiError ? error.status : null) {
    case 400:
      if (decision === 'reject')
        return 'The rejection was invalid. Enter a shorter reason on one line and try again.'
      if (decision === 'approve')
        return 'The approval request was invalid. Refresh the list and check that the request is still awaiting approval.'
      return 'The server refused that as invalid. Nothing changed.'
    case 401:
      return 'Your session ended. Sign in again. Nothing changed.'
    case 403:
      if (decision)
        return 'You need permission to approve or reject managed app requests. Ask an Owner or Admin to review this request.'
      return 'This needs the operations.create capability. Nothing changed.'
    case 404:
      if (decision)
        return 'This request is no longer available. Refresh the list to see the remaining requests.'
      return 'That item, group or request no longer exists. Nothing changed.'
    case 409:
      return 'The state changed, the group already has a different offer, or the Mac can no longer take it. Refresh to see the current state.'
    case 503:
      return 'Package delivery is not enabled on this server. Nothing was queued.'
    default:
      return 'The outcome is unknown. Refresh to see the current state.'
  }
}
