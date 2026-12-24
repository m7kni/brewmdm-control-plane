import { OwnerApiError } from '../../admin-api'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import type { ConsoleCapability } from '../../auth-client'
import { epochSecondsToDate, relativeTimestamp } from '../../lib/timestamps'
import type {
  CatalogueEntry,
  CatalogueRequest,
  CatalogueRequestCreator,
  CatalogueRequestState,
} from './requests-api'

/** The session's grant alone decides, whatever role carries it. */
export function mayManageRequests(
  hasCapability: (capability: ConsoleCapability) => boolean,
): boolean {
  return hasCapability('catalogue.requests.manage')
}

export function requestStateLabel(state: CatalogueRequestState): string {
  return state.slice(0, 1).toUpperCase() + state.slice(1)
}

export function requestStateTone(
  state: CatalogueRequestState,
): 'info' | 'success' | 'warn' | 'danger' | 'neutral' {
  if (state === 'pending') return 'warn'
  if (state === 'approved') return 'success'
  if (state === 'rejected') return 'danger'
  return 'neutral'
}

export function requesterPresentation(
  creator: CatalogueRequestCreator,
): string {
  return creator.kind === 'console-user'
    ? `Console user ${creator.userId}`
    : `Device ${creator.deviceId}, local user ${creator.localUser.uid}`
}

export function requestAgePresentation(
  createdAt: number,
  now = new Date(),
): string {
  return relativeTimestamp(epochSecondsToDate(createdAt), now)
}

export function catalogueSearch(
  entries: readonly CatalogueEntry[],
  search: string,
): readonly CatalogueEntry[] {
  const query = search.trim().toLocaleLowerCase()
  return entries.filter(
    (entry) =>
      query === '' ||
      [entry.displayName, entry.identity, entry.description ?? ''].some(
        (value) => value.toLocaleLowerCase().includes(query),
      ),
  )
}

export function requestErrorMessage(
  error: unknown,
  action:
    | 'presentation'
    | 'read'
    | 'create'
    | 'approve'
    | 'rebase'
    | 'reject'
    | 'withdraw',
): string {
  const status =
    error instanceof OwnerApiError
      ? error.status
      : error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
        ? error.cause.status
        : null
  if (status === 401)
    return 'Your session is no longer active. Sign in again before continuing.'
  if (status === 403)
    return action === 'read'
      ? 'Your current session is not permitted to read requests.'
      : 'You do not have permission for this catalogue change. Ask an Owner to check your access before you try again.'
  if (status === 400 && action === 'presentation')
    return 'Check the description, category and PNG file. Nothing changed.'
  if (status === 400)
    return 'The request is invalid. Review the package and reason.'
  if (status === 404) {
    if (action === 'create')
      return 'The catalogue could not find the item you requested. Check the package identity and kind, then try again.'
    if (action === 'presentation')
      return 'This catalogue entry is no longer available. Refresh the catalogue and select the entry again.'
    if (action === 'rebase')
      return 'The request for this draft is no longer available. Open Requests to check its current status.'
    return 'The selected request is no longer available. Refresh the queue and check whether the request is still listed.'
  }
  if (status === 409)
    return 'This request has already changed state. Refresh the queue and try again.'
  if (status === 429)
    return 'Too many requests were submitted. Wait before trying again.'
  return error instanceof ConsoleAPIError
    ? `${consoleAPIErrorMessage(error)} Try again.`
    : 'The catalogue service is unavailable. Try again.'
}

/**
 * The default order is the one nobody chose: created, newest first. The
 * query always carries a sort (the parser defaults it and the URL writer
 * always emits it), so the sort being present says nothing; only a value away
 * from the default is the operator's own sort.
 */
export function requestOrderIsDefault(query: {
  readonly sort?: string
  readonly direction?: string
}): boolean {
  return (
    (query.sort ?? 'createdAt') === 'createdAt' &&
    (query.direction ?? 'desc') === 'desc'
  )
}

/**
 * Pending requests first, each group keeping the order the server returned.
 * Only the default order is regrouped: an explicit sort is the operator's.
 */
export function pendingRequestsFirst(
  items: readonly CatalogueRequest[],
): readonly CatalogueRequest[] {
  return [
    ...items.filter((item) => item.state === 'pending'),
    ...items.filter((item) => item.state !== 'pending'),
  ]
}
