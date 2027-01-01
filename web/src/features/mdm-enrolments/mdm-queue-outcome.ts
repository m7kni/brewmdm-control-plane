import { OwnerApiError } from '../../admin-api'
import {
  UnverifiedEnrolmentPair,
  type EnrolmentQueueRequests,
} from '../device-record/paired-enrolment-write'

export type MDMQueueAction = 'inventory' | 'declarative-sync'

export const unknownInventoryOutcome =
  'The queue result is unknown. Check command history before requesting inventory again.'

export const unknownSyncOutcome =
  'The queue result is unknown. Retrying uses the same request.'

export function isMDMQueueRefusal(error: unknown, action: MDMQueueAction) {
  if (!(error instanceof OwnerApiError)) return false
  const { status } = error
  return (
    status === 400 ||
    status === 401 ||
    status === 403 ||
    status === 404 ||
    (status === 409 && action === 'declarative-sync')
  )
}

type SyncOutcome =
  | { readonly kind: 'queued'; readonly commandUuid: string }
  | { readonly kind: 'refused'; readonly error: unknown }
  | { readonly kind: 'unknown' | 'pending' | 'unverified' }

export async function queueDeclarativeSync(
  requests: EnrolmentQueueRequests,
  enrolmentId: string,
  send: (key: string) => Promise<string>,
): Promise<SyncOutcome> {
  const targetAction = `${enrolmentId}:declarative-sync`
  const request = requests.get(targetAction) ?? {
    key: crypto.randomUUID(),
    uncertain: false,
    inFlight: false,
  }
  if (request.inFlight) return { kind: 'pending' }
  request.inFlight = true
  requests.set(targetAction, request)
  try {
    const commandUuid = await send(request.key)
    requests.delete(targetAction)
    return { kind: 'queued', commandUuid }
  } catch (error) {
    if (error instanceof UnverifiedEnrolmentPair) {
      if (!request.uncertain) requests.delete(targetAction)
      return { kind: 'unverified' }
    }
    if (request.uncertain || !isMDMQueueRefusal(error, 'declarative-sync')) {
      request.uncertain = true
      return { kind: 'unknown' }
    }
    requests.delete(targetAction)
    return { kind: 'refused', error }
  } finally {
    request.inFlight = false
  }
}
