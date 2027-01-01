import { OwnerApiError } from '../../admin-api'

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
