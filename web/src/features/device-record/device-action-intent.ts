import type { ConsoleCapability } from '../../auth-client'

export const deviceReviewActions = {
  erase: { label: 'Erase', capability: 'device.destructive' },
  lock: { label: 'Lock', capability: 'device.destructive' },
  retire: { label: 'Retire', capability: 'identity.manage' },
  restart: { label: 'Restart', capability: 'mdm.remote-operations' },
  'declarative-sync': { label: 'Sync', capability: 'mdm.remote-operations' },
} as const satisfies Record<
  string,
  { label: string; capability: ConsoleCapability }
>

export type DeviceReviewAction = keyof typeof deviceReviewActions

const verbs: Readonly<Record<string, DeviceReviewAction>> = {
  wipe: 'erase',
  erase: 'erase',
  lock: 'lock',
  retire: 'retire',
  restart: 'restart',
  sync: 'declarative-sync',
}

export function searchDeviceAction(query: string) {
  const match = /^(\S+)(?:\s+(.*))?$/u.exec(query.trim())
  if (!match?.[1]) return null
  const word = match[1].toLowerCase()
  return Object.hasOwn(verbs, word)
    ? { action: verbs[word]!, target: match[2]?.trim() ?? '' }
    : null
}

export type DeviceReviewIntent = {
  readonly action: DeviceReviewAction
  readonly enrolmentId: string
}

export function deviceReviewFromState(state: unknown, enrolmentId: string) {
  if (typeof state !== 'object' || state === null || !('deviceReview' in state))
    return null
  const intent = state.deviceReview
  if (
    typeof intent !== 'object' ||
    intent === null ||
    !('id' in intent) ||
    typeof intent.id !== 'string' ||
    !('enrolmentId' in intent) ||
    intent.enrolmentId !== enrolmentId ||
    !('action' in intent) ||
    typeof intent.action !== 'string' ||
    !Object.hasOwn(deviceReviewActions, intent.action)
  )
    return null
  return { action: intent.action as DeviceReviewAction, id: intent.id }
}
