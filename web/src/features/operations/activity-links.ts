export function operationsReturnHref(state: unknown): string {
  const query =
    state !== null &&
    typeof state === 'object' &&
    'operationListQuery' in state &&
    typeof state.operationListQuery === 'string'
      ? new URLSearchParams(state.operationListQuery).toString()
      : ''
  return query === '' ? '/activity' : `/activity?${query}`
}

const operationListReturnKeys = [
  'state',
  'completedBy',
  'endpointId',
  'endpointSearch',
  'from',
  'to',
  'search',
  'sort',
  'direction',
  'columns',
]
const auditTimelineReturnKeys = [
  'category',
  'name',
  'actor',
  'device',
  'from',
  'until',
  'search',
]

function returnFilters(
  value: unknown,
  keys: readonly string[],
): string | undefined {
  if (typeof value !== 'string') return undefined
  return new URLSearchParams(
    [...new URLSearchParams(value)].filter(([key]) => keys.includes(key)),
  ).toString()
}

export interface OperationDeviceReturn {
  readonly returnTo: string
  readonly operationListQuery?: string
  readonly auditTimelineQuery?: string
}

/** Keep the Activity filters in history state, outside the device URL. */
export function operationDeviceReturn(
  returnTo: string,
  origin: unknown,
  mayReadAudit: boolean,
): OperationDeviceReturn {
  if (origin === null || typeof origin !== 'object') return { returnTo }
  if (mayReadAudit && 'auditTimelineQuery' in origin) {
    const auditTimelineQuery = returnFilters(
      origin.auditTimelineQuery,
      auditTimelineReturnKeys,
    )
    if (auditTimelineQuery !== undefined)
      return { returnTo, auditTimelineQuery }
  }
  if ('operationListQuery' in origin) {
    const operationListQuery = returnFilters(
      origin.operationListQuery,
      operationListReturnKeys,
    )
    if (operationListQuery !== undefined)
      return { returnTo, operationListQuery }
  }
  return { returnTo }
}

/** Restore history state only for the same operation that opened the device. */
export function activityOriginAfterDevice(
  returnTo: unknown,
  state: unknown,
): Omit<OperationDeviceReturn, 'returnTo'> | undefined {
  if (
    typeof returnTo !== 'string' ||
    !/^\/activity\/operations\/[^/?#]+(?:[?#]|$)/u.test(returnTo) ||
    state === null ||
    typeof state !== 'object' ||
    !('returnTo' in state) ||
    state.returnTo !== returnTo
  )
    return undefined
  const { operationListQuery, auditTimelineQuery } = operationDeviceReturn(
    returnTo,
    state,
    true,
  )
  return { operationListQuery, auditTimelineQuery }
}
