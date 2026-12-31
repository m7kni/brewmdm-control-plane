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
