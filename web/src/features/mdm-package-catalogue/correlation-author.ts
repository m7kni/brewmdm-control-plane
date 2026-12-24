export type CorrelationAuthor =
  | { readonly kind: 'agent-credential'; readonly name: string | null }
  | { readonly kind: 'automatic-enrolment'; readonly name: null }
  | {
      readonly kind: 'user'
      readonly name: string | null
      readonly userId: string
    }

export function isCorrelationAuthor(
  value: unknown,
): value is CorrelationAuthor {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return false
  const record = value as Record<string, unknown>
  if (
    record.name !== null &&
    (typeof record.name !== 'string' || record.name === '')
  )
    return false
  const keys = Object.keys(record)
  if (record.kind === 'agent-credential')
    return (
      keys.length === 2 && keys.every((key) => key === 'kind' || key === 'name')
    )
  // Automatic agent rollout made this link, so there is nobody to name.
  if (record.kind === 'automatic-enrolment')
    return keys.length === 2 && record.name === null
  return (
    record.kind === 'user' &&
    typeof record.userId === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
      record.userId,
    ) &&
    keys.length === 3 &&
    keys.every((key) => key === 'kind' || key === 'name' || key === 'userId')
  )
}

export function correlationAuthorLabel(author: CorrelationAuthor): string {
  if (author.kind === 'user') return author.name ?? `User ${author.userId}`
  if (author.kind === 'automatic-enrolment') return 'Automatic agent rollout'
  return author.name === null
    ? 'Agent credential'
    : `Agent credential: ${author.name}`
}
