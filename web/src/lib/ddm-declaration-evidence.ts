// Match the Dashboard display bound (Unicode code points, not UTF-16 units).
export function isDeclarationIdentifier(value: unknown): value is string {
  return typeof value === 'string' && value !== '' && [...value].length <= 128
}

export function isDeclarationFocusKey(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value)
}

export function isDeclarationObservedAt(value: unknown): value is string {
  if (
    typeof value !== 'string' ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u.test(value)
  )
    return false
  const parsed = new Date(value)
  return (
    Number.isFinite(parsed.valueOf()) &&
    parsed.toISOString().slice(0, 19) === value.slice(0, 19)
  )
}

export const declarationFocusPrefix = 'ddm-invalid-'
