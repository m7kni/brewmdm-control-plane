/**
 * Whether `value` is a non-null, non-array object suitable for wire JSON
 * field inspection.
 */
export function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/**
 * Whether `value` is a plain JSON object whose own enumerable keys match
 * `keys` with no missing or unexpected entries.
 */
export function exactKeys(
  value: unknown,
  keys: readonly string[],
): value is Record<string, unknown> {
  if (!record(value)) return false
  const actual = Object.keys(value)
  return (
    actual.length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  )
}
