/**
 * A copy of a query string with each named value set, or removed when empty, so
 * a list's filters can live in the URL beside whatever else is there.
 */
export function changedParameters(
  parameters: URLSearchParams,
  changes: Readonly<Record<string, string>>,
): URLSearchParams {
  const next = new URLSearchParams(parameters)
  for (const [name, value] of Object.entries(changes)) {
    if (value === '') next.delete(name)
    else next.set(name, value)
  }
  return next
}
