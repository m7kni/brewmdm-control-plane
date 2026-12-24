// Third-party managed preference domains. The server owns every bound (the
// custompref limits file), the Apple-domain refusal and the typed plist
// mapping; this only stops requests that cannot be JSON objects.

export interface CustomPreferenceIdentity {
  readonly identifier: string
  readonly displayName: string
  readonly domain: string
}

// The server admits date and data through annotations on JSON Pointer paths.
export type CustomPreferenceValueTypes = Readonly<
  Record<string, 'date' | 'data'>
>

export type CustomPreferenceValues =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly error: string }

function hasNull(value: unknown): boolean {
  if (value === null) return true
  if (Array.isArray(value)) return value.some(hasNull)
  if (typeof value === 'object')
    return Object.values(value as Record<string, unknown>).some(hasNull)
  return false
}

// The trimmed source text is kept, never a re-serialised copy: JSON.stringify
// turns 1.0 into 1, and the server reads a number without a fraction as an
// integer and any other number as a real.
export function customPreferenceValues(text: string): CustomPreferenceValues {
  const trimmed = text.trim()
  if (trimmed === '')
    return { ok: false, error: 'Enter the preference values as a JSON object.' }
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return { ok: false, error: 'The preference values are not valid JSON.' }
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed))
    return { ok: false, error: 'The preference values must be a JSON object.' }
  if (Object.keys(parsed).length === 0)
    return { ok: false, error: 'The preference values need at least one key.' }
  if (hasNull(parsed))
    return {
      ok: false,
      error: 'Preference values cannot be null. Remove the key instead.',
    }
  return { ok: true, text: trimmed }
}

export function customPreferenceErrors(
  identity: CustomPreferenceIdentity,
  valuesText: string,
): string[] {
  const errors: string[] = []
  if (identity.domain.trim() === '')
    errors.push('Enter the preference domain, for example com.example.app.')
  if (identity.identifier.trim() === '')
    errors.push('Enter a profile identifier.')
  if (identity.displayName.trim() === '') errors.push('Enter a display name.')
  const values = customPreferenceValues(valuesText)
  if (!values.ok) errors.push(values.error)
  return errors
}
