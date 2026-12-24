const prefix = '__Host-brewmdm-csrf='

/**
 * The console's CSRF token, or null unless exactly one cookie carries a
 * non-empty value. The value is sent back as it arrived, without decoding.
 */
export function readCSRFCookie(source: string): string | null {
  const matches = source
    .split(';')
    .map((item) => item.trim())
    .filter((item) => item.startsWith(prefix))
  return matches.length === 1 ? matches[0]!.slice(prefix.length) || null : null
}
