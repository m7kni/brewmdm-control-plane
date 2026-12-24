/** A device's error as an admin reads it. The server says "other" for a domain it does not know. */
export function deviceErrorText(domain: string | null, code: string): string {
  if (domain === null) return code
  return `${domain === 'other' ? 'Unlisted error domain' : domain} ${code}`
}
