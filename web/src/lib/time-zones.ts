/** The IANA time zone names this browser knows, for a suggestion list. */
export function timeZoneNames(): readonly string[] {
  const intl = Intl as { supportedValuesOf?: (key: string) => string[] }
  return intl.supportedValuesOf?.('timeZone') ?? []
}
