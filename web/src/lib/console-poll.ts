/** Read options for autonomous console revalidation, not operator activity. */
export interface ConsoleReadOptions {
  readonly background?: boolean
}

/** Mark a timer-driven GET so it does not renew the idle session. */
export function consolePollHeaders(
  background?: boolean,
): Record<string, string> {
  return background === true ? { 'X-BrewMDM-Background': '1' } : {}
}
