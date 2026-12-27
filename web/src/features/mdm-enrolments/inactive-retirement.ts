import {
  OwnerApiError,
  type MDMInactiveRetirementOutcome,
  type MDMInactiveRetirementResult,
} from '../../admin-api'

// The heading, the threshold label, the review action and the confirm action.
export const approvedCopy = {
  heading: 'Retire inactive enrolments',
  thresholdLabel: 'Inactive for at least N days',
  review: 'Review candidates',
  retire: 'Retire selected',
} as const

export const provisionalCopy = {
  save: 'Save',
  thresholdHint: '0 turns this off',
  retry: 'Try again',
  loading: 'Loading retirement settings',
  platformUnknown: 'Unknown platform',
  days: (count: number) => `${count} ${count === 1 ? 'day' : 'days'}`,
  thresholdInvalid: (minimum: number, maximum: number) =>
    `Enter 0 or a number of days from ${minimum} to ${maximum}.`,
  withheld: (count: number) =>
    `${count} inactive ${count === 1 ? 'enrolment is' : 'enrolments are'} not listed because its exclusion membership cannot be proven.`,
  truncated:
    'Only the first candidates are listed. Retire these, then review again.',
  confirmTitle: (count: number) =>
    `Retire ${count} selected ${count === 1 ? 'enrolment' : 'enrolments'} permanently?`,
  confirmObject: (count: number) =>
    `${count} selected ${count === 1 ? 'enrolment' : 'enrolments'}`,
  blastRadius:
    'Each selected device channel only: its device enrolment and every user enrolment on it, with their enrolment identities. No other device is affected.',
  impactDescription:
    'Each channel and its enrolment identities are permanently denied from the moment of retirement, and pending commands are parked without being acknowledged. A device that has connected since this list was read is skipped.',
  impactNotUndone:
    'There is no restore. Nothing is sent to the device, so installed profiles and keys may remain on it.',
  freshSession:
    'This needs the Owner or Admin role on a current session. If the server refuses it, sign in again with your organisation account and retry.',
} as const

// The exclusion editor. Only the field label and the hint are new wording;
// every other string is the console's existing
// saved-group picker copy (the operation target and schedule forms).
export const exclusionCopy = {
  label: 'Exclude saved groups',
  hint: 'Devices in these groups are never listed or retired here. Only static groups can be excluded.',
  loading: 'Loading saved groups',
  unavailable:
    'Saved groups unavailable. Saved groups could not be loaded. Retry when ready.',
  partial:
    'Saved groups are partial. More saved groups could not be loaded. The exact revisions already shown remain available.',
  emptyTitle: 'No saved groups',
  emptyDescription: 'Create a saved group in Fleet or change the search.',
  retry: 'Try again',
} as const

const thresholdPattern = /^\d{1,9}$/

// A threshold is whole days: zero turns the feature off, otherwise it must sit
// inside the server's bounds. The server enforces the same rule.
export function parseThreshold(
  text: string,
  minimum: number,
  maximum: number,
): number | null {
  const trimmed = text.trim()
  if (!thresholdPattern.test(trimmed)) return null
  const days = Number(trimmed)
  return days === 0 || (days >= minimum && days <= maximum) ? days : null
}

const skipReasons: Readonly<Record<string, string>> = {
  'checked-in-since': 'Connected since the list was read',
  excluded: 'In an excluded group',
  'membership-unproven': 'Exclusion membership could not be proven',
  'already-retired': 'Already retired',
  ineligible: 'Not an eligible enrolment',
  'threshold-off': 'The threshold was turned off',
  'retirement-refused': 'Retirement was refused',
  forbidden: 'Not authorised',
  unavailable: 'Unavailable',
}

export function inactiveOutcomeText(
  outcome: MDMInactiveRetirementOutcome,
): string {
  if (outcome.outcome === 'retired') return 'Retired'
  const reason =
    outcome.reason === undefined ? undefined : skipReasons[outcome.reason]
  const label = outcome.outcome === 'skipped' ? 'Skipped' : 'Not attempted'
  return reason === undefined ? label : `${label}: ${reason}`
}

export function inactiveResultSummary(
  result: MDMInactiveRetirementResult,
): string {
  const retired = result.outcomes.filter(
    (outcome) => outcome.outcome === 'retired',
  ).length
  const rest = result.outcomes.length - retired
  const halted =
    result.halted === undefined
      ? ''
      : ` The rest were not attempted: ${skipReasons[result.halted]?.toLowerCase() ?? result.halted}.`
  return `${retired} retired, ${rest} not retired.${halted}`
}

export type InactiveAction = 'load' | 'save' | 'review' | 'retire'

// Every answer is shown in plain words. An answer that does not settle whether
// the server applied the request (a transport failure, an unparseable body, a
// 5xx) is an unknown outcome, never "not completed".
export function inactiveRetirementRefusal(
  action: InactiveAction,
  error: unknown,
): string {
  const status = error instanceof OwnerApiError ? error.status : null
  const what = {
    load: 'The settings could not be read',
    save: 'The settings were not saved',
    review: 'The candidates could not be read',
    retire: 'The retirement was not completed',
  }[action]
  if (status === 401)
    return `${what} because this browser session is no longer active. Sign in again with your organisation account, then retry.`
  if (status === 403)
    return `Not authorised. ${what}: this needs the Owner or Admin role on a current session. Sign in again with your organisation account, then retry.`
  if (status === 409)
    return action === 'save'
      ? 'The settings changed since this page loaded. They have been reloaded; check them and save again.'
      : action === 'retire'
        ? 'The retirement was refused because retirement is not turned on or the settings changed. The settings have been reloaded.'
        : `${what}. The settings have been reloaded.`
  if (status === 400)
    return `${what} because the request was rejected as invalid.`
  return action === 'retire' || action === 'save'
    ? `The outcome is unknown. The request may or may not have been applied. Review the candidates again to check before retrying.`
    : `${what}. Try again.`
}
