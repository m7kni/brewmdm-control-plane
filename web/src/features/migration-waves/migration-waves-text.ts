import {
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { movingFromAnotherMDMHref } from '../../lib/runbook-links'
import type { WaveActivityRun } from './wave-activity'
import type {
  InvalidCause,
  MigrationWaveDevice,
  ReadinessCause,
  ReadinessItem,
  ReadinessItemName,
  ScheduleObstacle,
  WaveReason,
  WaveState,
} from './migration-waves-api'

export const waveStateLabels: Readonly<Record<WaveState, string>> = {
  waiting: 'Waiting',
  moved: 'Moved',
  failed: 'Failed',
}

export const waveReasonLabels: Readonly<Record<WaveReason, string>> = {
  'several-enrolments': 'Two or more enrolments report this serial number',
  'managed-migration': 'Moved by managed migration',
  'automated-enrolment': 'Enrolled by Automated Device Enrolment',
  'enrolled-by-hand': 'Enrolled by hand',
  'apple-reported-failure': 'Apple reports that the migration failed',
  'enrolment-refused': 'BrewMDM refused the enrolment',
  'apple-refused-request': 'Apple refused the last request',
  'apple-request-unconfirmed': 'The last request to Apple has no known outcome',
  'profile-assignment-failed': 'Apple did not accept the enrolment profile',
  'deadline-passed':
    'The deadline passed and the device has not moved. It is usually just switched off',
  'apple-state-unknown': 'Not yet read from Apple Business',
  'not-in-apple-business': 'Not in Apple Business, enrol it by hand',
  migrating: 'Migrating now',
  scheduled: 'Migration scheduled',
  'no-enrolment-profile': 'Assigned here without an enrolment profile',
  'assigned-awaiting-enrolment': 'Assigned here, not enrolled yet',
  'not-eligible-for-managed-migration':
    'Not eligible for managed migration, enrol it by hand or erase it',
  'not-scheduled': 'Ready to schedule in Apple Business',
}

/**
 * The guide's entry for each reason that leaves something to do, by its
 * heading's anchor. A moved device has none.
 */
const waveReasonEntries: Readonly<Record<WaveReason, string | null>> = {
  'several-enrolments': 'two-or-more-enrolments-report-this-serial-number',
  'managed-migration': null,
  'automated-enrolment': null,
  'enrolled-by-hand': null,
  'apple-reported-failure': 'apple-reports-that-the-migration-failed',
  'enrolment-refused': 'brewmdm-refused-the-enrolment',
  'apple-refused-request': 'apple-refused-the-last-request',
  'apple-request-unconfirmed': 'the-last-request-has-no-known-outcome',
  'profile-assignment-failed': 'apple-did-not-accept-the-enrolment-profile',
  'deadline-passed': 'the-deadline-passed',
  'apple-state-unknown': 'not-yet-read-from-apple-business',
  'not-in-apple-business': 'not-in-apple-business',
  migrating: 'migrating-now',
  scheduled: 'migration-scheduled',
  'no-enrolment-profile': 'assigned-here-without-an-enrolment-profile',
  'assigned-awaiting-enrolment': 'assigned-here-not-enrolled-yet',
  'not-eligible-for-managed-migration': 'not-eligible-for-managed-migration',
  'not-scheduled': 'ready-to-schedule',
}

/** Where the guide says what to do about a reason, or null when moved. */
export function waveReasonHref(reason: WaveReason): string | null {
  const entry = waveReasonEntries[reason]
  return entry === null ? null : `${movingFromAnotherMDMHref}#${entry}`
}

const setupText = {
  held: 'Still held in Setup Assistant.',
  ready: 'Setup complete.',
  incomplete: 'Setup incomplete, the hold limit was reached.',
} as const

const flagText = {
  'expected-automated':
    'Apple lists it for this server, so it could have enrolled automatically.',
  'agent-installed': 'The BrewMDM agent is already installed.',
} as const

const words = (code: string) => code.replaceAll('-', ' ')

/** What else is known about a device's status, as short sentences. */
export function deviceStatusNotes(
  device: MigrationWaveDevice,
): readonly string[] {
  return [
    ...(device.setup === null ? [] : [setupText[device.setup]]),
    ...device.flags.map((flag) => flagText[flag]),
    ...(device.refusal === null
      ? []
      : [`At ${device.refusal.stage}: ${words(device.refusal.cause)}.`]),
    ...(device.appleCause === null
      ? []
      : [`Apple's answer: ${words(device.appleCause)}.`]),
  ]
}

const readinessLabels: Readonly<Record<ReadinessItemName, string>> = {
  'apple-business': 'Apple Business',
  'automated-enrolment-token': 'Automated enrolment token',
  'push-certificate': 'Push certificate',
  'enrolment-profile': 'Enrolment profile',
  'apps-and-books': 'Apps and Books',
}

const platformLabels: Readonly<Record<string, string>> = {
  macos: 'Mac',
  ios: 'iPhone',
  ipados: 'iPad',
}

export function readinessLabel({ item, platform }: ReadinessItem): string {
  return platform === null
    ? readinessLabels[item]
    : `${readinessLabels[item]}, ${platformLabels[platform] ?? platform}`
}

const causeText: Readonly<Record<ReadinessCause, string>> = {
  'not-connected': 'Not connected',
  'never-read': 'Never read in full',
  'read-stale': 'The last complete read is old',
  missing: 'Missing',
  expired: 'Expired',
  'expires-soon': 'Expires soon',
  'profile-missing': 'No profile assigned or set as default',
  'profile-does-not-hold':
    'The profile does not hold Setup Assistant until setup is complete',
}

export function readinessText({ status, cause }: ReadinessItem): string {
  if (cause === null) return status === 'ok' ? 'Ready' : 'Needs attention'
  return `${causeText[cause]}${status === 'blocker' ? '. This stops devices moving.' : ''}`
}

export const obstacleLabels: Readonly<Record<ScheduleObstacle, string>> = {
  'apple-state-unknown': 'Not yet read from Apple Business',
  'not-in-apple-business': 'Not in Apple Business',
  'already-requested':
    'Already requested, waiting for the next read from Apple',
  'migration-pending': 'Already scheduled or migrating',
  'assigned-here': 'Already assigned to this server',
  'not-eligible-for-managed-migration': 'Not eligible for managed migration',
  'no-pending-migration': 'No migration to change',
  'already-moved': 'Already moved',
}

export const invalidCauseLabels: Readonly<Record<InvalidCause, string>> = {
  'serial-number-missing': 'no serial number',
  'serial-number-too-long': 'the serial number is too long',
  'serial-number-not-printable':
    'the serial number has a space or another character that is not allowed',
  'note-too-long': 'the note is too long',
  'note-not-printable': 'the note has a character that is not allowed',
}

/** What to tell a person whose change was refused. */
export function waveFailureMessage(error: unknown): string {
  const failure = toConsoleAPIError(error)
  if (failure === null) return 'The browser could not complete the request.'
  const { cause } = failure
  // The wave conflicts carry a sentence written for the person.
  if (cause.kind === 'http-status' && cause.status === 409 && cause.detail)
    return cause.detail
  return consoleAPIErrorMessage(failure)
}

export const devicesText = (count: number) =>
  count === 1 ? '1 device' : `${count} devices`

const refusalText: Readonly<Record<string, string>> = {
  'not-sent':
    'BrewMDM did not send it, because Apple no longer shows every device migrating to this service',
  credential: 'the Apple Business key could not be used',
}

/** What a request for a whole wave did, as short sentences. */
export function waveActivityReport(run: WaveActivityRun): readonly string[] {
  const { accepted, stopped } = run
  const lines =
    accepted === 0
      ? []
      : [
          `Apple accepted the request for ${devicesText(accepted)}. That does not mean the change is complete. The status here follows when BrewMDM next reads each device from Apple.`,
        ]
  if (stopped === null)
    return accepted === 0
      ? ['No device in this wave was ready for this request.']
      : lines
  if (stopped.kind === 'error') {
    const failure = toConsoleAPIError(stopped.error)
    const answered =
      failure?.cause.kind === 'http-status' && failure.cause.status < 500
    lines.push(
      answered
        ? `The request stopped. ${waveFailureMessage(stopped.error)}`
        : 'The last request has no known result. Refresh this wave and check Apple Business before you send another.',
    )
    return lines
  }
  if (stopped.kind === 'refused')
    lines.push(
      `The request for ${devicesText(stopped.devices)} was refused: ${refusalText[stopped.cause ?? ''] ?? words(stopped.cause ?? 'no reason given')}.`,
    )
  if (stopped.kind === 'unknown')
    lines.push(
      `The request for ${devicesText(stopped.devices)} has no known outcome. Check Apple Business before you send another.`,
    )
  if (stopped.remaining > 0)
    lines.push(`Not requested: ${devicesText(stopped.remaining)}.`)
  return lines
}

/** A stored time as a datetime-local field shows it, in the browser's zone. */
export function localDateTime(value: string | null): string {
  if (value === null) return ''
  const date = new Date(value)
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000)
  return local.toISOString().slice(0, 16)
}
