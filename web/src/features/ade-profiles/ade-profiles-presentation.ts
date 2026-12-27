import type { ConsoleAPIError } from '../../lib/console-api-error'
import type { ADEDevice } from '../fleet/ade-api'
import type {
  ADECause,
  ADEChange,
  ADEOutcome,
  ADEProfile,
  ADEProfileInput,
  ADEProfilePlatform,
  ADEResult,
  ADEUnmatchedProfile,
} from './ade-profiles-api'

export const platformLabels: Readonly<Record<ADEProfilePlatform, string>> = {
  macos: 'macOS',
  ios: 'iOS',
  ipados: 'iPadOS',
}

export const outcomeLabels: Readonly<Record<ADEOutcome, string>> = {
  pending: 'In progress',
  completed: 'Completed',
  partial: 'Partly done',
  refused: 'Not done',
  unknown: 'Result unknown',
}
export const outcomeTones = {
  pending: 'neutral',
  completed: 'success',
  partial: 'warn',
  refused: 'danger',
  unknown: 'warn',
} as const satisfies Record<ADEOutcome, string>

export const resultLabels: Readonly<Record<ADEResult, string>> = {
  assigned: 'Assigned',
  throttled: 'Not assigned: Apple was busy',
  'not-accessible': 'Not assigned: not in this Apple account',
  failed: 'Not assigned: Apple refused it',
  unanswered: 'No recorded answer',
  'not-sent': 'Not sent',
}
export const resultTones = {
  assigned: 'success',
  throttled: 'warn',
  'not-accessible': 'danger',
  failed: 'danger',
  unanswered: 'warn',
  'not-sent': 'neutral',
} as const satisfies Record<ADEResult, string>

const causeText: Readonly<Record<ADECause, string>> = {
  'authority-lost':
    'The person who asked for this no longer holds the permission, so it was not sent.',
  'account-changed':
    'The stored server token now belongs to another Apple account, so it was not sent.',
  credential:
    'Apple did not accept the stored server token. Renew it on the host, then try again.',
  'terms-not-signed':
    "Apple's terms have not been accepted. Accept them in Apple Business Manager or Apple School Manager, then try again.",
  'sync-failed':
    'The device sync that runs first did not finish, so the assignment was not sent. Try again.',
  invalid: 'The definition was not accepted, so it was not sent.',
  'device-unavailable':
    'A selected device or the profile is no longer in this account, so it was not sent.',
  rejected: 'Apple refused the request.',
  'no-device-accepted': 'Apple accepted none of the selected devices.',
  upstream: 'Apple could not be reached, or its answer was lost.',
  'invalid-response': "Apple's answer could not be read.",
  cancelled: 'The request was cut off before Apple answered.',
  storage: "Apple's answer could not be stored.",
  interrupted: 'The server stopped before it recorded an answer.',
}

/** What happened, and for an unknown result what is and is not certain. */
export function changeSummary(change: ADEChange): string {
  const cause = change.cause === null ? '' : causeText[change.cause]
  switch (change.outcome) {
    case 'pending':
      return change.started
        ? 'The server is carrying this out with Apple.'
        : 'Waiting for the server to start.'
    case 'completed':
      return change.kind === 'define'
        ? 'Apple created the profile.'
        : `Apple accepted all ${change.deviceCount} selected devices.`
    case 'partial':
      return `Apple accepted ${change.assignedCount} of ${change.deviceCount} selected devices. ${cause}`.trim()
    case 'refused':
      return cause
    default:
      return `${cause} Apple may have made the change. It is not sent again: check the next device sync before you repeat it.`
  }
}

export type DefinitionDraft = {
  platform: ADEProfilePlatform
  release: string
  profileName: string
  isSupervised: boolean | null
  isMandatory: boolean | null
  isMdmRemovable: boolean | null
  awaitDeviceConfigured: boolean | null
  requireSignIn?: boolean
  prefillPrimaryAccount?: boolean
  lockPrimaryAccount?: boolean
  autoAdvanceSetup: boolean
  language: string
  region: string
  skip: readonly string[]
  department: string
  contact: 'organisation' | 'custom'
  supportEmailAddress: string
  supportPhoneNumber: string
}

export const emptyDraft: DefinitionDraft = {
  platform: 'macos',
  release: '',
  profileName: '',
  isSupervised: null,
  isMandatory: null,
  isMdmRemovable: null,
  awaitDeviceConfigured: null,
  autoAdvanceSetup: false,
  language: '',
  region: '',
  skip: [],
  department: '',
  contact: 'organisation',
  supportEmailAddress: '',
  supportPhoneNumber: '',
}

/** Start a fresh definition with the recorded settings, not today's defaults. */
export function draftFromProfile(
  profile: ADEProfile,
  duplicate: boolean,
): DefinitionDraft {
  return {
    platform: profile.platform,
    release: `${profile.osMajor}.${profile.osMinor}`,
    profileName: duplicate
      ? `Copy of ${profile.profileName}`.slice(0, 125)
      : profile.profileName,
    isSupervised: profile.isSupervised,
    isMandatory: profile.isMandatory,
    isMdmRemovable: profile.isMdmRemovable,
    awaitDeviceConfigured: profile.awaitDeviceConfigured,
    requireSignIn: profile.requireSignIn ?? false,
    prefillPrimaryAccount: profile.prefillPrimaryAccount ?? false,
    lockPrimaryAccount: profile.lockPrimaryAccount ?? false,
    autoAdvanceSetup: profile.autoAdvanceSetup === true,
    language: profile.language ?? '',
    region: profile.region ?? '',
    skip: profile.skipSetupItems,
    department: profile.department ?? '',
    contact: 'custom',
    supportEmailAddress: profile.supportEmailAddress ?? '',
    supportPhoneNumber: profile.supportPhoneNumber ?? '',
  }
}

/** A canonical major.minor release, or null. */
export function parseRelease(
  value: string,
): { major: number; minor: number } | null {
  const match = /^([1-9]\d?)\.(0|[1-9]\d?)$/u.exec(value.trim())
  return match === null
    ? null
    : { major: Number(match[1]), minor: Number(match[2]) }
}

/** The field to fix first, or null when the draft can be sent. */
export function draftProblem(draft: DefinitionDraft): string | null {
  if (draft.profileName.trim() === '') return 'Enter a profile name.'
  if (parseRelease(draft.release) === null)
    return 'Choose a Setup Assistant release.'
  if (
    draft.isSupervised === null ||
    draft.isMandatory === null ||
    draft.isMdmRemovable === null ||
    draft.awaitDeviceConfigured === null
  )
    return 'Answer all four questions. None has a default.'
  if (draft.requireSignIn && !draft.isMandatory)
    return 'Require mandatory enrolment for Setup Assistant sign-in.'
  if (!draft.isMdmRemovable && !draft.isSupervised)
    return 'A management profile that people cannot remove needs supervision turned on.'
  if (
    draft.autoAdvanceSetup &&
    (!draft.isSupervised ||
      !/^[a-z]{2,3}$/u.test(draft.language) ||
      !/^[A-Z]{2}$/u.test(draft.region))
  )
    return 'Auto-advance needs supervision, a language code and a region code.'
  return null
}

/**
 * The definition to send. Panes the platform and release do not offer are left
 * out, so a pane chosen before the target changed is never sent.
 */
export function draftInput(
  draft: DefinitionDraft,
  offered: readonly string[],
): ADEProfileInput | null {
  const release = parseRelease(draft.release)
  if (
    draftProblem(draft) !== null ||
    release === null ||
    draft.isSupervised === null ||
    draft.isMandatory === null ||
    draft.isMdmRemovable === null ||
    draft.awaitDeviceConfigured === null
  )
    return null
  const optional = (value: string) => value.trim() || null
  return {
    platform: draft.platform,
    osMajor: release.major,
    osMinor: release.minor,
    profileName: draft.profileName.trim(),
    isSupervised: draft.isSupervised,
    isMandatory: draft.isMandatory,
    isMdmRemovable: draft.isMdmRemovable,
    awaitDeviceConfigured: draft.awaitDeviceConfigured,
    ...(draft.requireSignIn
      ? {
          requireSignIn: true,
          ...(draft.platform === 'macos' &&
          draft.awaitDeviceConfigured &&
          draft.prefillPrimaryAccount
            ? {
                prefillPrimaryAccount: true,
                lockPrimaryAccount: draft.lockPrimaryAccount ?? false,
              }
            : {}),
        }
      : {}),
    ...(draft.autoAdvanceSetup
      ? {
          autoAdvanceSetup: true,
          language: draft.language,
          region: draft.region,
        }
      : {}),
    skipSetupItems: draft.skip.filter((key) => offered.includes(key)),
    department: optional(draft.department),
    ...(draft.contact === 'organisation'
      ? {}
      : {
          supportEmailAddress: optional(draft.supportEmailAddress),
          supportPhoneNumber: optional(draft.supportPhoneNumber),
        }),
  }
}

export type Question = {
  readonly field:
    'isSupervised' | 'isMandatory' | 'isMdmRemovable' | 'awaitDeviceConfigured'
  readonly label: string
  readonly yes: string
  readonly no: string
}

/** Each required answer, worded as what a person with the device sees. */
export const questions: readonly Question[] = [
  {
    field: 'isMandatory',
    label: 'Is enrolment required?',
    yes: 'Yes. Setup Assistant cannot continue without enrolling.',
    no: 'No. Setup Assistant offers enrolment and the person may skip it.',
  },
  {
    field: 'isSupervised',
    label: 'Is the device supervised?',
    yes: 'Yes. Settings that need supervision apply, and the device says the organisation supervises it.',
    no: 'No. Settings that need supervision do not apply.',
  },
  {
    field: 'isMdmRemovable',
    label: 'Can the person remove management?',
    yes: 'Yes. The management profile can be removed in the device settings.',
    no: 'No. The management profile has no remove button. This needs supervision.',
  },
  {
    field: 'awaitDeviceConfigured',
    label: 'Does Setup Assistant wait for the first settings?',
    yes: 'Yes. The person waits in Setup Assistant until this server has sent the first settings. A managed administrator account needs this.',
    no: 'No. Setup Assistant finishes while settings still arrive.',
  },
]
/** Why a submission failed, and what is certain about it. */
export function submissionFailure(failure: ConsoleAPIError | null): string {
  if (failure === null || failure.cause.kind !== 'http-status')
    return 'The reply was lost, so the request may have been recorded. Submit again to check: the same submission is recorded once.'
  const { status, detail } = failure.cause
  switch (status) {
    case 400:
      return (
        detail ??
        'The server did not accept these values. Nothing was recorded.'
      )
    case 401:
    case 403:
      return 'Only an Owner or Admin can change enrolment profiles. Nothing was recorded.'
    case 404:
      return 'This profile is no longer recorded here. Nothing was recorded.'
    case 409:
      return detail ?? 'Another change is in progress. Nothing was recorded.'
    default:
      return 'The server could not record the request. Submit again.'
  }
}

/** A profile's name where it has one here, and where it comes from otherwise. */
export function observedProfileLabel(
  uuid: string | null,
  profiles: readonly ADEProfile[],
  unmatched: readonly ADEUnmatchedProfile[],
): string {
  if (uuid === null) return 'No profile'
  const known = profiles.find(({ profileUuid }) => profileUuid === uuid)
  if (known !== undefined) return known.profileName
  return unmatched.some(({ profileUuid }) => profileUuid === uuid)
    ? `Defined elsewhere (${uuid})`
    : uuid
}

/** Only devices the last sync reports in this account can be selected. */
export function selectableDevices(devices: readonly ADEDevice[]): ADEDevice[] {
  return devices.filter(({ assignmentState }) => assignmentState === 'assigned')
}

export function readbackSummary(readback: {
  current: number
  notCurrent: number
}): string {
  const accepted = readback.current + readback.notCurrent
  return `A device sync after the assignment confirmed ${readback.current} of ${accepted} accepted devices.`
}

export type AssignmentTarget = Pick<
  ADEProfile,
  'id' | 'profileUuid' | 'profileName' | 'platform' | 'osMajor' | 'osMinor'
>

export function assignmentIntro(profile: AssignmentTarget): string {
  const target = `${platformLabels[profile.platform]} ${profile.osMajor}.${profile.osMinor}`
  return `${profile.profileName} is for ${target}. A device uses it the next time it goes through Setup Assistant; a device already in use does not change.`
}

export function deviceLine(
  device: ADEDevice,
  profiles: readonly ADEProfile[],
  unmatched: readonly ADEUnmatchedProfile[],
): string {
  const observed = observedProfileLabel(device.profileUuid, profiles, unmatched)
  return `${device.model ?? 'Model not observed'}. Profile at last sync: ${observed}`
}

export function selectionText(
  selected: number,
  limit: number,
  replaced: number,
): string {
  const base = `${selected} selected, at most ${limit} at a time.`
  return replaced === 0
    ? base
    : `${base} ${replaced} of them have another profile, which this one replaces.`
}

/** One answered question as a draft change. */
export function answered(
  field: Question['field'],
  value: boolean,
): Partial<DefinitionDraft> {
  const patch: Partial<DefinitionDraft> = {}
  patch[field] = value
  return patch
}
