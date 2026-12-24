import type { RuntimeSetting } from '../runtime-settings/runtime-settings-api'

export type OrganisationField =
  | 'displayName'
  | 'helpDeskName'
  | 'supportEmail'
  | 'supportPhone'
  | 'supportLink'
  | 'helpText'
  | 'privacyPolicyLink'

/** Each field and its runtime setting, in the order the page shows them. */
export const organisationFields: readonly {
  readonly field: OrganisationField
  readonly key: string
  readonly error: string
}[] = [
  {
    field: 'displayName',
    key: 'organisation.displayName',
    error: 'Use plain text on one line.',
  },
  {
    field: 'helpDeskName',
    key: 'organisation.helpDeskName',
    error: 'Use plain text on one line.',
  },
  {
    field: 'supportEmail',
    key: 'organisation.supportEmail',
    error: 'Enter one email address, such as help@example.com.',
  },
  {
    field: 'supportPhone',
    key: 'organisation.supportPhone',
    error:
      'Enter a phone number using digits, spaces and + ( ) . -, with an optional ext. number.',
  },
  {
    field: 'supportLink',
    key: 'organisation.supportLink',
    error: 'Enter an https address, such as https://help.example.com.',
  },
  {
    field: 'helpText',
    key: 'organisation.helpText',
    error: 'Use plain text on one line.',
  },
  {
    field: 'privacyPolicyLink',
    key: 'organisation.privacyPolicyLink',
    error: 'Enter an https address, such as https://example.com/privacy.',
  },
]

export type OrganisationValues = Readonly<Record<OrganisationField, string>>

export const emptyOrganisation: OrganisationValues = {
  displayName: '',
  helpDeskName: '',
  supportEmail: '',
  supportPhone: '',
  supportLink: '',
  helpText: '',
  privacyPolicyLink: '',
}

/** Edits not saved yet; a field that is absent shows its stored value. */
export type OrganisationEdits = Partial<Record<OrganisationField, string>>

export type OrganisationSettings = Readonly<
  Record<OrganisationField, RuntimeSetting>
>

/** The seven settings, or null when the server does not publish all of them. */
export function organisationSettings(
  settings: readonly RuntimeSetting[],
): OrganisationSettings | null {
  const found: Partial<Record<OrganisationField, RuntimeSetting>> = {}
  for (const { field, key } of organisationFields) {
    const setting = settings.find((item) => item.key === key)
    if (setting === undefined || setting.kind !== 'text') return null
    found[field] = setting
  }
  return found as OrganisationSettings
}

/**
 * Settings as read, with the saves this page made since. A save that answers
 * after a newer value was read leaves the newer value.
 */
export function withSaved(
  settings: readonly RuntimeSetting[],
  saved: readonly RuntimeSetting[],
): readonly RuntimeSetting[] {
  return settings.map((item) =>
    saved.reduce(
      (latest, candidate) =>
        candidate.key === latest.key && candidate.revision > latest.revision
          ? candidate
          : latest,
      item,
    ),
  )
}

export function storedValue(setting: RuntimeSetting): string {
  return typeof setting.value === 'string' ? setting.value : ''
}

/** What the form holds: an edit where there is one, else the stored value. */
export function currentValues(
  settings: OrganisationSettings,
  edits: OrganisationEdits,
): OrganisationValues {
  const values = { ...emptyOrganisation }
  for (const { field } of organisationFields)
    values[field] = edits[field] ?? storedValue(settings[field])
  return values
}

const printable = /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]+$/u
const emailLabel = '[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?'
const email = new RegExp(
  `^[A-Za-z0-9_][A-Za-z0-9_+'-]*(?:\\.[A-Za-z0-9_+'-]+)*@(?:${emailLabel}\\.)+${emailLabel}$`,
  'u',
)
const phone = /^\+?[0-9(][0-9 ().-]*[0-9](?: ?(?:x|ext\.?) ?[0-9]+)?$/u

function usableLink(value: string): boolean {
  if (!value.startsWith('https://') || !/^[!-~]+$/u.test(value)) return false
  if (/["<>\\^`{|}]/u.test(value)) return false
  // URL() would read past an empty host, so it is refused first.
  if (!/^https:\/\/[^/?#@]+(?:[/?#]|$)/u.test(value)) return false
  try {
    const link = new URL(value)
    return link.protocol === 'https:' && link.hostname !== ''
  } catch {
    return false
  }
}

const usable: Readonly<Record<OrganisationField, (value: string) => boolean>> =
  {
    displayName: (value) => printable.test(value),
    helpDeskName: (value) => printable.test(value),
    supportEmail: (value) => email.test(value),
    supportPhone: (value) => phone.test(value),
    supportLink: usableLink,
    helpText: (value) => printable.test(value),
    privacyPolicyLink: usableLink,
  }

/**
 * Why a value would be refused, or null. The server checks again and is the
 * authority; both read the same vectors in their tests.
 */
export function fieldError(
  field: OrganisationField,
  value: string,
  maxLength: number | null,
): string | null {
  if (value === '') return null
  if (maxLength !== null && [...value].length > maxLength)
    return `Use at most ${maxLength} characters.`
  if (value.trim() !== value) return 'Remove the space at the start or end.'
  return usable[field](value)
    ? null
    : (organisationFields.find((item) => item.field === field)?.error ??
        'That value is not accepted.')
}

export function fieldErrors(
  settings: OrganisationSettings,
  values: OrganisationValues,
): Partial<Record<OrganisationField, string>> {
  const errors: Partial<Record<OrganisationField, string>> = {}
  for (const { field } of organisationFields) {
    const error = fieldError(field, values[field], settings[field].maxLength)
    if (error !== null) errors[field] = error
  }
  return errors
}

/** A value as it is saved: the space around it is not part of it. */
export function trimmed(values: OrganisationValues): OrganisationValues {
  const result = { ...values }
  for (const { field } of organisationFields)
    result[field] = values[field].trim()
  return result
}

/**
 * The lines an email to a person ends with, as the server's mail templates
 * write them (internal/email/emailtmpl, checked against the same vectors).
 */
export function contactLines(values: OrganisationValues): readonly string[] {
  const lines: string[] = []
  if (values.displayName !== '')
    lines.push(`${values.displayName} uses BrewMDM to manage its devices.`)
  if (values.helpDeskName !== '')
    lines.push(`Need help? Contact ${values.helpDeskName}.`)
  else if (
    values.supportEmail !== '' ||
    values.supportPhone !== '' ||
    values.supportLink !== ''
  )
    lines.push('Need help? Contact your help desk.')
  if (values.supportEmail !== '') lines.push(`Email: ${values.supportEmail}`)
  if (values.supportPhone !== '') lines.push(`Phone: ${values.supportPhone}`)
  if (values.supportLink !== '') lines.push(`Help: ${values.supportLink}`)
  return lines
}

/** The values a preview may show: one that would be refused is left out. */
export function previewValues(
  settings: OrganisationSettings,
  values: OrganisationValues,
): OrganisationValues {
  const clean = trimmed(values)
  const errors = fieldErrors(settings, clean)
  const result = { ...clean }
  for (const { field } of organisationFields)
    if (errors[field] !== undefined) result[field] = ''
  return result
}

/** The fields whose value differs from the stored one. */
export function changedFields(
  settings: OrganisationSettings,
  values: OrganisationValues,
): readonly OrganisationField[] {
  return organisationFields
    .map(({ field }) => field)
    .filter((field) => values[field] !== storedValue(settings[field]))
}

export type OrganisationSaveOutcome = {
  readonly saved: readonly RuntimeSetting[]
  /** The field whose save failed; the fields after it were not sent. */
  readonly failed: {
    readonly field: OrganisationField
    readonly error: unknown
  } | null
}

/**
 * Saves each changed field against the revision it was read at, one at a time,
 * and stops at the first refusal.
 */
export async function saveOrganisation(
  update: (
    key: string,
    value: string,
    expectedRevision: number,
  ) => Promise<RuntimeSetting>,
  settings: OrganisationSettings,
  values: OrganisationValues,
): Promise<OrganisationSaveOutcome> {
  const saved: RuntimeSetting[] = []
  for (const field of changedFields(settings, values)) {
    const setting = settings[field]
    try {
      saved.push(await update(setting.key, values[field], setting.revision))
    } catch (error) {
      return { saved, failed: { field, error } }
    }
  }
  return { saved, failed: null }
}
