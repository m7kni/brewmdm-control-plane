import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  PatcherRefusal,
  type PatcherControl,
  type PatcherDigests,
  type PatcherPreview,
  type PatcherRelease,
  type PatcherSettings,
  type PatcherTitle,
  type PatcherValue,
} from './third-party-patcher-api'

/**
 * The editing rules of the Third-Party-Patcher profile. The server publishes
 * every control and checks the same rules again; these let the page show an
 * error, or that a control has no effect, before anything is sent.
 */

export const installLabels = [
  ['update', 'Update where installed'],
  ['require', 'Install if missing, and update'],
  ['offer', 'Offer in Available Software, and update'],
] as const

export const openWorkChoices = [
  ['preserve', 'Keep open work', 'An open app is never closed.'],
  [
    'ask',
    'Ask first',
    'The employee is asked, and the app is closed when the countdown ends.',
  ],
  ['close', 'Close without asking', 'Unsaved work can be lost.'],
] as const

export function offersTitles(settings: PatcherSettings): boolean {
  return settings.titles.some(
    ({ managedBy, install }) => managedBy === 'patcher' && install === 'offer',
  )
}

export function controlApplies(
  control: Pick<PatcherControl, 'when'>,
  settings: PatcherSettings,
): boolean {
  return control.when.every(({ key, value, not }) => {
    const current =
      key === '@offers' ? offersTitles(settings) : settings.values[key]
    return (current === value) !== not
  })
}

/**
 * Fill newly applicable controls with their presets and drop controls that no
 * longer apply. Keep unsupported values visible until the operator removes them.
 */
export function settleValues(
  release: Pick<PatcherRelease, 'controls'>,
  settings: PatcherSettings,
  { removeUnsupported = false } = {},
): PatcherSettings {
  const unsupported = new Set(unsupportedKeys(release, settings))
  const entries = Object.entries(settings.values)
  let current: PatcherSettings = {
    ...settings,
    values: Object.fromEntries(
      entries.filter(([key]) => !unsupported.has(key)),
    ),
  }
  // A condition can name a control that has one itself, so repeat until still.
  for (let pass = 0; pass <= release.controls.length; pass += 1) {
    const values: Record<string, PatcherValue> = {}
    for (const control of release.controls)
      if (controlApplies(control, current))
        values[control.key] = current.values[control.key] ?? control.preset
    const before = JSON.stringify(current.values)
    current = { ...current, values }
    if (JSON.stringify(values) === before) break
  }
  if (removeUnsupported || unsupported.size === 0) return current
  return {
    ...current,
    values: {
      ...current.values,
      ...Object.fromEntries(entries.filter(([key]) => unsupported.has(key))),
    },
  }
}

const patterns: Readonly<Record<string, RegExp>> = {
  time: /^([01]\d|2[0-3]):[0-5]\d$/u,
  rate: /^[1-9]\d{0,5}[KMG]$/u,
  words: /^[A-Za-z0-9._-]+( [A-Za-z0-9._-]+)*$/u,
  'required-words': /^[A-Za-z0-9._-]+( [A-Za-z0-9._-]+)*$/u,
  colour:
    /^(black|blue|gray|green|orange|pink|purple|red|white|yellow|#[0-9A-Fa-f]{6})$/u,
  icon: /^((SF=)?[a-z0-9]+(\.[a-z0-9]+)*|\/[A-Za-z0-9 ._/+-]+)$/u,
  path: /^\/[A-Za-z0-9 ._/+-]+$/u,
  email: /^[^\s@]+@[^\s@]+$/u,
  link: /^https:\/\/[^\s@]+$/u,
}

/** Distinct ascending minutes from 5 to one week, or null. */
export function menuMinutes(value: string): readonly number[] | null {
  const minutes = value.split(',').map(Number)
  return value.split(',').every((item) => /^[1-9]\d*$/u.test(item)) &&
    minutes.every(
      (item, index) =>
        item >= 5 &&
        item <= 10080 &&
        (index === 0 || item > (minutes[index - 1] ?? 0)),
    )
    ? minutes
    : null
}

/** What is wrong with a value, or null. */
export function controlError(
  control: PatcherControl,
  value: PatcherValue | undefined,
): string | null {
  switch (control.kind) {
    case 'boolean':
      return typeof value === 'boolean' ? null : 'Choose on or off.'
    case 'integer':
      return typeof value === 'number' &&
        Number.isInteger(value) &&
        value >= (control.minimum ?? 0) &&
        value <= (control.maximum ?? Number.MAX_SAFE_INTEGER)
        ? null
        : `Enter a whole number from ${control.minimum} to ${control.maximum}.`
    case 'choice':
      return control.choices.some((choice) => choice.value === value)
        ? null
        : 'Choose one of the values.'
    case 'text': {
      if (typeof value !== 'string') return 'Enter text.'
      if (control.format === 'minutes')
        return menuMinutes(value) === null
          ? 'Enter minutes from 5 to 10080, separated by commas, shortest first.'
          : null
      if (value === '')
        return control.format === 'colour' ||
          control.format === 'required-words'
          ? 'Enter a value.'
          : null
      const pattern = patterns[control.format]
      return value.trim() === value &&
        (pattern === undefined || pattern.test(value)) &&
        !(
          (control.format === 'icon' || control.format === 'path') &&
          value.includes('..')
        )
        ? null
        : 'This is not in the expected form.'
    }
  }
}

export function titleError(
  title: PatcherTitle,
  titles: readonly PatcherTitle[],
): string | null {
  if (!/^[a-z0-9][a-z0-9_.-]{0,63}$/u.test(title.label))
    return 'Use the label name: lower-case letters, digits, dots, hyphens and underscores.'
  if (title.label === 'thirdpartypatcher')
    return 'The program never patches itself.'
  if (titles.filter(({ label }) => label === title.label).length > 1)
    return 'This title is listed twice. Each title has one owner.'
  if (
    title.delayDays !== null &&
    (!Number.isInteger(title.delayDays) ||
      title.delayDays < 0 ||
      title.delayDays > 90)
  )
    return 'A delay is 0 to 90 days.'
  return null
}

/** Every local error, by control key, or title:label. */
export function settingsErrors(
  release: Pick<PatcherRelease, 'controls'>,
  settings: PatcherSettings,
): Readonly<Record<string, string>> {
  const errors: Record<string, string> = {}
  for (const control of release.controls)
    if (controlApplies(control, settings)) {
      const error = controlError(control, settings.values[control.key])
      if (error !== null) errors[control.key] = error
    }
  settings.titles.forEach((title, index) => {
    const error = titleError(title, settings.titles)
    if (error !== null) errors[`title:${index}`] = error
  })
  return errors
}

/** Stored values the chosen release does not support, dropped on an upgrade. */
export function unsupportedKeys(
  release: Pick<PatcherRelease, 'controls'>,
  settings: PatcherSettings,
): readonly string[] {
  const known = new Set(release.controls.map(({ key }) => key))
  return Object.keys(settings.values).filter((key) => !known.has(key))
}

export interface PatcherChange {
  readonly what: string
  readonly from: string
  readonly to: string
}

export function showValue(value: unknown): string {
  if (value === undefined) return 'Left out'
  if (value === true) return 'On'
  if (value === false) return 'Off'
  if (value === '') return 'Empty'
  return typeof value === 'object' ? JSON.stringify(value) : String(value)
}

function showTitle(title: PatcherTitle | undefined): string {
  if (title === undefined) return 'Not selected'
  if (title.managedBy === 'other') return 'Updated another way'
  const install =
    installLabels.find(([value]) => value === title.install)?.[1] ?? ''
  return title.delayDays === null
    ? install
    : `${install}, after ${title.delayDays} days`
}

/**
 * What differs between two revisions, in the words the form uses. The rendered
 * profiles are compared too, so a difference the settings do not explain (a new
 * release, for example) is still shown.
 */
export function compareRevisions(
  from: PatcherPreview,
  to: PatcherPreview,
  controls: readonly PatcherControl[],
): readonly PatcherChange[] {
  const changes: PatcherChange[] = []
  const add = (what: string, before: string, after: string) => {
    if (before !== after) changes.push({ what, from: before, to: after })
  }
  add('Patcher release', from.release, to.release)
  const before = from.settings
  const after = to.settings
  if (before !== null && after !== null) {
    const promise = (value: string) =>
      openWorkChoices.find(([id]) => id === value)?.[1] ?? value
    add('Open apps', promise(before.openWork), promise(after.openWork))
    const labels = [
      ...new Set([...before.titles, ...after.titles].map(({ label }) => label)),
    ].sort()
    const find = (settings: PatcherSettings, label: string) =>
      settings.titles.find((title) => title.label === label)
    for (const label of labels)
      add(
        `Title ${label}`,
        showTitle(find(before, label)),
        showTitle(find(after, label)),
      )
    const keys = [
      ...new Set([...Object.keys(before.values), ...Object.keys(after.values)]),
    ].sort()
    for (const key of keys) {
      const control = controls.find((candidate) => candidate.key === key)
      const show = (value: PatcherValue | undefined) =>
        control?.choices.find((choice) => choice.value === value)?.label ??
        showValue(value)
      add(
        control?.label ?? key,
        show(before.values[key]),
        show(after.values[key]),
      )
    }
    add(
      'Notification profile',
      showValue(before.notifierProfile),
      showValue(after.notifierProfile),
    )
    add(
      'Available Software access',
      showValue(before.availableSoftwareAccess),
      showValue(after.availableSoftwareAccess),
    )
  }
  const digest = (preview: PatcherPreview, payload: string) => {
    const profile = preview.rendered?.profiles.find(
      (candidate) => candidate.payload === payload,
    )
    return profile === undefined || !profile.included
      ? 'Not included'
      : profile.sha256.slice(0, 12)
  }
  const payloads = new Set(
    [from, to].flatMap(
      (preview) =>
        preview.rendered?.profiles.map(({ payload }) => payload) ?? [],
    ),
  )
  for (const payload of payloads)
    add(`Profile ${payload}`, digest(from, payload), digest(to, payload))
  return changes
}

export type PatcherWriteAction = 'save' | 'publish'

/** Only a definite rejection proves a conditional write did not take effect. */
export function isUnconfirmedWrite(error: unknown): boolean {
  if (error instanceof PatcherRefusal) return false
  if (!(error instanceof ConsoleAPIError) || error.cause.kind !== 'http-status')
    return true
  const { status, code } = error.cause
  switch (status) {
    case 400:
    case 401:
    case 403:
    case 404:
    case 405:
    case 413:
    case 415:
    case 422:
    case 429:
      return false
    case 409:
      return code !== 'invalid-state' && code !== 'preview-changed'
    default:
      return true
  }
}

/** What to tell the administrator about a failed request. */
export function failureMessage(
  error: unknown,
  action?: PatcherWriteAction,
): string {
  if (action !== undefined && isUnconfirmedWrite(error))
    return action === 'save'
      ? 'We do not know whether the revision was saved. Refresh and check Revisions before saving again.'
      : 'We do not know whether the revision was published. Refresh and check Published revision before publishing again.'
  if (error instanceof PatcherRefusal)
    return 'The settings were refused. The problems are listed below.'
  const cause =
    error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
      ? error.cause
      : null
  if (cause?.status === 409 && cause.code === 'preview-changed')
    return 'This server now renders this revision differently from the preview you read. This request did not publish anything. Open the revision again, check its preview, then publish.'
  if (cause?.status === 409) {
    if (action === 'save')
      return 'This request made no change. Refresh and check Revisions before saving again.'
    if (action === 'publish')
      return 'This request made no change. Refresh and check the published revision before publishing again.'
    return 'This request conflicted with the current records. Refresh and review them before trying again.'
  }
  if (cause?.status === 403)
    return 'This account is not allowed to do that, or this sign-in is not accepted for it.'
  return 'The request could not be completed. Try again.'
}

/** A write not yet reflected in the records shown on the page. */
interface WriteAwaitingRead {
  /** How many reads had started when the write finished. */
  readonly readsStarted: number
  /** Guidance for an unconfirmed write; null when the write was confirmed. */
  readonly warning: string | null
}

/** A save leaves Revisions last known; a publication, the published profile. */
export type WritesAwaitingRead = Readonly<
  Partial<Record<PatcherWriteAction, WriteAwaitingRead>>
>

/** A confirmed write still needs a fresh read of the records it changed. */
export function holdConfirmedWrite(
  writes: WritesAwaitingRead,
  action: PatcherWriteAction,
  readsStarted: number,
): WritesAwaitingRead {
  return { ...writes, [action]: { readsStarted, warning: null } }
}

/** A definite rejection leaves existing freshness markers in place. */
export function holdFailedWrite(
  writes: WritesAwaitingRead,
  action: PatcherWriteAction,
  error: unknown,
  readsStarted: number,
): WritesAwaitingRead {
  return isUnconfirmedWrite(error)
    ? {
        ...writes,
        [action]: { readsStarted, warning: failureMessage(error, action) },
      }
    : writes
}

/**
 * The writes the shown records cannot answer for. Reads are numbered from 1 in
 * the order they start, and a read answers every record. Only one that started
 * after a write finished can reflect it: an earlier one may arrive later.
 */
export function lastKnownWrites(
  writes: WritesAwaitingRead,
  shownRead: number,
): WritesAwaitingRead {
  const pending = (write: WriteAwaitingRead | undefined) =>
    write !== undefined && shownRead <= write.readsStarted ? write : undefined
  return { save: pending(writes.save), publish: pending(writes.publish) }
}

/** A newer read does not establish which revision, if any, came from a lost save. */
export function recoveredSaveGuidance(
  writes: WritesAwaitingRead,
  shownRead: number,
): string | null {
  const save = writes.save
  if (
    save === undefined ||
    save.warning === null ||
    shownRead <= save.readsStarted
  )
    return null
  return 'Check Revisions before saving again. If you find your saved settings, open that revision instead of saving again.'
}

/** What a publication is bound to: the digests of the preview that was read. */
export function previewDigests(
  rendered: NonNullable<PatcherPreview['rendered']>,
): PatcherDigests {
  const digest = (payload: string) =>
    rendered.profiles.find((profile) => profile.payload === payload)?.sha256 ??
    ''
  return {
    preferencesSha256: digest('preferences'),
    notificationsSha256: digest('notifications'),
    accessSha256: digest('available-software-access'),
  }
}

/** Why a revision cannot be published, or null. */
export function publicationBlock(
  preview: PatcherPreview | null,
): string | null {
  if (preview === null) return 'Open a saved revision first.'
  if (preview.rendered === null)
    return 'This server cannot render this revision.'
  const blocking = preview.issues.filter(
    ({ severity }) => severity === 'blocking',
  ).length
  return blocking === 0
    ? null
    : `Resolve ${blocking} ${blocking === 1 ? 'problem' : 'problems'} first.`
}
