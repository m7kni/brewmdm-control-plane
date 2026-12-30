import type {
  FeatureState,
  FeatureStatus,
  RuntimeSetting,
  RuntimeSettingHistoryEntry,
  RuntimeSettingValue,
} from './runtime-settings-api'
import { formatSettingNumber } from './runtime-settings-api'

export const pushSigningEndpointKey = 'mdm.push.signingEndpoint'
export const localHomebrewWritesKey = 'homebrew.allowLocalWrites'
export const appAutoPatchRolloutKey = 'mdm.appAutoPatch.rolloutOptIn'

/** The signing endpoint requires device.approve, reserved to Owners and Admins. */
export function runtimeSettingWriteCapability(
  key: string,
): 'device.approve' | 'governance.mutate' {
  return key === pushSigningEndpointKey ? 'device.approve' : 'governance.mutate'
}

export interface SettingGroup {
  readonly group: string
  readonly label: string
  readonly settings: readonly RuntimeSetting[]
}

/** Groups settings by group, keeping the server's order of first appearance. */
export function groupSettings(
  settings: readonly RuntimeSetting[],
): readonly SettingGroup[] {
  const groups: { group: string; label: string; settings: RuntimeSetting[] }[] =
    []
  for (const setting of settings) {
    let group = groups.find((candidate) => candidate.group === setting.group)
    if (group === undefined) {
      group = { group: setting.group, label: setting.groupLabel, settings: [] }
      groups.push(group)
    }
    group.settings.push(setting)
  }
  return groups
}

/** A control's editable text: list items one per line. */
export type SettingDraft = boolean | string

export function draftFromValue(
  setting: Pick<RuntimeSetting, 'kind'>,
  value: RuntimeSettingValue,
): SettingDraft {
  switch (setting.kind) {
    case 'boolean':
      return value === true
    case 'integer':
      return String(value)
    case 'text':
      return String(value)
    case 'text-list':
      return Array.isArray(value) ? value.join('\n') : ''
  }
}

export type DraftResult =
  | { readonly ok: true; readonly value: RuntimeSettingValue }
  | { readonly ok: false; readonly error: string }

/**
 * Checks a draft against the setting's published shape before it is sent. The
 * server checks again and is the authority; this only spares a round trip.
 */
export function valueFromDraft(
  setting: Pick<
    RuntimeSetting,
    'kind' | 'minimum' | 'maximum' | 'maxItems' | 'maxLength' | 'unit'
  > &
    Partial<Pick<RuntimeSetting, 'default'>>,
  draft: SettingDraft,
): DraftResult {
  switch (setting.kind) {
    case 'boolean':
      return typeof draft === 'boolean'
        ? { ok: true, value: draft }
        : { ok: false, error: 'Choose on or off.' }
    case 'integer': {
      const text = typeof draft === 'string' ? draft.trim() : ''
      if (!/^-?[0-9]+$/u.test(text))
        return { ok: false, error: 'Enter a whole number.' }
      const value = Number(text)
      if (!Number.isSafeInteger(value))
        return { ok: false, error: 'Enter a whole number.' }
      if (
        (setting.minimum !== null && value < setting.minimum) ||
        (setting.maximum !== null && value > setting.maximum)
      )
        return { ok: false, error: boundsMessage(setting) }
      return { ok: true, value }
    }
    case 'text': {
      const text = typeof draft === 'string' ? draft.trim() : ''
      // A setting that ships empty may be left empty; any other may not.
      if (text === '' && setting.default !== '')
        return { ok: false, error: 'Enter a value.' }
      if (setting.maxLength !== null && [...text].length > setting.maxLength)
        return {
          ok: false,
          error: `Use at most ${setting.maxLength} characters.`,
        }
      return { ok: true, value: text }
    }
    case 'text-list': {
      const items = (typeof draft === 'string' ? draft : '')
        .split('\n')
        .map((item) => item.trim())
        .filter((item) => item !== '')
      if (setting.maxItems !== null && items.length > setting.maxItems)
        return {
          ok: false,
          error: `List at most ${setting.maxItems} entries.`,
        }
      if (
        setting.maxLength !== null &&
        items.some((item) => [...item].length > setting.maxLength!)
      )
        return {
          ok: false,
          error: `Keep each entry to at most ${setting.maxLength} characters.`,
        }
      if (new Set(items).size !== items.length)
        return { ok: false, error: 'List each entry once.' }
      return { ok: true, value: items }
    }
  }
}

function boundsMessage(
  setting: Pick<RuntimeSetting, 'minimum' | 'maximum' | 'unit'>,
): string {
  if (setting.minimum !== null && setting.maximum !== null)
    return `Enter a value from ${formatSettingNumber(setting.minimum, setting.unit)} to ${formatSettingNumber(setting.maximum, setting.unit)}.`
  if (setting.minimum !== null)
    return `Enter at least ${formatSettingNumber(setting.minimum, setting.unit)}.`
  return `Enter at most ${formatSettingNumber(setting.maximum ?? 0, setting.unit)}.`
}

/**
 * Why a value would break the order the setting must keep with another one,
 * or null. The server checks again, against the values it has stored.
 */
export function orderError(
  setting: Pick<
    RuntimeSetting,
    'atMostSetting' | 'atLeastSetting' | 'strictOrder'
  >,
  value: RuntimeSettingValue,
  settings: readonly RuntimeSetting[],
): string | null {
  if (typeof value !== 'number') return null
  const other = (key: string | null | undefined) =>
    settings.find((item) => item.key === key)
  const upper = other(setting.atMostSetting)
  if (
    setting.strictOrder &&
    typeof upper?.value === 'number' &&
    value >= upper.value
  )
    return `Enter less than "${upper.label}", which is ${displayValue(upper, upper.value)}.`
  if (typeof upper?.value === 'number' && value > upper.value)
    return `This cannot be more than "${upper.label}", which is ${displayValue(upper, upper.value)}.`
  const lower = other(setting.atLeastSetting)
  if (
    setting.strictOrder &&
    typeof lower?.value === 'number' &&
    value <= lower.value
  )
    return `Enter more than "${lower.label}", which is ${displayValue(lower, lower.value)}.`
  if (typeof lower?.value === 'number' && value < lower.value)
    return `This cannot be less than "${lower.label}", which is ${displayValue(lower, lower.value)}.`
  return null
}

export function sameValue(
  left: RuntimeSettingValue,
  right: RuntimeSettingValue,
): boolean {
  return JSON.stringify(left) === JSON.stringify(right)
}

/**
 * Whether a setting follows the product default (nothing saved, or reset)
 * rather than holding an explicit choice. A server that does not say is read
 * by its value.
 */
export function followsDefault(
  setting: Pick<RuntimeSetting, 'followsDefault' | 'isDefault'>,
): boolean {
  return setting.followsDefault ?? setting.isDefault
}

/** Only the settings an administrator has explicitly set. */
export function modifiedOnly(
  settings: readonly RuntimeSetting[],
): readonly RuntimeSetting[] {
  return settings.filter((setting) => !followsDefault(setting))
}

/**
 * Where a setting's value comes from, so an explicit value that equals the
 * default is told apart from a setting that follows it, and from a saved value
 * that is not in force.
 */
export function provenance(
  setting: Pick<
    RuntimeSetting,
    'followsDefault' | 'isDefault' | 'savedValueIgnored'
  > &
    Partial<Pick<RuntimeSetting, 'key'>>,
): string {
  if (followsDefault(setting)) return 'Following the shipped default'
  if (setting.savedValueIgnored === true) {
    if (setting.key === localHomebrewWritesKey)
      return 'Saved value refused. Supported Macs keep their last policy until you save a valid value or reset it.'
    return setting.key === pushSigningEndpointKey
      ? 'Saved endpoint refused. Signing is unavailable until you save a valid endpoint or reset it.'
      : 'Saved value ignored, the shipped default is in force'
  }
  return setting.isDefault
    ? 'Set explicitly, same as the shipped default'
    : 'Set explicitly'
}

/** One audited change in words. */
export function historyChange(
  setting: Pick<RuntimeSetting, 'kind' | 'unit'>,
  entry: RuntimeSettingHistoryEntry,
): string {
  const before = entry.beforeFollowsDefault
    ? `the shipped default (${displayValue(setting, entry.before)})`
    : displayValue(setting, entry.before)
  return entry.afterFollowsDefault
    ? `Reset to the shipped default, from ${before}`
    : `Changed from ${before} to ${displayValue(setting, entry.after)}`
}

/** A value as an Owner reads it beside the control. */
export function displayValue(
  setting: Pick<RuntimeSetting, 'kind' | 'unit'>,
  value: RuntimeSettingValue,
): string {
  switch (setting.kind) {
    case 'boolean':
      return value === true ? 'On' : 'Off'
    case 'integer':
      return typeof value === 'number'
        ? formatSettingNumber(value, setting.unit)
        : String(value)
    case 'text':
      return value === '' ? 'Not set' : String(value)
    case 'text-list':
      return Array.isArray(value) && value.length > 0
        ? value.join(', ')
        : 'None'
  }
}

/**
 * A boolean setting whose effect reaches beyond its feature is confirmed
 * before it is turned off. App Auto-Patch rollout is also confirmed before it is
 * turned on, because that starts work on every assigned Mac.
 */
export function needsConfirmation(
  setting: Pick<RuntimeSetting, 'key' | 'kind' | 'effect' | 'value'>,
  next: RuntimeSettingValue,
): boolean {
  return (
    setting.kind === 'boolean' &&
    setting.effect !== null &&
    ((setting.value === true && next === false) ||
      (setting.key === appAutoPatchRolloutKey &&
        setting.value === false &&
        next === true))
  )
}

/** The Features page at one setting's row. */
export function settingHref(key: string): string {
  return `/settings/features#setting-${key}`
}

export const intuneConnectionSectionId = 'intune-connection'

/** The row id a location hash names, or null when it names no setting. */
export function settingFromHash(hash: string): string | null {
  return /^#setting-[a-zA-Z0-9.]+$/u.test(hash) ? hash.slice(1) : null
}

export const featureStateLabels = {
  on: 'On',
  off: 'Off',
  'needs-setup': 'Needs setup',
  unavailable: 'Unavailable',
  unknown: 'Unknown',
} as const satisfies Record<FeatureState, string>

export const featureStateTones = {
  on: 'success',
  off: 'neutral',
  'needs-setup': 'warn',
  unavailable: 'outline',
  unknown: 'warn',
} as const satisfies Record<FeatureState, string>

/**
 * The settings with one saved setting put in place of its earlier value. A save
 * that answers after a newer value was read leaves the newer value.
 */
export function replaceSetting(
  settings: readonly RuntimeSetting[],
  saved: RuntimeSetting,
): readonly RuntimeSetting[] {
  return settings.map((item) =>
    item.key === saved.key && saved.revision >= item.revision ? saved : item,
  )
}

/**
 * The Features rows as the saved settings now read: a row a boolean setting
 * switches reads on or off with that setting. Rows that need setup or are
 * unavailable keep the server's state, which no switch changes.
 */
export function reconcileFeatures(
  features: readonly FeatureStatus[],
  settings: readonly RuntimeSetting[],
): readonly FeatureStatus[] {
  return features.map((feature) => {
    if (
      feature.settingKey === null ||
      (feature.state !== 'on' && feature.state !== 'off')
    )
      return feature
    const setting = settings.find((item) => item.key === feature.settingKey)
    if (
      setting === undefined ||
      setting.kind !== 'boolean' ||
      typeof setting.value !== 'boolean'
    )
      return feature
    const state: FeatureState = setting.value ? 'on' : 'off'
    return state === feature.state ? feature : { ...feature, state }
  })
}
