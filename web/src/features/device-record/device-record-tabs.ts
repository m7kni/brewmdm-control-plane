import type { DeviceListPlatform } from '../fleet/all-devices-model'
import type { DeviceRecordSource } from './device-record-addressing'

export const deviceRecordTabIds = [
  'overview',
  'inventory',
  'software',
  'configuration',
  'compliance',
  'activity',
  'attributes',
] as const

export type DeviceRecordTabId = (typeof deviceRecordTabIds)[number]

export const deviceRecordTabs: ReadonlyArray<{
  readonly id: DeviceRecordTabId
  readonly label: string
}> = [
  { id: 'overview', label: 'Overview' },
  { id: 'inventory', label: 'Inventory' },
  { id: 'software', label: 'Software' },
  { id: 'configuration', label: 'Configuration' },
  { id: 'compliance', label: 'Compliance' },
  { id: 'activity', label: 'Activity' },
  { id: 'attributes', label: 'Attributes' },
]

/** Retired ?tab values and the tab that now holds their panels. */
export const legacyDeviceRecordTabs: Readonly<
  Record<string, DeviceRecordTabId>
> = {
  security: 'compliance',
  operations: 'activity',
  diagnostics: 'attributes',
  packages: 'software',
  declarations: 'configuration',
}

export function deviceRecordTabFromValue(
  value: string | null,
): DeviceRecordTabId {
  if (value === null) return 'overview'
  if (Object.hasOwn(legacyDeviceRecordTabs, value))
    return legacyDeviceRecordTabs[value]
  return deviceRecordTabIds.includes(value as DeviceRecordTabId)
    ? (value as DeviceRecordTabId)
    : 'overview'
}

export function deviceRecordTabFromSearchParams(
  parameters: URLSearchParams,
): DeviceRecordTabId {
  return deviceRecordTabFromValue(parameters.get('tab'))
}

/** The search string that selects a tab and keeps every other parameter. */
export function deviceRecordTabSearch(
  search: string,
  tab: DeviceRecordTabId,
): string {
  const next = new URLSearchParams(search)
  if (deviceRecordTabFromSearchParams(next) !== tab) next.delete('section')
  next.set('tab', tab)
  return `?${next}`
}

/** The search string to replace the URL with, or null when it is canonical. */
export function canonicalDeviceRecordSearch(
  search: string,
  hash = '',
): string | null {
  const parameters = new URLSearchParams(search)
  const values = parameters.getAll('tab')
  const tab = recordTabAt(search, hash)
  const section = parameters.has('section')
    ? null
    : legacyConfigurationSection(parameters)
  if (values.length === 1 && values[0] === tab && section === null) return null
  const next = new URLSearchParams(deviceRecordTabSearch(search, tab))
  if (section !== null) next.set('section', section)
  return `?${next}`
}

export type DeviceRecordMissing = 'agent' | 'enrolment'

export type DeviceRecordTabApplicability =
  | { readonly applicable: true }
  | { readonly applicable: false; readonly missing: DeviceRecordMissing }

export function deviceRecordTabApplicability(
  source: DeviceRecordSource,
  tab: DeviceRecordTabId,
): DeviceRecordTabApplicability {
  if (source === 'enrolment' && tab === 'attributes')
    return { applicable: false, missing: 'agent' }
  if (source === 'automated' && tab !== 'overview')
    return { applicable: false, missing: 'enrolment' }
  return { applicable: true }
}

function tabLabel(tab: DeviceRecordTabId): string {
  return deviceRecordTabs.find((item) => item.id === tab)?.label ?? tab
}

function agentSubject(tab: DeviceRecordTabId): string {
  if (tab === 'attributes') return 'attributes and diagnostics'
  return tabLabel(tab).toLowerCase()
}

export function deviceRecordNotApplicableCopy(
  tab: DeviceRecordTabId,
  missing: DeviceRecordMissing,
  platform: DeviceListPlatform | null,
  platformLabel: string,
): { readonly title: string; readonly description: string } {
  const label = tabLabel(tab)
  if (missing === 'enrolment')
    return {
      title: `${label} is not available yet`,
      description: `This device has not enrolled yet. Its ${label.toLowerCase()} appears after it enrols.`,
    }
  const subject = agentSubject(tab)
  const title = `${label} needs the BrewMDM agent`
  if (
    platform !== null &&
    ['ios', 'ipados', 'tvos', 'watchos', 'visionos'].includes(platform)
  )
    return {
      title,
      description: `The BrewMDM agent does not run on ${platformLabel}, so this device has no ${subject} to show.`,
    }
  if (platform === 'macos')
    return {
      title,
      description: `This Mac is managed through MDM only. Install the BrewMDM agent to see its ${subject}.`,
    }
  return {
    title,
    description: `This device is managed through MDM only, so it has no BrewMDM agent to report ${subject}.`,
  }
}

const configurationSectionsByAnchor: Readonly<Record<string, string>> = {
  '#record-group-profiles': 'assignments',
  '#effective-policy': 'effective-policy',
  '#effective-configuration': 'effective-settings',
  '#declarative-management': 'declarations',
  '#device-declarations-title': 'declarations',
  '#baseline': 'baseline',
  '#security-baseline': 'baseline',
  '#record-group-baseline': 'baseline',
}

export function recordTabAt(search: string, hash: string): DeviceRecordTabId {
  return Object.hasOwn(configurationSectionsByAnchor, hash)
    ? 'configuration'
    : deviceRecordTabFromSearchParams(new URLSearchParams(search))
}

function legacyConfigurationSection(
  parameters: URLSearchParams,
): string | null {
  const tab = parameters.get('tab')
  if (tab === 'declarations') return 'declarations'
  // Old delivery links named the attempt before the tab had sections.
  if (tab === 'configuration' && parameters.get('packageDelivery'))
    return 'packages'
  return null
}

export function recordSectionAt(search: string, hash: string): string | null {
  const parameters = new URLSearchParams(search)
  const anchoredSection = Object.hasOwn(configurationSectionsByAnchor, hash)
    ? configurationSectionsByAnchor[hash]
    : hash.startsWith('#record-group-')
      ? hash.slice('#record-group-'.length)
      : null
  return (
    anchoredSection ??
    parameters.get('section') ??
    legacyConfigurationSection(parameters)
  )
}
