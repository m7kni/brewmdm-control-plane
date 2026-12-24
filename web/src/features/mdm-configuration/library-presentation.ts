import type { StatusWordStatus } from '@m7kni/ui'
import type {
  MDMDeclaration,
  MDMDeclarationReason,
  MDMDeclarationReported,
  MDMDeclarations,
} from '../mdm-declarations/mdm-declarations-api'
import type { LibraryItem, LibraryWord } from './builder-client'
import { credentialAssetKinds } from './credential-asset-forms'

// Pure presentation for the configuration library (frozen mock frames Main,
// LibraryDark, LibraryStates, ConfigDetail). Every figure is derived from the
// library read; nothing here invents a value the server did not send.

export type KindFilter =
  'All' | 'Declarations' | 'Profiles' | 'Activations' | 'Assets'
export const kindFilters: readonly KindFilter[] = [
  'All',
  'Declarations',
  'Profiles',
  'Activations',
  'Assets',
]

const statusOf: Readonly<Record<LibraryWord, StatusWordStatus>> = {
  OK: 'ok',
  WARN: 'warn',
  FAIL: 'fail',
  INFO: 'info',
  RETIRED: 'retired',
}
export function statusWord(word: LibraryWord): StatusWordStatus {
  return statusOf[word]
}

export function shortType(type: string): string {
  const withoutVendor = type.startsWith('com.apple.')
    ? type.slice('com.apple.'.length)
    : type
  return withoutVendor.startsWith('configuration.')
    ? withoutVendor.slice('configuration.'.length)
    : withoutVendor
}

export function kindText(item: LibraryItem): {
  readonly main: string
  readonly sub: string | null
} {
  if (item.kind === 'profile')
    return {
      main: 'Profile',
      sub: item.payloadTypes.map(shortType).join(', ') || null,
    }
  return { main: shortType(item.type ?? item.class), sub: null }
}

export function displayName(item: LibraryItem): string {
  return item.name ?? item.identifier
}

export function revisionText(revisionId: string): string {
  return `rv ${revisionId.slice(0, 8)}`
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`
}

export function targetsText(item: LibraryItem): string {
  return plural(item.targets.total, 'assigned target', 'assigned targets')
}

function hasLayerAssignments(item: LibraryItem): boolean {
  const layer = item.layerAssignments
  return (
    (item.standingPlatforms?.length ?? 0) > 0 ||
    (layer !== null && (layer.groups > 0 || layer.devices > 0))
  )
}

// The server counts layer assignments, not distinct groups or devices.
export function assignedText(item: LibraryItem): string {
  const layer = item.layerAssignments
  const parts: string[] = []
  if (layer !== null && layer.groups > 0)
    parts.push(
      plural(layer.groups, 'group layer assignment', 'group layer assignments'),
    )
  if (layer !== null && layer.devices > 0)
    parts.push(
      plural(
        layer.devices,
        'device layer assignment',
        'device layer assignments',
      ),
    )
  if ((item.standingPlatforms?.length ?? 0) > 0)
    parts.push('All devices (standing)')
  if (item.targets.total > 0) parts.push(targetsText(item))
  return parts.length === 0 ? 'Not assigned' : parts.join(', ')
}

// The item a detail route names; a path built by detailPath resolves to its item.
export function findLibraryItem(
  items: readonly LibraryItem[],
  family: string | undefined,
  configurationId: string | undefined,
): LibraryItem | undefined {
  return items.find(
    (candidate) =>
      candidate.kind === family && candidate.id === configurationId,
  )
}

// True when any target needs a person to look; an empty list shows no heading.
export function needsAttention(item: LibraryItem): boolean {
  const { fail, warn, withdrawing } = item.targets
  return fail > 0 || warn > 0 || withdrawing > 0
}

export function deploymentText(item: LibraryItem): string {
  const { targets } = item
  return `${targets.ok} deployed, ${targets.warn + targets.withdrawing} pending, ${targets.fail} failed${
    targets.unactivated > 0
      ? `, ${targets.unactivated} with no activation listing it`
      : ''
  }`
}

// The note beside the status word: how many targets carry the worst state.
export function stateNote(item: LibraryItem): string | undefined {
  const { targets } = item
  switch (item.worst) {
    case 'FAIL':
      return `${targets.fail} of ${targets.total}`
    case 'WARN':
      if (
        targets.warn === 0 &&
        targets.withdrawing === 0 &&
        targets.unactivated > 0
      )
        return `${targets.unactivated} of ${targets.total}: no activation`
      if (targets.warn === 0 && targets.withdrawing > 0)
        return `${targets.withdrawing} withdrawal pending`
      return targets.withdrawing > 0
        ? `${targets.warn} of ${targets.total}, ${targets.withdrawing} withdrawal pending`
        : `${targets.warn} of ${targets.total}`
    case 'OK':
      return `${targets.ok} of ${targets.total}`
    case 'INFO':
      return hasLayerAssignments(item)
        ? 'no current targets'
        : 'not yet assigned'
    case 'RETIRED':
      return undefined
  }
}

export function matchesKind(item: LibraryItem, filter: KindFilter): boolean {
  switch (filter) {
    case 'All':
      return true
    case 'Declarations':
      return item.kind === 'declaration'
    case 'Profiles':
      return item.kind === 'profile'
    case 'Activations':
      return item.kind === 'declaration' && item.class === 'activation'
    case 'Assets':
      return item.kind === 'declaration' && item.class === 'asset'
  }
}

export function matchesSearch(item: LibraryItem, query: string): boolean {
  const needle = query.trim().toLowerCase()
  if (needle === '') return true
  return [
    item.identifier,
    item.name ?? '',
    item.type ?? '',
    ...item.payloadTypes,
  ]
    .join('\n')
    .toLowerCase()
    .includes(needle)
}

export interface LibraryStats {
  readonly configurations: number
  readonly declarations: number
  readonly profiles: number
  readonly pending: number
  readonly withdrawing: number
  readonly failing: number
}
export function libraryStats(items: readonly LibraryItem[]): LibraryStats {
  let declarations = 0
  let pending = 0
  let withdrawing = 0
  let failing = 0
  for (const item of items) {
    if (item.kind === 'declaration') declarations += 1
    pending += item.targets.warn + item.targets.withdrawing
    withdrawing += item.targets.withdrawing
    failing += item.targets.fail
  }
  return {
    configurations: items.length,
    declarations,
    profiles: items.length - declarations,
    pending,
    withdrawing,
    failing,
  }
}

export function statCells(stats: LibraryStats) {
  return [
    {
      label: 'Configurations',
      value: String(stats.configurations),
      note: `${plural(stats.declarations, 'declaration', 'declarations')}, ${plural(stats.profiles, 'profile', 'profiles')}`,
    },
    {
      label: 'Pending',
      value: String(stats.pending),
      note: `${stats.withdrawing} withdrawal pending`,
    },
    {
      label: 'Failing',
      value: String(stats.failing),
      note: `invalid on ${plural(stats.failing, 'device', 'devices')}`,
    },
  ]
}

export function detailPath(item: Pick<LibraryItem, 'kind' | 'id'>): string {
  return `/library/configuration/${item.kind}/${item.id}`
}

// "2026-10-18 05:12Z" for a UTC RFC 3339 value, as the detail facts show it.
export function utcMinute(value: string): string {
  const match =
    /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::\d{2}(?:\.\d+)?)?Z$/u.exec(value)
  return match === null ? value : `${match[1]} ${match[2]}Z`
}

const softwareUpdateSettingsType =
  'com.apple.configuration.softwareupdate.settings'

// The document read admits only these operator declaration types
// (internal/mdm/declarative/document.go documentAdmission); anything else
// would be refused, so no Edit entry is offered for it. A cohort-owned
// assignment and a payload with a masked member are refused too, which the
// library cannot see; the edit page names that refusal when the read returns
// it.
export const editableDeclarationTypes: ReadonlySet<string> = new Set([
  'com.apple.configuration.intelligence.settings',
  'com.apple.configuration.external-intelligence.settings',
  'com.apple.configuration.siri.settings',
  'com.apple.configuration.keyboard.settings',
  'com.apple.configuration.safari.settings',
  'com.apple.configuration.safari.bookmarks',
  'com.apple.configuration.safari.extensions.settings',
  'com.apple.configuration.screensharing.connection',
  'com.apple.configuration.screensharing.connection.group',
  'com.apple.configuration.screensharing.host.settings',
  'com.apple.configuration.content-cache.settings',
  'com.apple.configuration.migration-assistant.settings',
  'com.apple.configuration.math.settings',
  'com.apple.configuration.accessibility.settings',
  'com.apple.configuration.package',
  softwareUpdateSettingsType,
])
export const editableManagementTypes: ReadonlySet<string> = new Set([
  'com.apple.management.properties',
  'com.apple.management.organization-info',
])

const editableAssetTypes: ReadonlySet<string> = new Set([
  'com.apple.asset.data',
  'com.apple.asset.credential.certificate',
  ...Object.keys(credentialAssetKinds),
])

export function canEdit(item: LibraryItem): boolean {
  if (item.kind !== 'declaration' || item.type === null) return false
  if (item.class === 'asset') return editableAssetTypes.has(item.type)
  if (item.class === 'management') return editableManagementTypes.has(item.type)
  return (
    item.class === 'configuration' && editableDeclarationTypes.has(item.type)
  )
}

// Only reopenable, typed declaration payloads are copied. Open documents can
// contain user-defined fields and credential assets use a separate form.
export function canDuplicateDeclaration(item: LibraryItem): boolean {
  return (
    item.class === 'configuration' &&
    item.type !== 'com.apple.configuration.package' &&
    item.type !== softwareUpdateSettingsType &&
    canEdit(item)
  )
}

// Apple's StandardConfigurations names configurations only: an asset or a
// management declaration is never activated.
export function activatable(item: LibraryItem): boolean {
  return item.kind === 'declaration' && item.class === 'configuration'
}

// Cohort source kind: the server files software update declarations as
// update policies (internal/mdm/cohort/choices.go).
export function cohortKind(
  family: 'declaration' | 'profile',
  type: string,
): 'declaration' | 'profile' | 'update-policy' {
  if (family === 'profile') return 'profile'
  return type.startsWith('com.apple.configuration.softwareupdate.')
    ? 'update-policy'
    : 'declaration'
}

// One declaration save accepts at most this many enrolment ids
// (internal/httpapi/mdm_declaration_routes.go, decodeMDMDeclarationIDs).
export const maximumDirectTargets = 64

export function directTargetsRefusal(count: number): string | null {
  return count > maximumDirectTargets
    ? `At most ${maximumDirectTargets} devices can be targeted individually in one save. Use a group for more.`
    : null
}

// The device list loads a bounded number of pages; this line says it stopped.
export const devicesTruncatedNote =
  'More devices exist than this list loads. Target them through a group.'

// The server lists the first 100 declarations, and the first 100 assignments of
// each, and marks either cut as partial (internal/httpapi/mdm_declarations_read_routes.go).
export const maximumListedTargets = 100
export const targetsTruncatedNote = `Only the first ${maximumListedTargets} targets are listed.`
export const targetsNotListedNote = `The server lists the first ${maximumListedTargets} configurations only and this one is beyond them, so its targets cannot be listed here. The count above is correct.`

export type DeclarationTargetsNotice = 'none' | 'truncated' | 'not-listed'

export function declarationTargetsView(
  declarations: MDMDeclarations,
  id: string,
): {
  readonly rows: MDMDeclaration['assignments']
  readonly notice: DeclarationTargetsNotice
  readonly revisionId: string | null
} {
  const listed = declarations.items.find((candidate) => candidate.id === id)
  if (listed === undefined)
    return {
      rows: [],
      notice: declarations.status === 'partial' ? 'not-listed' : 'none',
      revisionId: null,
    }
  return {
    rows: listed.assignments,
    notice: listed.assignmentsStatus === 'partial' ? 'truncated' : 'none',
    revisionId: listed.revisionId,
  }
}

// What a device's own status report says about one declaration: the word that
// leads the cell, and the plain sentence beside it. The device's active and valid
// words are shown as reported, never rewritten.
export function reportedDeclaration(reported: MDMDeclarationReported | null): {
  readonly status: StatusWordStatus
  readonly text: string
  // When the device made the report this state comes from.
  readonly observedAt: string | null
} | null {
  if (reported === null) return null
  const { observedAt, revisionId } = reported
  const revision =
    revisionId === null ? 'revision unknown' : `revision ${revisionId}`
  const device = `${reported.active === null ? 'active not reported' : reported.active ? 'active' : 'inactive'}, ${reported.valid ?? 'validity not reported'}; ${revision}`
  switch (reported.state) {
    case 'matched':
      return { status: 'ok', text: device, observedAt }
    case 'invalid':
      return { status: 'fail', text: device, observedAt }
    case 'inactive':
      return { status: 'warn', text: device, observedAt }
    case 'stale-token':
      return {
        status: 'warn',
        text: `${device}; the report does not match the current revision`,
        observedAt,
      }
    case 'pending':
      return { status: 'warn', text: device, observedAt }
  }
}

// A device-reported detail value as one line: text as it is, anything else as
// compact JSON.
function detailValueText(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value)
}

// The details dictionary of one reason as "key: value" pairs, the human text
// first. Empty when the device sent none.
export function reasonDetailsText(
  details: MDMDeclarationReason['details'],
): string {
  if (details === null) return ''
  return Object.entries(details)
    .sort(([left], [right]) =>
      left === 'text' ? -1 : right === 'text' ? 1 : 0,
    )
    .map(([key, value]) => `${key}: ${detailValueText(value)}`)
    .join('; ')
}

export function reasonsText(
  reasons: MDMDeclarationReported['reasons'],
): string {
  return reasons
    .map((reason) => {
      const head =
        reason.description === ''
          ? reason.code
          : `${reason.code}: ${reason.description}`
      const details = reasonDetailsText(reason.details)
      return details === '' ? head : `${head} [${details}]`
    })
    .join('; ')
}
