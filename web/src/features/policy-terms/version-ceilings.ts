import { ConsoleAPIError } from '../../lib/console-api-error'

export interface VersionCeiling {
  readonly package: {
    readonly kind: 'formula' | 'cask'
    readonly identity: string
  }
  readonly maximumVersion: string
}

export interface InstalledVersion {
  readonly version: string
  readonly relation: 'within' | 'above' | 'incomparable'
  readonly devices: number
}

export interface HeldPackage extends VersionCeiling {
  readonly scope: {
    readonly kind: 'fleet' | 'group' | 'device'
    readonly id: string | null
    readonly name: string | null
    readonly policyRevision: number
  }
  readonly devices: {
    readonly covered: number
    readonly advertisedSupport: number
    readonly installed: number
    readonly heldBack: number
    readonly unproven: number
    readonly aboveCeiling: number
    readonly installAboveCeiling: number
    readonly installUnproven: number
  }
  readonly installed: readonly InstalledVersion[]
  readonly newestAvailable: {
    readonly state: 'observed' | 'incomparable' | 'unavailable'
    readonly version: string | null
    /** The real version may carry a Homebrew revision that was not reported. */
    readonly revisionOmitted: boolean
    /** At least one available-version report could not be ranked. */
    readonly hasIncomparableReports: boolean
  }
}

export interface VersionCeilingsPage {
  readonly revision: number
  /** The current fleet set, which an activation replaces whole. */
  readonly ceilings: readonly VersionCeiling[]
  readonly items: readonly HeldPackage[]
  readonly truncated: boolean
}

/** One ceiling per line: kind, identity, maximum version. */
export function ceilingLines(ceilings: readonly VersionCeiling[]): string {
  return ceilings
    .map(
      (item) =>
        `${item.package.kind} ${item.package.identity} ${item.maximumVersion}`,
    )
    .join('\n')
}

export type ParsedCeilings =
  | { readonly ok: true; readonly ceilings: readonly VersionCeiling[] }
  | { readonly ok: false; readonly message: string }

/**
 * Reads the editor. Only its shape is checked here: the server owns which
 * versions can be compared and refuses the rest before anything is signed.
 */
export function parseCeilingLines(text: string): ParsedCeilings {
  const ceilings: VersionCeiling[] = []
  const seen = new Set<string>()
  for (const line of text.split('\n').map((value) => value.trim())) {
    if (line === '') continue
    const [kind, identity, maximumVersion, ...rest] = line.split(/\s+/)
    if (
      (kind !== 'formula' && kind !== 'cask') ||
      identity === undefined ||
      maximumVersion === undefined ||
      rest.length > 0
    )
      return {
        ok: false,
        message: `"${line}" is not a kind, a package and a maximum version.`,
      }
    const key = `${kind} ${identity}`
    if (seen.has(key))
      return { ok: false, message: `${key} has more than one ceiling.` }
    seen.add(key)
    ceilings.push({ package: { kind, identity }, maximumVersion })
  }
  return { ok: true, ceilings }
}

/** What an activation changes, one sentence per package. */
export function ceilingChanges(
  current: readonly VersionCeiling[],
  next: readonly VersionCeiling[],
): readonly string[] {
  const byPackage = (values: readonly VersionCeiling[]) =>
    new Map(
      values.map((item) => [
        `${item.package.kind} ${item.package.identity}`,
        item.maximumVersion,
      ]),
    )
  const before = byPackage(current)
  const after = byPackage(next)
  const changes: string[] = []
  for (const [key, maximum] of after) {
    const previous = before.get(key)
    if (previous === undefined)
      changes.push(`${key} will have a maximum version of ${maximum}.`)
    else if (previous !== maximum)
      changes.push(`${key} will move from ${previous} to ${maximum}.`)
  }
  for (const [key, maximum] of before)
    if (!after.has(key))
      changes.push(
        `${key} will no longer have a ceiling of ${maximum} in the fleet baseline. Other policy checks still apply.`,
      )
  return changes
}

export function ceilingScopeText(scope: HeldPackage['scope']): string {
  if (scope.kind === 'fleet') return 'Fleet'
  if (scope.kind === 'group') return `Group ${scope.name ?? scope.id ?? ''}`
  return `Device ${scope.id ?? ''}`
}

export function heldStateText(devices: HeldPackage['devices']): string {
  const parts = [
    devices.heldBack > 0
      ? `${devices.heldBack} reporting an update above the ceiling`
      : '',
    devices.aboveCeiling > 0
      ? `${devices.aboveCeiling} already above the ceiling`
      : '',
    devices.unproven > 0
      ? `${devices.unproven} with no proven newest version`
      : '',
    devices.installAboveCeiling > 0
      ? `${devices.installAboveCeiling} with a catalogue install above the ceiling`
      : '',
    devices.installUnproven > 0
      ? `${devices.installUnproven} with an unproven catalogue install version`
      : '',
  ].filter(Boolean)
  return parts.length === 0
    ? 'No above-ceiling update reported'
    : parts.join(', ')
}

export function installedSpreadText(item: HeldPackage): string {
  if (item.installed.length === 0)
    return item.devices.installed > 0
      ? 'No reliable installed versions'
      : 'No installed versions reported'
  return item.installed
    .map((entry) => {
      const note =
        entry.relation === 'above'
          ? ', above'
          : entry.relation === 'incomparable'
            ? ', not comparable'
            : ''
      return `${entry.version} (${entry.devices}${note})`
    })
    .join(', ')
}

export function newestAvailableText(item: HeldPackage): string {
  const { state, version, revisionOmitted, hasIncomparableReports } =
    item.newestAvailable
  if (state === 'observed' && version !== null) {
    const reported = revisionOmitted
      ? `${version} (Homebrew revision not reported)`
      : version
    return hasIncomparableReports
      ? `Highest comparable: ${reported}; other reports could not be compared.`
      : reported
  }
  return state === 'incomparable' ? 'Not comparable' : 'Not reported'
}

export function parseVersionCeilings(value: unknown): VersionCeilingsPage {
  if (
    !record(value) ||
    !count(value.revision) ||
    !Array.isArray(value.ceilings) ||
    !Array.isArray(value.items) ||
    typeof value.truncated !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    revision: value.revision,
    ceilings: value.ceilings.map(parseCeiling),
    items: value.items.map(parseHeldPackage),
    truncated: value.truncated,
  }
}

function parseCeiling(value: unknown): VersionCeiling {
  if (
    !record(value) ||
    !record(value.package) ||
    (value.package.kind !== 'formula' && value.package.kind !== 'cask') ||
    typeof value.package.identity !== 'string' ||
    typeof value.maximumVersion !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    package: { kind: value.package.kind, identity: value.package.identity },
    maximumVersion: value.maximumVersion,
  }
}

function parseHeldPackage(value: unknown): HeldPackage {
  const ceiling = parseCeiling(value)
  if (!record(value)) throw ConsoleAPIError.invalidResponse()
  const { scope, devices, installed, newestAvailable: newest } = value
  if (
    !record(scope) ||
    !['fleet', 'group', 'device'].includes(String(scope.kind)) ||
    !nullableString(scope.id) ||
    !nullableString(scope.name) ||
    !count(scope.policyRevision) ||
    !record(devices) ||
    ![
      devices.covered,
      devices.advertisedSupport,
      devices.installed,
      devices.heldBack,
      devices.unproven,
      devices.aboveCeiling,
      devices.installAboveCeiling,
      devices.installUnproven,
    ].every(count) ||
    !Array.isArray(installed) ||
    !installed.every(
      (entry) =>
        record(entry) &&
        typeof entry.version === 'string' &&
        ['within', 'above', 'incomparable'].includes(String(entry.relation)) &&
        count(entry.devices),
    ) ||
    !record(newest) ||
    typeof newest.state !== 'string' ||
    !['observed', 'incomparable', 'unavailable'].includes(newest.state) ||
    (newest.state === 'observed') !== (typeof newest.version === 'string') ||
    !nullableString(newest.version) ||
    typeof newest.revisionOmitted !== 'boolean' ||
    (newest.revisionOmitted && newest.state !== 'observed') ||
    typeof newest.hasIncomparableReports !== 'boolean' ||
    (newest.state === 'incomparable' && !newest.hasIncomparableReports) ||
    (newest.state === 'unavailable' && newest.hasIncomparableReports)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...ceiling,
    scope: scope as unknown as HeldPackage['scope'],
    devices: devices as unknown as HeldPackage['devices'],
    installed: installed as unknown as readonly InstalledVersion[],
    newestAvailable: newest as unknown as HeldPackage['newestAvailable'],
  }
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}
function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
