import { localTimestamp } from '../../lib/timestamps'
import type {
  ConfigurationSource,
  MDMConfigurationData,
  SettingOverlapSource,
  GroupSettingOverlaps,
  SingleCopyClash,
  SingleCopyClashSource,
} from './parser'
import type { ProfileDeliveryIssue } from '../mdm-profiles/mdm-profiles-api'

// Pure presentation for the per-device effective configuration frame (frozen
// mock frame EffectiveConfig). Every cell is derived from the value-free
// configuration read; a field the read does not carry is shown as not
// reported, never invented.

export type EffectiveRow = {
  readonly id: string
  readonly origin: 'intent' | 'entry' | 'withheld'
  readonly name: string
  readonly kind: string
  // The Apple declaration type or the profile payload types the read names for
  // an intent; null for a layer entry, whose type the read does not carry.
  readonly appleType: string | null
  readonly source: 'Direct' | 'Cohort' | 'Layer' | 'All devices'
  readonly assignment: string
  readonly assignmentId?: string
  readonly selectorId?: string
  readonly selectorKind?: string
  readonly revision: string
  readonly route: string
  readonly desired: 'present' | 'absent'
  readonly state: 'OK' | 'WARN' | 'FAIL' | null
  readonly note: string | null
  readonly issue?: ProfileDeliveryIssue
  readonly withheld: boolean
  // The settings this source sets that another assigned payload also sets
  // (an intent only: overlaps name intents by their assignment id).
  readonly overlappingSettings: readonly string[]
  // The payload types this profile carries that another assigned profile also
  // carries and the device takes only once.
  readonly clashingPayloads: readonly string[]
}

export const notReported = 'not reported'

function assignmentText(source: ConfigurationSource): string {
  if (source.selectorKind === 'all-devices')
    return `Standing assignment ${source.assignmentId}`
  return `${source.selectorKind === 'group' ? 'Group' : 'Device'} ${source.selectorId}`
}

export function effectiveRows(
  configuration: MDMConfigurationData,
  titles?: ReadonlyMap<string, string>,
): readonly EffectiveRow[] {
  const intents = configuration.intents.map((intent): EffectiveRow => {
    const overlappingSettings = configuration.settingOverlaps
      .filter((overlap) =>
        overlap.sources.some(
          (source) => source.kind === intent.kind && source.id === intent.id,
        ),
      )
      .map((overlap) => settingKey(overlap.setting))
    const clashingPayloads = configuration.singleCopyClashes
      .filter((clash) =>
        clash.sources.some(
          (source) => source.kind === intent.kind && source.id === intent.id,
        ),
      )
      .map((clash) => titles?.get(clash.payloadType) ?? clash.payloadType)
    return {
      overlappingSettings,
      clashingPayloads,
      id: `intent:${intent.kind}:${intent.id}`,
      origin: 'intent',
      name: intent.name ?? intent.identifier,
      kind:
        intent.kind === 'profile' ? 'Profile' : (intent.class ?? 'declaration'),
      appleType:
        intent.type ??
        (intent.payloadTypes.length > 0
          ? intent.payloadTypes.join(', ')
          : null),
      source:
        intent.sourceKind === 'all-devices'
          ? 'All devices'
          : intent.sourceKind === 'direct'
            ? 'Direct'
            : 'Cohort',
      assignment: `${intent.sourceKind === 'direct' ? 'Direct' : 'Cohort'} assignment`,
      assignmentId: intent.id,
      revision: intent.revisionId ?? notReported,
      route: intent.delivery?.desiredRoute ?? 'none',
      desired: intent.desired,
      state: intent.state,
      note: intent.delivery?.transitionState ?? null,
      ...(intent.delivery?.issue === undefined
        ? {}
        : { issue: intent.delivery.issue }),
      withheld: false,
    }
  })
  const entries = configuration.entries.map((entry): EffectiveRow => {
    return {
      id: `entry:${entry.key}`,
      origin: 'entry',
      name: entry.name,
      kind: 'Layer entry',
      appleType: null,
      source:
        entry.sourceKind === 'standing-all-devices' ||
        entry.sourceKind === 'all-devices'
          ? 'All devices'
          : entry.sourceKind === 'layer'
            ? 'Layer'
            : 'Cohort',
      assignment: entry.selectorName ?? assignmentText(entry.source),
      assignmentId: entry.source.assignmentId,
      selectorId: entry.source.selectorId,
      selectorKind: entry.source.selectorKind,
      revision: String(entry.source.revision),
      route: entry.delivery?.desiredRoute ?? 'none',
      desired: entry.desired,
      state: null,
      note: 'observation unavailable',
      ...(entry.delivery?.issue === undefined
        ? {}
        : { issue: entry.delivery.issue }),
      withheld: false,
      overlappingSettings: [],
      clashingPayloads: configuration.singleCopyClashes
        .filter((clash) =>
          clash.sources.some(
            (source) => entryProfileIdentifier(entry.key) === source.identifier,
          ),
        )
        .map((clash) => clash.payloadType),
    }
  })
  const withheld = configuration.withheld.map((item): EffectiveRow => {
    const source = item.candidateSource ?? item.acceptedSource
    return {
      id: `withheld:${item.key}:${item.kind}`,
      origin: 'withheld',
      name: item.key,
      kind: 'Layer entry',
      appleType: null,
      source: source?.selectorKind === 'all-devices' ? 'All devices' : 'Layer',
      assignment:
        source === undefined
          ? notReported
          : (configuration.entries.find(
              (entry) => entry.source.selectorId === source.selectorId,
            )?.selectorName ?? assignmentText(source)),
      ...(source === undefined
        ? {}
        : {
            assignmentId: source.assignmentId,
            selectorId: source.selectorId,
            selectorKind: source.selectorKind,
          }),
      revision: source === undefined ? notReported : String(source.revision),
      route: 'none',
      desired: 'present',
      state: null,
      note: `withheld ${item.kind} since ${localTimestamp(item.withheldSince)}`,
      withheld: true,
      overlappingSettings: [],
      clashingPayloads: [],
    }
  })
  return [...intents, ...entries, ...withheld]
}

// The profile identifier a layer entry delivers, or null when its key is not a
// profile.
function entryProfileIdentifier(key: string): string | null {
  const prefix = 'opaque/profile/'
  if (!key.startsWith(prefix)) return null
  try {
    return decodeURIComponent(key.slice(prefix.length))
  } catch {
    return null
  }
}

export type StateSummary = {
  readonly total: number
  readonly ok: number
  readonly warn: number
  readonly fail: number
  readonly unreported: number
}

// Counts the reported states of the recorded sources (intents and layer
// entries, removal requests included). Withheld changes lost a conflict and
// are not counted; a source with no
// reported state is counted as unreported, never as OK.
export function stateSummary(rows: readonly EffectiveRow[]): StateSummary {
  const sent = rows.filter((row) => !row.withheld)
  const count = (state: 'OK' | 'WARN' | 'FAIL') =>
    sent.filter((row) => row.state === state).length
  return {
    total: sent.length,
    ok: count('OK'),
    warn: count('WARN'),
    fail: count('FAIL'),
    unreported: sent.filter((row) => row.state === null).length,
  }
}

// The key part of a setting name (the Apple type is the part before the
// slash; the key may itself be dotted, as Deferrals.MajorPeriodInDays is).
export function settingKey(setting: string): string {
  const slash = setting.indexOf('/')
  return slash < 0 ? setting : setting.slice(slash + 1)
}

export function sourceLabel(
  source: SettingOverlapSource,
  titles?: ReadonlyMap<string, string>,
): string {
  return `${source.name ?? source.identifier} (${source.kind} ${titles?.get(source.type) ?? source.type} ${source.key})`
}

export type OverlapRow = {
  readonly id: string
  readonly setting: string
  readonly sources: readonly string[]
}

// One row per setting that two or more assigned payloads set, naming every
// payload and the key it writes.
export function overlapRows(
  configuration: MDMConfigurationData,
  titles?: ReadonlyMap<string, string>,
): readonly OverlapRow[] {
  return configuration.settingOverlaps.map(({ setting, sources }) => {
    const type = setting.slice(0, setting.indexOf('/'))
    const title = titles?.get(type)
    return {
      id: setting,
      setting:
        title === undefined ? setting : `${title}: ${settingKey(setting)}`,
      sources: sources.map((source) => sourceLabel(source, titles)),
    }
  })
}

export type AssignmentWarning = {
  readonly enrolmentId: string
  readonly setting: string
  readonly assigned: SettingOverlapSource
  readonly others: readonly SettingOverlapSource[]
}

// The overlaps a just-assigned payload (by kind and identifier) has on each
// target device: one warning per device and setting, naming the payload just
// assigned, the other payloads and the key each writes. A warning never
// undoes or blocks the assignment.
export function assignmentWarnings(
  reads: readonly {
    readonly enrolmentId: string
    readonly configuration: MDMConfigurationData
  }[],
  kind: 'declaration' | 'profile',
  identifier: string,
): readonly AssignmentWarning[] {
  const warnings: AssignmentWarning[] = []
  for (const { enrolmentId, configuration } of reads)
    for (const overlap of configuration.settingOverlaps) {
      const assigned = overlap.sources.find(
        (source) => source.kind === kind && source.identifier === identifier,
      )
      if (assigned === undefined) continue
      const others = overlap.sources.filter((source) => source !== assigned)
      if (others.length === 0) continue
      warnings.push({ enrolmentId, setting: overlap.setting, assigned, others })
    }
  return warnings
}

export function warningText(
  warning: AssignmentWarning,
  titles?: ReadonlyMap<string, string>,
): string {
  const others = warning.others
    .map((source) => sourceLabel(source, titles))
    .join(' and ')
  return `${sourceLabel(warning.assigned, titles)} and ${others} both set ${settingKey(warning.setting)}.`
}

// The warnings for a payload just assigned to groups: one per affected member
// device and setting, naming the payload, the other payload and the key each
// writes. A warning never undoes or blocks the assignment.
export function groupAssignmentWarnings(
  view: GroupSettingOverlaps,
): readonly AssignmentWarning[] {
  const warnings: AssignmentWarning[] = []
  for (const member of view.affected)
    for (const overlap of member.overlaps) {
      const assigned = overlap.sources.find(
        (source) =>
          source.kind === view.payload.kind && source.id === view.payload.id,
      )
      if (assigned === undefined) continue
      const others = overlap.sources.filter((source) => source !== assigned)
      if (others.length === 0) continue
      warnings.push({
        enrolmentId: member.enrolmentId,
        setting: overlap.setting,
        assigned,
        others,
      })
    }
  return warnings
}

// Why one of the profiles will not install, and what to do about it.
export const singleCopyAdvice =
  'An iPhone or iPad takes only one, so only one of these profiles can install. Put both in one profile.'

export function clashSourceName(source: SingleCopyClashSource): string {
  return source.name ?? source.identifier
}

export function clashText(
  clash: SingleCopyClash,
  titles?: ReadonlyMap<string, string>,
): string {
  const names = clash.sources.map(clashSourceName).join(' and ')
  return `${names} each carry the ${titles?.get(clash.payloadType) ?? clash.payloadType} payload. ${singleCopyAdvice}`
}

export type ClashWarning = {
  readonly enrolmentId: string
  readonly clash: SingleCopyClash
}

// The clashes a just-assigned payload takes part in on each target device.
export function assignmentClashes(
  reads: readonly {
    readonly enrolmentId: string
    readonly configuration: MDMConfigurationData
  }[],
  kind: 'declaration' | 'profile',
  identifier: string,
): readonly ClashWarning[] {
  return reads.flatMap(({ enrolmentId, configuration }) =>
    configuration.singleCopyClashes
      .filter((clash) =>
        clash.sources.some(
          (source) => source.kind === kind && source.identifier === identifier,
        ),
      )
      .map((clash) => ({ enrolmentId, clash })),
  )
}

// The clashes of a payload just assigned to groups, per affected member.
export function groupAssignmentClashes(
  view: GroupSettingOverlaps,
): readonly ClashWarning[] {
  return view.affected.flatMap((member) =>
    member.singleCopyClashes.map((clash) => ({
      enrolmentId: member.enrolmentId,
      clash,
    })),
  )
}
