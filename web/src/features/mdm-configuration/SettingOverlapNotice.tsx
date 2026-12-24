import { useContext, useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { CapabilityContext } from '../../auth/CapabilityContext'
import { Button, StatusWord } from '../../components'
import {
  deviceRecordHref,
  effectiveConfigurationAnchor,
} from '../device-record/device-record-addressing'
import { mdmEnrolmentName } from '../fleet/all-devices-model'
import { ownerApi } from '../fleet/device-detail-shared'
import { allMacOSDevices } from '../mdm-cohorts/cohort-api'
import {
  assignmentClashes,
  assignmentWarnings,
  clashText,
  groupAssignmentClashes,
  groupAssignmentWarnings,
  warningText,
  type AssignmentWarning,
  type ClashWarning,
} from './effective-configuration'
import type { MDMGroupSettingOverlapsQuery } from '../../admin-api'
import type { GroupSettingOverlaps, MDMConfigurationData } from './parser'
import { useOverlapPayloadTitles } from './use-overlap-payload-titles'

// At most this many target devices are read for a warning after one
// assignment; the device's own effective configuration lists the rest.
export const maximumWarningReads = 25

type Reader = (enrolmentId: string) => Promise<MDMConfigurationData>

// Reads each target device's configuration after an assignment and returns
// the overlaps the assigned payload has there. A device whose read fails is
// skipped: the assignment already happened and the warning is advisory.
export async function loadAssignmentWarnings(
  read: Reader,
  enrolmentIds: readonly string[],
  kind: 'declaration' | 'profile',
  identifier: string,
): Promise<readonly AssignmentWarning[]> {
  return (await readAssignmentOverlaps(read, enrolmentIds, kind, identifier))
    .warnings
}

export type OverlapReadState = {
  readonly warnings: readonly AssignmentWarning[]
  readonly clashes: readonly ClashWarning[]
  // True while any target device still has a layer evaluation queued or
  // running: an upload is applied by that evaluation, so the overlap read may
  // not list the new payload yet.
  readonly pending: boolean
}

export async function readAssignmentOverlaps(
  read: Reader,
  enrolmentIds: readonly string[],
  kind: 'declaration' | 'profile',
  identifier: string,
): Promise<OverlapReadState> {
  const reads = await Promise.all(
    enrolmentIds.slice(0, maximumWarningReads).map(async (enrolmentId) => {
      try {
        return { enrolmentId, configuration: await read(enrolmentId) }
      } catch {
        return null
      }
    }),
  )
  const readable = reads.filter((value) => value !== null)
  return {
    warnings: assignmentWarnings(readable, kind, identifier),
    clashes: assignmentClashes(readable, kind, identifier),
    pending: readable.some((value) => value.configuration.pending),
  }
}

// Re-reads the target devices until no evaluation is pending, or the bound is
// spent, reporting every state it reads. A read that throws ends the watch
// with the last state; the warning is advisory.
export const overlapPollIntervalMs = 3000
export const overlapPollMaximumMs = 60000
export async function watchAssignmentWarnings({
  read,
  enrolmentIds,
  kind,
  identifier,
  onState,
  active,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  intervalMs = overlapPollIntervalMs,
  maximumMs = overlapPollMaximumMs,
}: {
  readonly read: Reader
  readonly enrolmentIds: readonly string[]
  readonly kind: 'declaration' | 'profile'
  readonly identifier: string
  readonly onState: (state: OverlapReadState, finished: boolean) => void
  readonly active: () => boolean
  readonly sleep?: (ms: number) => Promise<void>
  readonly intervalMs?: number
  readonly maximumMs?: number
}): Promise<void> {
  for (let waited = 0; ; waited += intervalMs) {
    const state = await readAssignmentOverlaps(
      read,
      enrolmentIds,
      kind,
      identifier,
    )
    if (!active()) return
    const finished = !state.pending || waited + intervalMs > maximumMs
    onState(state, finished)
    if (finished) return
    await sleep(intervalMs)
    if (!active()) return
  }
}

// A warning shown where a declaration or profile was just assigned, when it
// sets a setting another payload assigned to the same device also sets. It
// names both payloads and the key; it never refuses or undoes anything.
export function SettingOverlapNotice({
  kind,
  identifier,
  enrolmentIds,
}: {
  readonly kind: 'declaration' | 'profile'
  readonly identifier: string
  readonly enrolmentIds: readonly string[]
}) {
  // The read needs fleet.read; without it (or outside a signed-in shell) no
  // warning is looked up and the assignment flow is unchanged.
  const capabilities = useContext(CapabilityContext)
  const readable = capabilities?.hasCapability('fleet.read') ?? false
  const targets = enrolmentIds.join(',')
  const [warnings, setWarnings] = useState<readonly AssignmentWarning[]>([])
  const [clashes, setClashes] = useState<readonly ClashWarning[]>([])
  const [evaluation, setEvaluation] = useState<
    'settled' | 'checking' | 'unfinished'
  >('settled')
  useEffect(() => {
    if (!readable || identifier === '' || targets === '') return
    let active = true
    void watchAssignmentWarnings({
      read: (id) => ownerApi.getMDMConfiguration(id),
      enrolmentIds: targets.split(','),
      kind,
      identifier,
      active: () => active,
      onState: (state, finished) => {
        setWarnings(state.warnings)
        setClashes(state.clashes)
        setEvaluation(
          !state.pending ? 'settled' : finished ? 'unfinished' : 'checking',
        )
      },
    })
    return () => {
      active = false
    }
  }, [readable, kind, identifier, targets])
  return (
    <SettingOverlapWarnings
      warnings={warnings}
      clashes={clashes}
      evaluation={evaluation}
    />
  )
}

export function SettingOverlapWarnings({
  warnings,
  clashes = [],
  evaluation = 'settled',
}: {
  readonly warnings: readonly AssignmentWarning[]
  readonly clashes?: readonly ClashWarning[]
  readonly evaluation?: 'settled' | 'checking' | 'unfinished'
}) {
  const shownClashes = clashes.slice(0, maximumWarningReads)
  const names = useWarningEnrolmentNames([...shownClashes, ...warnings])
  const titles = useOverlapPayloadTitles(
    warnings.length > 0 || clashes.length > 0,
  )
  if (warnings.length === 0 && clashes.length === 0 && evaluation === 'settled')
    return null
  return (
    <div role="status" aria-label="Overlapping settings" className="text-sm">
      <ClashList clashes={shownClashes} names={names} titles={titles} />
      {warnings.length === 0 ? null : (
        <p className="m-0">
          <StatusWord status="warn" /> The assignment was made, but another
          assigned declaration or profile sets the same setting. Apple&apos;s
          rules for that setting decide the value on the device.
        </p>
      )}
      {evaluation === 'settled' ? null : (
        <p className="m-0" data-evaluation={evaluation}>
          {evaluation === 'checking'
            ? 'The assignment is still being evaluated; this list updates when that finishes.'
            : "The assignment is still being evaluated, so overlaps may not be listed yet. Check the device's effective configuration later."}
        </p>
      )}
      <OverlapList warnings={warnings} names={names} titles={titles} />
    </div>
  )
}

export type GroupOverlapState =
  | { readonly kind: 'checking' }
  | { readonly kind: 'failed' }
  | {
      readonly kind: 'read'
      readonly view: GroupSettingOverlaps
      // True once nothing is pending, or the wait is spent.
      readonly finished: boolean
    }

// The wait between two reads doubles up to this, so a group whose work stays
// held back or blocked is not read at the first interval until the wait is spent.
export const groupOverlapPollCeilingMs = 30000

// Reads the group overlaps until nothing is pending, or the bound is spent,
// reporting every state it reads. A failed read is reported as failed, never as
// "no overlaps".
export async function watchGroupOverlaps({
  read,
  query,
  onState,
  active,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  intervalMs = overlapPollIntervalMs,
  maximumMs = overlapPollMaximumMs,
}: {
  readonly read: (
    query: MDMGroupSettingOverlapsQuery,
  ) => Promise<GroupSettingOverlaps>
  readonly query: MDMGroupSettingOverlapsQuery
  readonly onState: (state: GroupOverlapState) => void
  readonly active: () => boolean
  readonly sleep?: (ms: number) => Promise<void>
  readonly intervalMs?: number
  readonly maximumMs?: number
}): Promise<void> {
  let wait = intervalMs
  for (let waited = 0; ;) {
    let view: GroupSettingOverlaps
    try {
      view = await read(query)
    } catch {
      if (active()) onState({ kind: 'failed' })
      return
    }
    if (!active()) return
    const finished = !view.pending || waited + wait > maximumMs
    onState({ kind: 'read', view, finished })
    if (finished) return
    await sleep(wait)
    if (!active()) return
    waited += wait
    wait = Math.min(wait * 2, groupOverlapPollCeilingMs)
  }
}

// A warning shown where a payload was just assigned to groups: the members
// whose assigned payloads already set a setting it sets, naming both payloads
// and the key. It is computed on the server from what each member already
// has, so it does not wait for the members' own evaluation; it says so when
// work for them is still queued, held back or blocked. It never refuses or
// undoes anything.
export function GroupSettingOverlapNotice({
  query,
  standingFleet = false,
}: {
  readonly query: MDMGroupSettingOverlapsQuery
  readonly standingFleet?: boolean
}) {
  const capabilities = useContext(CapabilityContext)
  if (capabilities === null) return null
  // The read discloses group membership, so it needs both reads; a standing
  // group assignment is an operations.read object.
  const readable =
    capabilities.hasCapability('fleet.read') &&
    capabilities.hasCapability('device-groups.read') &&
    (!('layerAssignmentId' in query) ||
      capabilities.hasCapability('operations.read'))
  if (!readable)
    return (
      <OverlapStatus>
        Overlapping settings were not checked: your role does not include{' '}
        {standingFleet
          ? 'reading the standing assignment and its targets.'
          : "reading the group's devices."}
      </OverlapStatus>
    )
  // A different assignment starts a new read from the "checking" state.
  return (
    <GroupOverlapReader
      key={JSON.stringify(query)}
      query={query}
      standingFleet={standingFleet}
    />
  )
}

function GroupOverlapReader({
  query,
  standingFleet,
}: {
  readonly query: MDMGroupSettingOverlapsQuery
  readonly standingFleet: boolean
}) {
  const [state, setState] = useState<GroupOverlapState>({ kind: 'checking' })
  const [refresh, setRefresh] = useState(0)
  // The caller builds the query inline; the effect follows its content.
  const key = JSON.stringify(query)
  useEffect(() => {
    let active = true
    void watchGroupOverlaps({
      read: (value) => ownerApi.getMDMGroupSettingOverlaps(value),
      query: JSON.parse(key) as MDMGroupSettingOverlapsQuery,
      active: () => active,
      onState: setState,
    })
    return () => {
      active = false
    }
  }, [key, refresh])
  return (
    <>
      <GroupSettingOverlapWarnings
        state={state}
        standingFleet={standingFleet}
      />
      {standingFleet ? (
        <Button
          variant="secondary"
          disabled={state.kind === 'checking'}
          onClick={() => {
            setState({ kind: 'checking' })
            setRefresh((value) => value + 1)
          }}
        >
          Refresh overlap evidence
        </Button>
      ) : null}
    </>
  )
}

// What a cohort publish just assigned to groups.
export type PublishedOverlapTarget = {
  readonly payloadKind: 'declaration' | 'profile'
  readonly sourceId: string
  readonly include: readonly string[]
  readonly exclude: readonly string[]
  // Whether the workload also includes or excludes single devices.
  readonly exceptions: boolean
}

export type PublishedOverlapWorkload = PublishedOverlapTarget & {
  readonly id: string
  readonly name: string
}

// The notice for one published workload's groups, or why there is none to read.
export function PublishedGroupOverlap({
  target,
  read = true,
}: {
  readonly target: PublishedOverlapTarget
  readonly read?: boolean
}) {
  if (target.include.includes(allMacOSDevices)) {
    return (
      <OverlapStatus>
        The group overlap read does not cover All devices. Each device&apos;s
        effective configuration lists its overlaps.
      </OverlapStatus>
    )
  }
  return (
    <>
      {target.include.length === 0 ? (
        <OverlapStatus>
          Overlapping settings were not checked: no group is included, so the
          assignment reaches every eligible device. Each device&apos;s effective
          configuration lists its overlaps.
        </OverlapStatus>
      ) : read ? (
        <GroupSettingOverlapNotice
          query={{
            kind: target.payloadKind,
            sourceId: target.sourceId,
            include: target.include,
            exclude: target.exclude,
          }}
        />
      ) : (
        <OverlapStatus>
          Overlapping settings were not checked: this publication has more
          workloads than are checked at once. Each device&apos;s effective
          configuration lists its overlaps.
        </OverlapStatus>
      )}
      {target.exceptions && target.include.length > 0 ? (
        <p className="m-0 text-sm">
          Per-device exceptions are not checked here.
        </p>
      ) : null}
    </>
  )
}

// At most this many workloads of one publication are read for a warning; the
// rest are named as not checked.
export const maximumPublishedOverlapReads = 5

export function PublishedOverlapNotices({
  workloads,
}: {
  readonly workloads: readonly PublishedOverlapWorkload[]
}) {
  const grouped = workloads.filter(
    (workload) =>
      workload.include.length > 0 &&
      !workload.include.includes(allMacOSDevices),
  )
  const read = new Set(
    grouped.slice(0, maximumPublishedOverlapReads).map((item) => item.id),
  )
  return (
    <>
      {workloads.map((workload) => (
        <div key={workload.id}>
          <h3>{workload.name}</h3>
          <PublishedGroupOverlap
            target={workload}
            read={read.has(workload.id)}
          />
        </div>
      ))}
    </>
  )
}

function LayerIdentityOverlapList({
  view,
  names,
}: {
  readonly view: GroupSettingOverlaps
  readonly names: OverlapLabels
}) {
  const rows = view.layerIdentityOverlaps ?? []
  if (rows.length === 0) return null
  return (
    <>
      <p>
        These assignments competed for the same configuration key. This is
        evaluation evidence, not a device receipt.
      </p>
      <ul>
        {rows.map((row) => (
          <li key={`${row.enrolmentId}:${row.key}:${row.otherAssignmentId}`}>
            <OverlapDeviceLink enrolmentId={row.enrolmentId} names={names} />{' '}
            {row.key}:{' '}
            {row.otherSelector === 'all-devices'
              ? 'standing all devices'
              : row.otherSelector}{' '}
            assignment {row.otherAssignmentId}, revision {row.otherRevision}.
            This assignment: {row.outcome}.
          </li>
        ))}
      </ul>
    </>
  )
}

// A cohort publish of a declaration that an all-devices assignment of the same
// declaration also reaches: the device holds two sources of it.
function FleetClaimList({
  view,
  names,
}: {
  readonly view: GroupSettingOverlaps
  readonly names: OverlapLabels
}) {
  const rows = view.fleetClaims ?? []
  if (rows.length === 0) return null
  return (
    <>
      <p>
        An all-devices assignment of this declaration also reaches these
        devices, so each has two sources of it. This is evaluation evidence, not
        a device receipt.
      </p>
      <ul>
        {rows.map((row) => (
          <li key={`${row.enrolmentId}:${row.assignmentId}`}>
            <OverlapDeviceLink enrolmentId={row.enrolmentId} names={names} />{' '}
            {row.key}: standing all devices assignment {row.assignmentId},
            revision {row.revision}.
          </li>
        ))}
      </ul>
    </>
  )
}

function overlappingMembers(view: GroupSettingOverlaps): number {
  return view.affected.filter((member) => member.overlaps.length > 0).length
}

type OverlapLabels = ReadonlyMap<string, string> | undefined

function useWarningEnrolmentNames(
  rows: readonly { readonly enrolmentId: string }[],
) {
  const capabilities = useContext(CapabilityContext)
  const identity = capabilities?.sessionIdentity
  const ids = capabilities?.hasCapability('fleet.read')
    ? [...new Set(rows.map(({ enrolmentId }) => enrolmentId))]
        .slice(0, maximumWarningReads)
        .sort()
        .join(',')
    : ''
  const [read, setRead] = useState<{
    readonly identity: typeof identity
    readonly ids: string
    readonly names: ReadonlyMap<string, string>
  }>()
  useEffect(() => {
    if (ids === '') return
    const controller = new AbortController()
    // The enrolment record checks current device scope. The overlap read on
    // its own grants no access to the label.
    void Promise.all(
      ids.split(',').map(async (id) => {
        try {
          const { enrolment } = await ownerApi.getMDMEnrolment(id, {
            signal: controller.signal,
          })
          if (enrolment.enrolmentId !== id) return null
          return [id, mdmEnrolmentName(enrolment, id)] as const
        } catch {
          return null
        }
      }),
    ).then((entries) => {
      if (!controller.signal.aborted)
        setRead({
          identity,
          ids,
          names: new Map(entries.filter((entry) => entry !== null)),
        })
    })
    return () => controller.abort()
  }, [identity, ids])
  return read?.identity === identity && read?.ids === ids
    ? read.names
    : undefined
}

function OverlapDeviceLink({
  enrolmentId,
  names,
}: {
  readonly enrolmentId: string
  readonly names: OverlapLabels
}) {
  return (
    <Link
      to={`${deviceRecordHref('enrolment', enrolmentId, 'configuration')}#${effectiveConfigurationAnchor}`}
    >
      {names?.get(enrolmentId) ?? enrolmentId}
    </Link>
  )
}

function OverlapList({
  warnings,
  names,
  titles,
}: {
  readonly warnings: readonly AssignmentWarning[]
  readonly names: OverlapLabels
  readonly titles: OverlapLabels
}) {
  return warnings.length === 0 ? null : (
    <ul className="m-0">
      {warnings.map((warning) => (
        <li key={`${warning.enrolmentId}:${warning.setting}`}>
          <OverlapDeviceLink enrolmentId={warning.enrolmentId} names={names} />:{' '}
          {warningText(warning, titles)}
        </li>
      ))}
    </ul>
  )
}

// Payloads the device takes only once: named apart from setting overlaps,
// because nothing combines them.
function ClashList({
  clashes,
  names,
  titles,
}: {
  readonly clashes: readonly ClashWarning[]
  readonly names: OverlapLabels
  readonly titles: OverlapLabels
}) {
  return clashes.map(({ enrolmentId, clash }) => (
    <p className="m-0" key={`${enrolmentId}:${clash.payloadType}`}>
      <StatusWord status="warn" />{' '}
      <OverlapDeviceLink enrolmentId={enrolmentId} names={names} />:{' '}
      {clashText(clash, titles)}
    </p>
  ))
}

function OverlapStatus({ children }: { readonly children: ReactNode }) {
  return (
    <p role="status" aria-label="Overlapping settings" className="m-0 text-sm">
      {children}
    </p>
  )
}

export function GroupSettingOverlapWarnings({
  state,
  standingFleet = false,
}: {
  readonly state: GroupOverlapState
  readonly standingFleet?: boolean
}) {
  const group = state.kind === 'read' ? state.view : undefined
  const warnings = group === undefined ? [] : groupAssignmentWarnings(group)
  const clashes = group === undefined ? [] : groupAssignmentClashes(group)
  const shownClashes = clashes.slice(0, maximumWarningReads)
  const shown = standingFleet
    ? warnings
    : warnings.slice(0, maximumWarningReads)
  const names = useWarningEnrolmentNames([
    ...shownClashes,
    ...shown,
    ...(group?.layerIdentityOverlaps ?? []),
    ...(standingFleet ? [] : (group?.fleetClaims ?? [])),
  ])
  const titles = useOverlapPayloadTitles(
    warnings.length > 0 || clashes.length > 0,
  )
  if (standingFleet) {
    if (state.kind !== 'read') {
      return (
        <OverlapStatus>
          {state.kind === 'checking'
            ? 'Checking evaluated standing targets for overlap.'
            : 'Standing overlap evidence could not be read.'}
        </OverlapStatus>
      )
    }
    const { view } = state
    const overlapping = overlappingMembers(view)
    return (
      <div role="status" aria-label="Overlapping settings" className="text-sm">
        <p>{`Compared settings on ${view.checked} evaluated ${view.checked === 1 ? 'device' : 'devices'}. This is partial coverage, not a prediction of future eligibility.`}</p>
        {view.pending || view.truncated ? (
          <p>Some evaluation or comparison is still outstanding.</p>
        ) : null}
        <ClashList clashes={shownClashes} names={names} titles={titles} />
        {overlapping === 0 ? null : (
          <>
            <p>{`${overlapping} compared ${overlapping === 1 ? 'device has' : 'devices have'} overlapping Apple settings.`}</p>
            <OverlapList warnings={shown} names={names} titles={titles} />
          </>
        )}
        <LayerIdentityOverlapList view={view} names={names} />
      </div>
    )
  }
  if (state.kind === 'checking')
    return (
      <OverlapStatus>
        Checking the group&apos;s devices for overlapping settings.
      </OverlapStatus>
    )
  if (state.kind === 'failed')
    return (
      <OverlapStatus>
        Overlapping settings could not be checked for the group&apos;s devices.
        The assignment was made; each device&apos;s effective configuration
        lists its overlaps.
      </OverlapStatus>
    )
  const { view, finished } = state
  if (view.comparison === 'none')
    return (
      <>
        <OverlapStatus>
          Overlapping settings were not checked: this item sets nothing that can
          be compared with other declarations and profiles.
        </OverlapStatus>
        <ClashList clashes={shownClashes} names={names} titles={titles} />
        <LayerIdentityOverlapList view={view} names={names} />
        <FleetClaimList view={view} names={names} />
      </>
    )
  const overlapping = overlappingMembers(view)
  const total = view.members + view.unmatched + view.agentless
  // A clean result is claimed only for devices that were compared, with nothing
  // left that could still change it.
  const clean =
    warnings.length === 0 &&
    clashes.length === 0 &&
    !view.pending &&
    view.checked > 0 &&
    (view.layerIdentityOverlaps?.length ?? 0) === 0 &&
    (view.fleetClaims?.length ?? 0) === 0
  return (
    <div role="status" aria-label="Overlapping settings" className="text-sm">
      <ClashList clashes={shownClashes} names={names} titles={titles} />
      {warnings.length === 0 ? null : (
        <p className="m-0">
          <StatusWord status="warn" /> The assignment was made, but{' '}
          {overlapping === 1
            ? 'a device in the group already has'
            : `${overlapping} devices in the group already have`}{' '}
          a declaration or profile that sets the same setting. Apple&apos;s
          rules for that setting decide the value on the device.
        </p>
      )}
      {total === 0 ? (
        <p className="m-0">
          No MDM devices are in the group yet. A device that joins shows its
          overlaps on its effective configuration.
        </p>
      ) : (
        <p className="m-0" data-compared={view.checked}>
          {`Checked ${view.checked} of ${total} devices in the group.`}
          {view.truncated
            ? " The rest are not checked here; each device's effective configuration lists its overlaps."
            : ''}
        </p>
      )}
      {view.held === 0 ? null : (
        <p className="m-0">
          {`${view.held} ${view.held === 1 ? 'device keeps' : 'devices keep'} direct profile assignments, so a group profile is not applied to ${view.held === 1 ? 'it' : 'them'}.`}
        </p>
      )}
      {view.unmatched === 0 ? null : (
        <p className="m-0">
          {`${view.unmatched} ${view.unmatched === 1 ? 'device' : 'devices'} in the group ${view.unmatched === 1 ? 'is' : 'are'} not matched to an MDM enrolment this assignment can reach and could not be checked.`}
        </p>
      )}
      {view.agentless === 0 ? null : (
        <p className="m-0">
          {`${view.agentless} enrolled ${view.agentless === 1 ? 'device' : 'devices'} in the group without the agent ${view.agentless === 1 ? 'was' : 'were'} not checked: this assignment does not reach ${view.agentless === 1 ? 'it' : 'them'}.`}
        </p>
      )}
      {view.uncomparable === 0 ? null : (
        <p className="m-0">
          {`${view.uncomparable} checked ${view.uncomparable === 1 ? 'device also has' : 'devices also have'} a profile or declaration with settings that could not be compared because they use managed preference domains or could not be read. Overlaps with those settings are not listed.`}
        </p>
      )}
      {view.comparison === 'partial' ? (
        <p className="m-0">
          This item also sets something that cannot be compared, such as a
          custom preference domain; overlaps with that are not listed.
        </p>
      ) : null}
      {view.pending ? (
        <p
          className="m-0"
          data-evaluation={finished ? 'unfinished' : 'checking'}
        >
          {finished
            ? "Changes for the group's devices are still being evaluated, held back or blocked, so overlaps may not all be listed yet. Check each device's effective configuration later."
            : "Changes for the group's devices are still being evaluated; this list updates when that finishes."}
        </p>
      ) : clean ? (
        <p className="m-0">
          {view.comparison === 'full' && view.uncomparable === 0
            ? 'No overlapping settings found for the devices checked.'
            : 'No overlaps found among the settings that could be compared.'}
        </p>
      ) : null}
      <LayerIdentityOverlapList view={view} names={names} />
      <FleetClaimList view={view} names={names} />
      <OverlapList warnings={shown} names={names} titles={titles} />
      {warnings.length > shown.length ? (
        <p className="m-0">
          {`${warnings.length - shown.length} more are listed on each device's effective configuration.`}
        </p>
      ) : null}
    </div>
  )
}
