import { type ReactNode, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router'

import {
  createOwnerApiClient,
  type DeviceSummary,
  type MDMFleetEnrolment,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataEmptyState,
  DataErrorState,
  Field,
  ListPage,
  QueryBoundary,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import { loadFleet as loadPostureFleet } from '../mdm-posture/posture-api'
import { createDeviceGroupsAPI } from './device-groups-api'
import {
  complianceIndex,
  loadGroupMembership,
  type GroupMembership,
} from './all-devices-sources'
import {
  deviceListPlatformLabels,
  deviceManagementLabels,
  mergeAllDevices,
  rowLogicalName,
  type AllDevicesRow,
} from './all-devices-model'
import {
  adeCellLabel,
  complianceCellLabel,
  complianceCellTone,
  groupsCellLabel,
  isTriageFilter,
  triageCounts,
  triageFilterLabels,
  triageFilters,
  triageRows,
  triageStatus,
  triageStatusLabels,
  triageStatusTones,
  type TriageComplianceCoverage,
} from './fleet-triage-model'

const ownerApi = createOwnerApiClient()
const deviceGroupsAPI = createDeviceGroupsAPI()

type TriageRead = {
  readonly agents: readonly DeviceSummary[]
  readonly mdm: readonly MDMFleetEnrolment[]
  readonly agentCursor: string | null
  readonly mdmCursor: string | null
  readonly compliance: Readonly<{
    index: ReturnType<typeof complianceIndex>
    complete: boolean
  }> | null
  readonly notes: readonly string[]
}

/** A secondary source that fails leaves its column unavailable, with a note. */
async function optional<T>(read: () => Promise<T>, note: string) {
  try {
    return { value: await read(), note: null }
  } catch {
    return { value: null, note }
  }
}

// Group membership takes one read per group, so it has its own query and the
// rows never wait for it.
async function readTriage(appleMDMDisabled: boolean): Promise<TriageRead> {
  const [agents, mdm, posture] = await Promise.all([
    ownerApi.listDevices(),
    appleMDMDisabled ? null : ownerApi.getMDMEnrolments({ state: 'active' }),
    optional(async () => {
      const fleet = await loadPostureFleet()
      return { index: complianceIndex(fleet), complete: fleet.complete }
    }, 'Compliance could not be read; the column is unavailable.'),
  ])
  return {
    agents: agents.items,
    mdm: mdm?.enrolments ?? [],
    agentCursor: agents.nextCursor,
    mdmCursor: mdm?.nextCursor ?? null,
    compliance: posture.value,
    notes: [
      posture.note,
      posture.value?.complete === false
        ? 'Compliance covers part of the fleet only. Missing verdicts are not confirmed.'
        : null,
    ].filter((note): note is string => note !== null),
  }
}

type MorePages = {
  readonly base: TriageRead
  readonly agents: readonly DeviceSummary[]
  readonly mdm: readonly MDMFleetEnrolment[]
  readonly agentCursor: string | null
  readonly mdmCursor: string | null
}

const triageColumns = (
  coverage: TriageComplianceCoverage,
  groupsPending: boolean,
): readonly TableColumn<AllDevicesRow>[] => [
  {
    key: 'name',
    header: 'Device',
    primary: true,
    render: (row) => (
      <>
        {row.name}
        {rowLogicalName(row) ? (
          <>
            <br />
            <small>Logical name: {rowLogicalName(row)}</small>
          </>
        ) : null}
      </>
    ),
  },
  {
    key: 'key',
    label: 'Status',
    header: 'Status',
    render: (row) => {
      const status = triageStatus(row)
      return (
        <Badge tone={triageStatusTones[status]} dot>
          {triageStatusLabels[status]}
        </Badge>
      )
    },
  },
  {
    key: 'platformValue',
    header: 'Platform',
    render: (row) =>
      row.platformValue === null
        ? 'Not reported'
        : deviceListPlatformLabels[row.platformValue],
  },
  {
    key: 'managementValue',
    header: 'Management',
    render: (row) => deviceManagementLabels[row.managementValue],
  },
  {
    key: 'complianceValue',
    header: 'Compliance',
    render: (row) => (
      <Badge tone={complianceCellTone(row)}>
        {complianceCellLabel(row, coverage)}
      </Badge>
    ),
  },
  {
    key: 'groups',
    header: 'Groups',
    render: (row) => (groupsPending ? 'Loading…' : groupsCellLabel(row)),
  },
  { key: 'ade', header: 'ADE', render: adeCellLabel },
  {
    key: 'lastSeenValue',
    header: 'Last check-in',
    render: (row) => (
      <>
        {row.agent === null ? 'MDM check-in: ' : 'Agent activity: '}
        {row.lastSeenValue === null ? (
          'Never'
        ) : (
          <Timestamp value={{ kind: 'rfc3339', value: row.lastSeenValue }} />
        )}
      </>
    ),
  },
]

/** A dense triage list of loaded agent and MDM-only devices. */
export function FleetTriageView({
  views,
}: { readonly views?: ReactNode } = {}) {
  const { hasCapability, appleMDMDisabled } = useCapabilities()
  const canRead = hasCapability('fleet.read')
  const [search, setSearch] = useSearchParams()
  const [name, setName] = useState('')
  const requested = search.get('filter')
  const filter = isTriageFilter(requested) ? requested : 'all'
  const canReadGroups = hasCapability('device-groups.read')
  const query = useConsoleQuery({
    key: JSON.stringify([canRead, appleMDMDisabled]),
    load: () =>
      canRead
        ? readTriage(appleMDMDisabled)
        : Promise.resolve({
            agents: [],
            mdm: [],
            agentCursor: null,
            mdmCursor: null,
            compliance: null,
            notes: [],
          } satisfies TriageRead),
    count: (data) => data.agents.length + data.mdm.length,
    missing: 'The latest device list',
  })
  const groupQuery = useConsoleQuery<GroupMembership | null>({
    key: JSON.stringify([canRead, canReadGroups]),
    load: () =>
      canRead && canReadGroups
        ? loadGroupMembership(deviceGroupsAPI)
        : Promise.resolve(null),
  })
  const groups =
    groupQuery.state.status === 'ready' ? groupQuery.state.data : null
  const groupsPending = canReadGroups && groupQuery.state.status === 'loading'
  const groupsNote =
    groupQuery.state.status === 'error' || groupQuery.state.status === 'partial'
      ? 'Groups could not be read; the column is unavailable.'
      : groups?.truncated === true
        ? 'Group membership covers the first groups only.'
        : null
  const [more, setMore] = useState<MorePages | null>(null)
  const [paging, setPaging] = useState<'idle' | 'busy' | 'failed'>('idle')
  const data =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data
      : null
  const coverage =
    data?.compliance == null
      ? 'unavailable'
      : data.compliance.complete
        ? 'complete'
        : 'partial'
  const columns = useMemo(
    () => triageColumns(coverage, groupsPending),
    [coverage, groupsPending],
  )
  // Pages loaded after the first belong to the read they followed.
  const extra = more !== null && more.base === data ? more : null
  const agentCursor = extra ? extra.agentCursor : (data?.agentCursor ?? null)
  const mdmCursor = extra ? extra.mdmCursor : (data?.mdmCursor ?? null)
  const allRows = useMemo(
    () =>
      data === null
        ? []
        : mergeAllDevices({
            agents: [...data.agents, ...(extra?.agents ?? [])],
            mdm: [...data.mdm, ...(extra?.mdm ?? [])],
            ade: [],
            adeIdentity: 'enrolment-only',
            compliance: data.compliance?.index ?? null,
            groups: groups?.byEndpoint ?? null,
            mdmGroups: groups?.byEnrolment ?? null,
            groupMembershipPartial: groups?.truncated === true,
          }),
    [data, extra, groups],
  )

  async function loadMore() {
    if (data === null) return
    setPaging('busy')
    try {
      const [agents, mdm] = await Promise.all([
        agentCursor === null ? null : ownerApi.listDevices(agentCursor),
        mdmCursor === null
          ? null
          : ownerApi.getMDMEnrolments({ cursor: mdmCursor, state: 'active' }),
      ])
      setMore({
        base: data,
        agents: [...(extra?.agents ?? []), ...(agents?.items ?? [])],
        mdm: [...(extra?.mdm ?? []), ...(mdm?.enrolments ?? [])],
        agentCursor: agents === null ? null : agents.nextCursor,
        mdmCursor: mdm === null ? null : mdm.nextCursor,
      })
      setPaging('idle')
    } catch {
      setPaging('failed')
    }
  }

  if (!canRead)
    return (
      <DataErrorState
        subject="fleet access"
        unchanged="Your current role does not include permission to view the fleet."
      />
    )

  function choose(next: (typeof triageFilters)[number]) {
    const params = new URLSearchParams(search)
    if (next === 'all') params.delete('filter')
    else params.set('filter', next)
    setSearch(params, { replace: true })
  }

  const counts = data === null ? null : triageCounts(allRows)

  return (
    <ListPage
      actions={views}
      title="Fleet triage"
      description="Devices that need a follow-up first, in compact rows."
      filters={
        <>
          <div role="group" aria-label="Quick filters">
            {triageFilters.map((value) => (
              <Button
                key={value}
                size="sm"
                variant={value === filter ? 'primary' : 'outline'}
                onClick={() => choose(value)}
              >
                {triageFilterLabels[value]}
                {counts === null ? '' : ` (${counts[value]})`}
              </Button>
            ))}
          </div>
          <Field id="triage-name" label="Device name">
            <input
              type="search"
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          </Field>
        </>
      }
      toolbarActions={
        <Button
          variant="ghost"
          onClick={() => {
            query.reload()
            groupQuery.reload()
          }}
        >
          Refresh
        </Button>
      }
    >
      <QueryBoundary
        state={query.state}
        subject="devices"
        capability="fleet.read"
        onRetry={query.reload}
        empty={{
          when: () => allRows.length === 0,
          view: (
            <DataEmptyState
              kind="no-data"
              subject="devices"
              description="Enrol a device to see it here."
            />
          ),
        }}
      >
        {(loaded) => {
          const rows = triageRows(allRows, filter, name)
          return (
            <>
              {[
                ...loaded.notes,
                ...(groupsNote === null ? [] : [groupsNote]),
              ].map((note) => (
                <p key={note} role="status">
                  {note}
                </p>
              ))}
              <Table
                caption="Devices by follow-up priority"
                columns={columns}
                rows={rows}
                rowKey={(row) => row.key}
                rowHref={(row) => row.href}
                density="dense"
                layout="cards"
                empty="No devices match this filter."
              />
              {(agentCursor !== null || mdmCursor !== null) && (
                <>
                  <p role="status">
                    {allRows.length} devices loaded; more are available.
                  </p>
                  <Button
                    variant="secondary"
                    disabled={paging === 'busy'}
                    onClick={() => void loadMore()}
                  >
                    Load more devices
                  </Button>
                </>
              )}
              {paging === 'failed' && (
                <p role="alert">More devices could not be loaded. Try again.</p>
              )}
            </>
          )
        }}
      </QueryBoundary>
    </ListPage>
  )
}
