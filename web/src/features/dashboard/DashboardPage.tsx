import { useConsolePoll } from '../../lib/use-console-poll'
import { Button } from '@m7kni/ui'
import {
  createContext,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link, useLocation } from 'react-router'
import {
  createOwnerApiClient,
  type DashboardManagementCounts,
  type DashboardPolicyDevice,
  type FleetDashboard,
  type MaintenanceHealthDomain,
} from '../../admin-api'
import {
  maintenanceHealthConditions,
  useEmergencyWorkQueue,
} from '../../app/HealthBanner'
import {
  useDashboardShellHealth,
  type ShellHealthReads,
} from '../../app/shell-health-reads'
import {
  useCapabilities,
  type ConsoleCapability,
} from '../../auth/CapabilityContext'
import {
  Badge,
  EmptyState,
  ErrorState,
  Icon,
  Panel,
  Skeleton,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  consoleAPIErrorRetryable,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import { declarationFocusPrefix } from '../../lib/ddm-declaration-evidence'
import { hasCurrentMaintenanceFailure } from '../../lib/maintenance-health'
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  connectorStateLabels,
  connectorStateTones,
  notificationSinkFailing,
  useConnectorStatus,
  type ConnectorRow,
} from '../settings-setup/connector-status'
import {
  useDashboardAttentionReads,
  type DashboardAttentionReads,
} from './attention-reads'
import { operatorPreferenceKey } from '../fleet/all-devices-model'
import { SnoozeWork, useWorkQueueSnoozes } from './work-queue-snooze'
import { FleetTrends } from './fleet-trends'
import { decidePushExpiry, type PushExpiryDecision } from './push-expiry'
import { nextSetupStep, SetupCardBody } from './SetupCard'
import './dashboard.css'

type DashboardAccess = Readonly<{
  readonly fleet: boolean
  readonly updates: boolean
  readonly policy: boolean
  readonly operations: boolean
  readonly governance: boolean
  readonly pushSetup: boolean
  readonly notifications: boolean
}>

const DashboardObservationClock = createContext<Date | null>(null)

// These counts include matching devices hidden by the Devices list's default
// inactivity view. Reveal them without dropping the Dashboard's filter.
const dashboardDeviceLists = {
  current: '/devices?liveness=current&showHidden=1',
  stale: '/devices?liveness=stale&showHidden=1',
  neverSeen: '/devices?liveness=never-seen&showHidden=1',
  retired: '/devices?retired=true&showHidden=1',
  revoked: '/devices?status=revoked&showHidden=1',
  policyDeviation: '/devices?policyDeviation=true&showHidden=1',
  policyReview: '#policy-deviations',
  attention: '/devices?view=triage&filter=attention',
  releaseMismatch: '/devices?agentReleaseMismatch=true&showHidden=1',
} as const

type FleetObservationRead =
  | Readonly<{ status: 'loaded'; dashboard: FleetDashboard; receivedAt: Date }>
  | Readonly<{
      status: 'error'
      message: string
      retryable: boolean
      retrying?: boolean
    }>

export interface DashboardAttentionItem {
  readonly count: number
  readonly emergencyEventId?: string
  readonly snoozeRevision?: string
  readonly snoozeUrgency?: number
  readonly countIsLowerBound?: boolean
  readonly detail: string
  readonly href?: string
  readonly evidenceHref?: string
  readonly actionLabel?: string
  readonly icon:
    | 'activity'
    | 'download'
    | 'server'
    | 'shield-check'
    | 'triangle-alert'
    | 'monitor'
  readonly observedAt: string | null
  readonly staticObservation?: true
  readonly source: string
  readonly priority: number
  readonly state: string
  readonly title: string
  readonly tone: 'info' | 'warn' | 'danger' | 'neutral'
}

export const dashboardAgentReleaseMismatchDetail =
  'Mac agents behind the active release for their ring and variant. Versions that cannot be compared are excluded from this count.'
export const dashboardFailedOperationTargetsDetail =
  'Failed targets observed in the last 24 hours. Open the full operations list to review target outcomes, including operations still in progress.'
export const dashboardOutdatedPackageListDescription =
  'Showing the most widely needed updates from the current inventory.'

export function DashboardPage() {
  const { capabilities, hasCapability, sessionIdentity } = useCapabilities()
  const { rows: setupRows } = useConnectorStatus('dashboard')
  const attentionReads = useDashboardAttentionReads()
  const emergency = useEmergencyWorkQueue()
  const {
    reads: healthReads,
    generation,
    fleetRefusal,
    pushExpiry,
    registerDashboardPush,
    requestRefresh,
  } = useDashboardShellHealth()
  // The shell polls maintenance health; a visit to this page reads it once.
  useEffect(() => {
    requestRefresh('maintenanceHealth')
  }, [requestRefresh])
  const access = dashboardAccess(hasCapability)
  const grantKey = [...capabilities].sort().join(' ')
  const sharedFleetDenied =
    access.fleet && fleetRefusal !== null && healthReads.alarms.kind !== 'ready'
  // Refusal of the shell's fleet.read request also retires the combined
  // Dashboard snapshot. Recovery gets a new scope, never the old reply.
  const fleetScope = useMemo(
    () => ({ generation, grantKey, fleetRefusal, sharedFleetDenied }),
    [generation, grantKey, fleetRefusal, sharedFleetDenied],
  )
  const [fleetResult, setFleetResult] = useState<{
    scope: typeof fleetScope
    read: FleetObservationRead
  } | null>(null)
  const fleet: FleetObservationRead | null = sharedFleetDenied
    ? {
        status: 'error',
        message: 'This session is not permitted to read fleet observations.',
        retryable: false,
      }
    : fleetResult?.scope === fleetScope
      ? fleetResult.read
      : null
  const [{ sequence: refresh, background, sampledAt }, setRefresh] = useState(
    () => ({ sequence: 0, background: false, sampledAt: new Date() }),
  )
  const pushRecord =
    fleet?.status === 'loaded' ? fleet.dashboard.mdmPushExpiry : undefined
  const pushClock = fleet?.status === 'loaded' ? fleet.receivedAt : sampledAt
  useLayoutEffect(() => {
    if (!access.fleet || fleetScope.sharedFleetDenied) return
    return registerDashboardPush(
      fleetScope.generation,
      fleetScope.fleetRefusal,
      {
        record: pushRecord,
        sampledAt: pushClock,
      },
    )
  }, [access.fleet, fleetScope, pushRecord, pushClock, registerDashboardPush])
  const [fleetRetry, setFleetRetry] = useState(0)
  const lastFleetRetry = useRef(fleetRetry)
  const readingFleet = useRef(false)
  useLayoutEffect(() => {
    // The refusal already invalidates prior results through fleetScope.
    if (!access.fleet || fleetScope.sharedFleetDenied) return
    // A manual fleet retry is foreground and does not advance maintenance.
    const backgroundRead = background && lastFleetRetry.current === fleetRetry
    lastFleetRetry.current = fleetRetry
    readingFleet.current = true
    let active = true
    void createOwnerApiClient()
      .getFleetDashboard({ background: backgroundRead })
      .then((dashboard) => {
        if (active)
          setFleetResult({
            scope: fleetScope,
            read: { status: 'loaded', dashboard, receivedAt: new Date() },
          })
      })
      .catch((error: unknown) => {
        if (!active) return
        const failure = toConsoleAPIError(error)
        setFleetResult({
          scope: fleetScope,
          read: {
            status: 'error',
            message:
              error instanceof ConsoleAPIError
                ? consoleAPIErrorMessage(error)
                : 'The latest fleet observations could not be loaded.',
            retryable: failure !== null && consoleAPIErrorRetryable(failure),
          },
        })
      })
      .finally(() => {
        if (active) readingFleet.current = false
      })
    return () => {
      active = false
      readingFleet.current = false
    }
  }, [access.fleet, background, fleetRetry, fleetScope, refresh])
  useConsolePoll((_, returning) => {
    if (!returning && readingFleet.current) return
    const sampledAt = new Date()
    setRefresh(({ sequence }) => ({
      sequence: sequence + 1,
      background: true,
      sampledAt,
    }))
  })

  return (
    <DashboardContent
      access={access}
      emergency={emergency}
      attentionReads={attentionReads}
      snoozeOperator={operatorPreferenceKey(sessionIdentity)}
      fallbackClock={sampledAt}
      fleet={fleet}
      healthReads={healthReads}
      pushDecision={pushExpiry ?? undefined}
      setupRows={setupRows}
      showVulnerabilityTrends={hasCapability('vulnerabilities.read', 'fleet')}
      onRetry={() => {
        if (fleet?.status !== 'error' || !fleet.retryable) return
        setFleetResult({
          scope: fleetScope,
          read: { ...fleet, retrying: true },
        })
        setFleetRetry((current) => current + 1)
      }}
    />
  )
}

export function DashboardContent({
  access,
  attentionReads,
  emergency = {
    events: [],
    read: undefined,
    hasMore: false,
    acknowledge: undefined,
    busy: false,
    error: false,
  },
  fallbackClock,
  fleet,
  healthReads,
  onRetry,
  pushDecision,
  setupRows,
  snoozeOperator = null,
  showVulnerabilityTrends = false,
}: {
  readonly showVulnerabilityTrends?: boolean
  readonly snoozeOperator?: string | null
  readonly access: DashboardAccess
  readonly attentionReads?: DashboardAttentionReads
  readonly emergency?: ReturnType<typeof useEmergencyWorkQueue>
  readonly fallbackClock: Date
  readonly fleet: FleetObservationRead | null
  readonly healthReads: ShellHealthReads
  readonly onRetry: () => void
  readonly pushDecision?: PushExpiryDecision | undefined
  readonly setupRows: readonly ConnectorRow[]
}) {
  // A failed fleet read does not replace or hide independently recorded health.
  const dashboard = fleet?.status === 'loaded' ? fleet.dashboard : {}
  const emergencyItems = emergency.events.map(
    (event): DashboardAttentionItem => ({
      emergencyEventId: event.id,
      count: 1,
      detail: 'An Owner needs to review this emergency access event.',
      ...(event.href === null
        ? {}
        : { href: event.href, actionLabel: 'Open Audit log' }),
      icon: 'shield-check',
      observedAt: event.occurredAt ?? null,
      priority: -1,
      source: 'Audit log',
      staticObservation: true,
      state: 'Awaiting acknowledgement',
      title: 'Emergency access used',
      tone: 'danger',
    }),
  )
  // Only a complete fleet read can distinguish a Linux-only tenant from
  // an empty one or a Mac running the agent without Apple MDM.
  const linuxOnly = access.fleet && dashboard.liveness?.linuxOnly === true
  const steps = linuxOnly
    ? setupRows.filter(
        (row) =>
          row.id !== 'push-certificate' || row.state !== 'not-configured',
      )
    : setupRows
  const lastUpdated = fleet?.status === 'loaded' ? fleet.receivedAt : null
  const now = lastUpdated ?? fallbackClock
  const push =
    pushDecision ?? dashboardPushExpiry(dashboard, access, healthReads, now)
  const maintenance = healthReads.maintenanceHealth
  const maintenanceFailed =
    access.governance &&
    (maintenance.kind === 'failed' || maintenance.kind === 'denied')
  const items = collectDashboardAttentionItems(
    dashboard,
    access,
    maintenance.kind === 'ready' ? maintenance.value : undefined,
    healthReads,
    push,
    steps,
    attentionReads,
  )
  const snoozes = useWorkQueueSnoozes(snoozeOperator, fallbackClock, items)
  const retainedSources = [
    ...(access.fleet && healthReads.alarms.retained === true
      ? ['Credential alarms']
      : []),
    ...(access.notifications && healthReads.notificationSinks.retained === true
      ? ['Notification destinations']
      : []),
    ...(access.governance && maintenance.retained === true
      ? ['Maintenance health']
      : []),
  ]
  const coverage = dashboardAttentionCoverage(
    fleet,
    access,
    healthReads,
    retainedSources.length > 0 || typeof push.evidence === 'string',
    attentionReads,
  )
  return (
    <DashboardObservationClock.Provider value={now}>
      <div className="dashboard-page">
        <header className="dashboard-page__header">
          <h1 className="dashboard-page__title">Fleet health</h1>
          {lastUpdated === null ? null : (
            <p role="status">
              Fleet read{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: lastUpdated.toISOString() }}
              />
            </p>
          )}
        </header>

        <SetupCardBody rows={steps} />
        <div className="dashboard-workspace">
          <AttentionPanel
            items={[...emergencyItems, ...items]}
            coverage={
              coverage ??
              (emergency.read === 'pending'
                ? {
                    label: 'Checking',
                    note: 'Waiting for the emergency access check.',
                  }
                : emergency.read === 'failed' || emergency.read === 'denied'
                  ? {
                      label: 'Partial evidence',
                      note: 'Emergency access events could not be checked.',
                    }
                  : emergency.hasMore
                    ? {
                        label: 'More emergency events',
                        note: 'More emergency access events await review.',
                      }
                    : null)
            }
            retainedSources={retainedSources}
            snoozes={snoozes}
            emergency={emergency}
            reportAt={latestEvidence([
              access.fleet ? (dashboard.liveness?.observedAt ?? null) : null,
              access.fleet
                ? (dashboard.outdatedPackages?.observedAt ?? null)
                : null,
              access.fleet
                ? (dashboard.mdmDeclarations?.observedAt ?? null)
                : null,
              access.policy
                ? (dashboard.policyDeviation?.observedAt ?? null)
                : null,
              access.updates
                ? (dashboard.agentReleaseMismatch?.observedAt ?? null)
                : null,
              access.operations
                ? (dashboard.operations?.observedAt ?? null)
                : null,
            ])}
          />
          {fleet === null ? null : (
            <aside
              className="dashboard-workspace__status"
              aria-label="Fleet status"
            >
              <section aria-labelledby="dashboard-scorecards-title">
                <h2
                  className="dashboard-visually-hidden"
                  id="dashboard-scorecards-title"
                >
                  Fleet health scorecards
                </h2>
                <div className="dashboard-scorecards">
                  <CurrentEndpointsScorecard
                    dashboard={dashboard}
                    access={access}
                  />
                  <PolicyScorecard dashboard={dashboard} access={access} />
                  <OutdatedScorecard dashboard={dashboard} access={access} />
                  <OperationsScorecard dashboard={dashboard} access={access} />
                  {linuxOnly && push.evidence === undefined ? null : (
                    <MDMPushExpiryScorecard
                      expiry={access.fleet ? push : undefined}
                      now={now}
                    />
                  )}
                </div>
                {access.fleet ? (
                  <p className="dashboard-panel__description">
                    Dashboard counts include devices hidden from the Devices
                    list for MDM inactivity where they meet the count’s
                    criteria.
                  </p>
                ) : null}
              </section>
            </aside>
          )}
        </div>
        {maintenanceFailed ? (
          <p role="alert">
            Maintenance health could not be loaded.{' '}
            <Link to="/settings/system">View system health</Link>
          </p>
        ) : null}
        {fleet?.status === 'error' ? (
          <ErrorState
            message={`Fleet observations unavailable. ${fleet.message}`}
            action={
              fleet.retryable ? (
                <Button disabled={fleet.retrying} onClick={onRetry}>
                  {fleet.retrying ? 'Retrying…' : 'Try again'}
                </Button>
              ) : undefined
            }
          />
        ) : null}

        {fleet === null ? (
          <section aria-label="Loading dashboard" aria-busy="true">
            <Skeleton label="Loading dashboard" />
          </section>
        ) : (
          <>
            <PolicyDeviationReview
              tile={
                access.fleet && access.policy
                  ? dashboard.policyDeviation
                  : undefined
              }
            />
            <FleetChanges items={items} />
            {access.fleet ? (
              <nav className="dashboard-history" aria-label="Lifecycle history">
                <strong>Lifecycle history</strong>
                <Link to={dashboardDeviceLists.retired}>Retired devices</Link>
                <Link to={dashboardDeviceLists.revoked}>Revoked agents</Link>
                <Link to={dashboardDeviceLists.attention}>
                  Previous triage (includes inactive records)
                </Link>
              </nav>
            ) : null}
            <details className="dashboard-breakdowns">
              <summary>
                Device counts, package details and observation sources
              </summary>
              <div className="dashboard-layout">
                <div className="dashboard-layout__primary">
                  <div className="dashboard-two-up">
                    <LivenessPanel dashboard={dashboard} access={access} />
                    <OutdatedPanel dashboard={dashboard} access={access} />
                  </div>
                </div>
                <aside className="dashboard-layout__side">
                  <Panel>
                    <header className="dashboard-panel__heading">
                      <p className="ui-panel__eyebrow">Platform</p>
                      <h2 className="ui-panel__title">Control plane</h2>
                    </header>
                    <p className="dashboard-panel__description">
                      Service and maintenance health is available on the system
                      page.
                    </p>
                    <Link to="/settings/system">View system health</Link>
                  </Panel>
                  <ProjectionSourcesPanel
                    dashboard={dashboard}
                    access={access}
                    pushExpiry={push.evidence}
                  />
                </aside>
              </div>
            </details>
            {access.fleet && fleet.status === 'loaded' ? (
              <FleetTrends
                metrics={
                  showVulnerabilityTrends
                    ? ['liveness', 'vulnerabilities']
                    : ['liveness']
                }
                read={fleet.dashboard.dailyHistory}
              />
            ) : null}
          </>
        )}
      </div>
    </DashboardObservationClock.Provider>
  )
}

function dashboardAccess(
  hasCapability: (capability: ConsoleCapability, scope: 'fleet') => boolean,
): DashboardAccess {
  return {
    fleet: hasCapability('fleet.read', 'fleet'),
    updates: hasCapability('endpoint.update.read', 'fleet'),
    policy: hasCapability('policy.read', 'fleet'),
    operations: hasCapability('operations.read', 'fleet'),
    governance: hasCapability('governance.read', 'fleet'),
    pushSetup: hasCapability('device.approve', 'fleet'),
    notifications: hasCapability('notifications.manage', 'fleet'),
  }
}

function CurrentEndpointsScorecard({
  dashboard,
  access,
}: {
  readonly dashboard: FleetDashboard
  readonly access: DashboardAccess
}) {
  const tile = access.fleet ? dashboard.liveness : undefined
  if (tile === undefined)
    return (
      <UnavailableScorecard
        label="Current devices"
        detail="Device liveness is not available for this session."
        icon="monitor"
      />
    )
  return (
    <Scorecard
      detail={
        <>
          <MachineValue value={tile.stale} /> stale ·{' '}
          <MachineValue
            value={tile.neverSeen}
            unavailable="Never seen unavailable"
          />{' '}
          never seen
          {tile.currentByManagement === undefined ? null : (
            <>
              <br />
              <ManagementCounts counts={tile.currentByManagement} />
            </>
          )}
        </>
      }
      icon="monitor"
      label="Current devices"
      observedAt={tile.observedAt}
      tone="success"
      value={tile.current}
      href={dashboardDeviceLists.current}
    />
  )
}

function PolicyScorecard({
  dashboard,
  access,
}: {
  readonly dashboard: FleetDashboard
  readonly access: DashboardAccess
}) {
  const tile = access.policy ? dashboard.policyDeviation : undefined
  if (tile === undefined)
    return (
      <UnavailableScorecard
        label="Policy deviations"
        detail="Policy deviation data is not available for this session."
        icon="shield-check"
      />
    )
  return (
    <Scorecard
      detail={
        <>
          Active devices with a recorded policy deviation.
          {tile.byManagement === undefined ? null : (
            <>
              <br />
              <ManagementCounts counts={tile.byManagement} />
            </>
          )}
          {((tile.stalePosture ?? 0) > 0 || (tile.unknownPosture ?? 0) > 0) && (
            <>
              <br />
              MDM posture: {tile.stalePosture ?? 0} stale,{' '}
              {tile.unknownPosture ?? 0} unknown
            </>
          )}
        </>
      }
      icon="shield-check"
      label="Policy deviations"
      observedAt={tile.observedAt}
      tone="danger"
      value={tile.count}
      href={access.fleet ? policyDeviationHref(tile) : undefined}
    />
  )
}

function policyDeviationHref(
  tile: NonNullable<FleetDashboard['policyDeviation']>,
): string | undefined {
  if ((tile.devices?.length ?? 0) > 0) return dashboardDeviceLists.policyReview
  // A read without the matching rows can only link to the Homebrew list
  // when its count does not include devices managed through MDM.
  if (
    (tile.byManagement?.mdmOnly ?? 0) > 0 ||
    (tile.byManagement?.dualChannel ?? 0) > 0
  )
    return undefined
  return dashboardDeviceLists.policyDeviation
}

const policyResultAnchorPrefix = 'policy-deviation-'

function policyResultAnchor(device: DashboardPolicyDevice): string {
  return `${policyResultAnchorPrefix}${device.source}-${device.id}`
}

const policyEvidenceColumns: readonly TableColumn<DashboardPolicyDevice>[] = [
  {
    key: 'source',
    header: 'Policy failure',
    render: (device) =>
      device.homebrew && device.mdm
        ? 'Homebrew and MDM posture'
        : device.homebrew
          ? 'Homebrew'
          : 'MDM posture',
  },
  {
    key: 'observedAt',
    header: 'Observation',
    render: (device) => <Observation value={device.observedAt} />,
  },
]

function PolicyDeviationReview({
  tile,
}: {
  readonly tile: FleetDashboard['policyDeviation']
}) {
  const { hash, key } = useLocation()
  const focusedReturn = useRef<string | null>(null)
  const devices = tile?.devices
  useFragmentScroll({
    enabled: hash === '#policy-deviations',
    pending: devices === undefined,
  })
  useEffect(() => {
    if (
      !hash.startsWith(`#${policyResultAnchorPrefix}`) ||
      focusedReturn.current === key
    )
      return
    const link = document.getElementById(hash.slice(1))
    if (!(link instanceof HTMLAnchorElement)) return
    focusedReturn.current = key
    link.focus({ preventScroll: true })
    link.scrollIntoView({ block: 'center', inline: 'nearest' })
  }, [devices, hash, key])
  if (tile === undefined || devices === undefined || devices.length === 0)
    return null

  const names = new Map<string, number>()
  for (const { name } of devices) {
    const label = name.trim().toLowerCase()
    names.set(label, (names.get(label) ?? 0) + 1)
  }
  const columns: readonly TableColumn<DashboardPolicyDevice>[] = [
    {
      key: 'name',
      header: 'Device',
      primary: true,
      render: (device) => {
        const anchor = policyResultAnchor(device)
        const reference =
          (names.get(device.name.trim().toLowerCase()) ?? 0) > 1
            ? `${device.source === 'agent' ? 'Agent record' : 'Enrolment'} ${device.id.slice(-12)}`
            : null
        const record = deviceRecordHref(
          device.source,
          device.id,
          'compliance',
          {
            returnTo: `/#${anchor}`,
          },
        )
        return (
          <Link
            id={anchor}
            className="dashboard-policy-result"
            to={device.homebrew ? record : `${record}#device-posture`}
          >
            <span>{device.name}</span>
            {reference === null ? null : <small>{reference}</small>}
          </Link>
        )
      },
    },
    ...policyEvidenceColumns,
  ]

  return (
    <section id="policy-deviations">
      <Panel>
        <h2 className="ui-panel__title">Devices with policy deviations</h2>
        {devices.length < tile.count ? (
          <p role="status">
            Showing the latest {devices.length} of {tile.count} devices with
            recorded deviations.{' '}
            <Link to={dashboardDeviceLists.policyDeviation}>
              Review Homebrew policy deviations
            </Link>
            {' · '}
            <Link to="/compliance/device-posture">Investigate MDM posture</Link>
            . The posture list covers all visible devices. It does not reproduce
            this combined count.
          </p>
        ) : null}
        <Table
          caption="Devices with recorded policy deviations"
          columns={columns}
          rows={devices}
          rowKey={policyResultAnchor}
          density="dense"
          layout="cards"
        />
      </Panel>
    </section>
  )
}

function ManagementCounts({
  counts,
}: {
  readonly counts: DashboardManagementCounts
}) {
  return (
    <>
      {counts.agentOnly} agent only · {counts.mdmOnly} MDM only ·{' '}
      {counts.dualChannel} agent + MDM
    </>
  )
}

function OutdatedScorecard({
  dashboard,
  access,
}: {
  readonly dashboard: FleetDashboard
  readonly access: DashboardAccess
}) {
  const tile = access.fleet ? dashboard.outdatedPackages : undefined
  if (tile === undefined)
    return (
      <UnavailableScorecard
        label="Outdated packages"
        detail="Outdated package data is not available for this session."
        icon="server"
      />
    )
  return (
    <Scorecard
      detail="Packages with updates available on at least one device"
      icon="server"
      label="Outdated packages"
      observedAt={tile.observedAt}
      tone="warn"
      value={tile.count}
      href="/software?outdated=true"
    />
  )
}

function OperationsScorecard({
  dashboard,
  access,
}: {
  readonly dashboard: FleetDashboard
  readonly access: DashboardAccess
}) {
  const tile = access.operations ? dashboard.operations : undefined
  if (tile === undefined)
    return (
      <UnavailableScorecard
        label="Running operations"
        detail="Operation data is not available for this session."
        icon="activity"
      />
    )
  return (
    <Scorecard
      detail={
        <>
          <MachineValue value={tile.queued} /> queued ·{' '}
          <MachineValue value={tile.recentlyFailed} /> failed in the last 24
          hours
        </>
      }
      icon="activity"
      label="Running operations"
      observedAt={tile.observedAt}
      tone="info"
      value={tile.running}
      href="/activity?state=active"
    />
  )
}

function MDMPushExpiryScorecard({
  expiry: decision,
  now,
}: {
  readonly expiry: PushExpiryDecision | undefined
  readonly now: Date
}) {
  const evidence = decision?.evidence
  const expiry = typeof evidence === 'object' ? evidence : undefined
  const remaining =
    expiry === undefined
      ? undefined
      : Date.parse(expiry.expiresAt) - now.getTime()
  const day = 24 * 60 * 60 * 1000
  const expired = remaining !== undefined && remaining <= 0
  const critical = remaining !== undefined && remaining <= 7 * day
  const warning = remaining !== undefined && remaining <= 30 * day
  const tone = critical ? 'danger' : warning ? 'warn' : 'info'
  return (
    <article className={`dashboard-scorecard dashboard-scorecard--${tone}`}>
      <Panel>
        <div className="dashboard-scorecard__topline">
          <p className="dashboard-scorecard__label">APNs certificate expiry</p>
          <span className="dashboard-scorecard__icon">
            <Icon name="shield-check" size={16} />
          </span>
        </div>
        <p className="dashboard-scorecard__value dashboard-scorecard__value--date">
          {expiry === undefined ? (
            'Unavailable'
          ) : (
            <Timestamp value={{ kind: 'rfc3339', value: expiry.expiresAt }} />
          )}
        </p>
        {expired ? (
          <Badge tone="danger">Expired, renewal required</Badge>
        ) : critical ? (
          <Badge tone="danger">Expires within 7 days</Badge>
        ) : warning ? (
          <Badge tone="warn">Expires within 30 days</Badge>
        ) : null}
        <p className="dashboard-scorecard__detail">
          {evidence === 'conflict'
            ? 'Push certificate expiry observations disagree.'
            : evidence === 'unconfirmed'
              ? 'The latest alarm read does not confirm that the recorded expiry is current.'
              : expiry === undefined
                ? 'No push certificate expiry is recorded for this session.'
                : expired
                  ? 'Renew the push certificate through MDM onboarding.'
                  : 'Expiry recorded for the current push certificate.'}
        </p>
        {expiry === undefined ? (
          <p className="dashboard-observation">
            Source observation unavailable
          </p>
        ) : (
          <Observation
            source={expiry.source}
            value={expiry.observedAt}
            showFreshness={false}
          />
        )}
      </Panel>
    </article>
  )
}

function Scorecard({
  detail,
  icon,
  label,
  observedAt,
  tone,
  value,
  href,
}: {
  readonly detail: ReactNode
  readonly icon:
    'activity' | 'server' | 'shield-check' | 'monitor' | 'triangle-alert'
  readonly label: string
  readonly observedAt: string | null
  readonly tone: 'success' | 'info' | 'danger' | 'warn'
  readonly value: number
  readonly href?: string
}) {
  return (
    <article className={`dashboard-scorecard dashboard-scorecard--${tone}`}>
      <Panel>
        <div className="dashboard-scorecard__topline">
          <p className="dashboard-scorecard__label">{label}</p>
          <span className="dashboard-scorecard__icon">
            <Icon name={icon} size={16} />
          </span>
        </div>
        <p className="dashboard-scorecard__value ui-machine-value">
          {value > 0 && href !== undefined ? (
            <DashboardLink href={href}>{value}</DashboardLink>
          ) : (
            value
          )}
        </p>
        <p className="dashboard-scorecard__detail">{detail}</p>
        <Observation value={observedAt} />
      </Panel>
    </article>
  )
}

function DashboardLink({
  href,
  children,
}: {
  readonly href: string
  readonly children: ReactNode
}) {
  return href.startsWith('#') ? (
    <a href={href}>{children}</a>
  ) : (
    <Link to={href}>{children}</Link>
  )
}

function UnavailableScorecard({
  detail,
  icon,
  label,
}: {
  readonly detail: string
  readonly icon:
    'activity' | 'server' | 'shield-check' | 'monitor' | 'triangle-alert'
  readonly label: string
}) {
  return (
    <article className="dashboard-scorecard dashboard-scorecard--unavailable">
      <Panel>
        <div className="dashboard-scorecard__topline">
          <p className="dashboard-scorecard__label">{label}</p>
          <span className="dashboard-scorecard__icon">
            <Icon name={icon} size={16} />
          </span>
        </div>
        <p className="dashboard-scorecard__value dashboard-scorecard__value--unavailable ui-machine-value">
          Unavailable
        </p>
        <p className="dashboard-scorecard__detail">{detail}</p>
        <p className="dashboard-observation">Source observation unavailable</p>
      </Panel>
    </article>
  )
}

function dashboardAttentionCoverage(
  fleet: FleetObservationRead | null,
  access: DashboardAccess,
  healthReads: ShellHealthReads,
  hasIncompleteEvidence: boolean,
  attentionReads: DashboardAttentionReads | undefined,
): {
  label: string
  note: string
  action?: { href: string; label: string }
} | null {
  if (fleet?.status === 'error')
    return {
      label: 'Fleet read failed',
      note: 'Only independently available findings are shown.',
    }
  if (fleet === null)
    return { label: 'Checking', note: 'Waiting for the fleet read.' }
  const { dashboard, receivedAt } = fleet
  const additionalReads = [
    attentionReads?.catalogue,
    attentionReads?.managedApps,
    attentionReads?.remediation,
    attentionReads?.rollouts,
  ]
  const liveness = access.fleet ? dashboard.liveness : undefined
  // Contact and declaration status come from separate device observations.
  const declarationStatusMissing =
    dashboard.mdmDeclarations === undefined &&
    [liveness?.currentByManagement, liveness?.staleByManagement].some(
      (counts) =>
        counts !== undefined && counts.mdmOnly + counts.dualChannel > 0,
    )
  const expected = [
    ...(access.fleet ? [liveness, dashboard.outdatedPackages] : []),
    ...(access.updates ? [dashboard.agentReleaseMismatch] : []),
    ...(access.policy ? [dashboard.policyDeviation] : []),
    ...(access.operations ? [dashboard.operations] : []),
  ]
  if (
    hasIncompleteEvidence ||
    additionalReads.some((source) => source?.kind === 'failed') ||
    declarationStatusMissing ||
    expected.length === 0 ||
    expected.some((tile) => tile === undefined) ||
    liveness?.neverSeen === null ||
    (access.policy && (dashboard.policyDeviation?.unknownPosture ?? 0) > 0) ||
    (access.governance &&
      (healthReads.maintenanceHealth.kind === 'failed' ||
        healthReads.maintenanceHealth.kind === 'denied')) ||
    (access.notifications &&
      (healthReads.notificationSinks.kind === 'failed' ||
        healthReads.notificationSinks.kind === 'denied')) ||
    (access.fleet &&
      (healthReads.alarms.kind === 'failed' ||
        healthReads.alarms.kind === 'denied'))
  )
    return {
      label: 'Partial evidence',
      note: declarationStatusMissing
        ? 'No device-reported declaration status is available for the MDM fleet. The findings below do not cover the whole fleet.'
        : 'Some sources are unavailable. The findings below do not cover the whole fleet.',
      ...(declarationStatusMissing
        ? {
            action: {
              href: consoleHref('mdm-posture'),
              label: 'Review device posture',
            },
          }
        : {}),
    }
  if (
    additionalReads.some((source) => source?.kind === 'loading') ||
    (access.governance && healthReads.maintenanceHealth.kind === 'loading') ||
    (access.notifications &&
      healthReads.notificationSinks.kind === 'loading') ||
    (access.fleet && healthReads.alarms.kind === 'loading')
  )
    return { label: 'Checking', note: 'Waiting for other health reads.' }
  if (access.policy && (dashboard.policyDeviation?.stalePosture ?? 0) > 0)
    return {
      label: 'Older evidence',
      note: 'Some devices need a fresh MDM posture check.',
    }
  if (
    expected.some(
      (tile) =>
        dashboardObservationState(tile?.observedAt ?? null, receivedAt) ===
        'stale',
    ) ||
    (access.fleet &&
      dashboardObservationState(
        dashboard.mdmDeclarations?.observedAt ?? null,
        receivedAt,
      ) === 'stale')
  )
    return {
      label: 'Older evidence',
      note: 'Some source observations are older than 24 hours. Check the evidence before acting.',
    }
  if (
    expected.every((tile) => tile?.observedAt === null) &&
    (!access.fleet || dashboard.mdmDeclarations === undefined)
  ) {
    if (
      liveness !== undefined &&
      [
        liveness.current,
        liveness.stale,
        liveness.neverSeen ?? 0,
        liveness.retired,
      ].some((count) => count > 0)
    )
      return {
        label: 'Observation age unavailable',
        note: 'The fleet read returned device counts without a source observation time.',
      }
    return {
      label: 'No fleet observations yet',
      note: 'No fleet activity has been reported yet.',
    }
  }
  return null
}

function AttentionPanel({
  items,
  coverage,
  retainedSources,
  reportAt,
  snoozes,
  emergency,
}: {
  readonly items: readonly DashboardAttentionItem[]
  readonly coverage: ReturnType<typeof dashboardAttentionCoverage>
  readonly retainedSources: readonly string[]
  readonly reportAt: string | null
  readonly snoozes: ReturnType<typeof useWorkQueueSnoozes>
  readonly emergency: ReturnType<typeof useEmergencyWorkQueue>
}) {
  const attention = items.filter((item) => item.priority < priority.routine)
  const hidden = attention.flatMap((item) => {
    const snooze = snoozes.hidden(item)
    return snooze === undefined ? [] : [{ item, until: snooze.until }]
  })
  const open = attention.filter(
    (item) =>
      snoozes.hidden(item) === undefined &&
      (item.href !== undefined || item.emergencyEventId !== undefined),
  )
  const observations = attention.filter(
    (item) => item.href === undefined && item.emergencyEventId === undefined,
  )
  const renderControl = (item: DashboardAttentionItem) => {
    if (item.emergencyEventId !== undefined) {
      const eventId = item.emergencyEventId
      return emergency.acknowledge === undefined ? null : (
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={emergency.busy}
          onClick={() => emergency.acknowledge?.([eventId])}
        >
          Acknowledge
        </Button>
      )
    }
    return snoozes.enabled ? (
      <SnoozeWork item={item} min={snoozes.min} hide={snoozes.hide} />
    ) : null
  }
  return (
    <section aria-label="Priority work queue">
      <Panel variant="flush">
        <header className="dashboard-panel__header">
          <div>
            <h2 className="ui-panel__title">Needs attention</h2>
          </div>
          <Badge tone={coverage === null ? 'outline' : 'warn'}>
            {coverage?.label ??
              (open.length > 0
                ? 'Review items'
                : hidden.length > 0 || observations.length > 0
                  ? 'Nothing due'
                  : 'No issues recorded')}
          </Badge>
        </header>
        {coverage === null ? null : (
          <p className="dashboard-attention__coverage" role="status">
            {coverage.note}
            {coverage.action === undefined ? null : (
              <>
                {' '}
                <Link to={coverage.action.href}>{coverage.action.label}</Link>
              </>
            )}
          </p>
        )}
        {retainedSources.map((source) => (
          <p
            className="dashboard-attention__coverage"
            key={source}
            role="status"
          >
            {source} could not be refreshed. The last read is retained.
          </p>
        ))}
        {emergency.error && (
          <p className="dashboard-attention__coverage" role="alert">
            The emergency access acknowledgement could not be recorded. Try
            again.
          </p>
        )}
        {open.length > 0 ? (
          <AttentionTable
            caption="Attention findings"
            items={open}
            control={
              snoozes.enabled || emergency.acknowledge !== undefined
                ? renderControl
                : undefined
            }
          />
        ) : coverage === null ? (
          <EmptyState
            icon="circle-check-big"
            title={
              hidden.length > 0
                ? 'No work due'
                : observations.length > 0
                  ? 'No available actions'
                  : 'No direct attention items'
            }
            description={
              hidden.length > 0
                ? 'Snoozed work returns on its due date or when it worsens.'
                : observations.length > 0
                  ? 'The remaining observations have no action available in this session.'
                  : 'Nothing needs action in the current checks.'
            }
          />
        ) : null}
        {open.length === 0 && reportAt !== null && (
          <p className="dashboard-attention__coverage">
            Last report{' '}
            <Timestamp value={{ kind: 'rfc3339', value: reportAt }} />
          </p>
        )}
        {observations.length > 0 && (
          <details className="dashboard-snoozed">
            <summary>Other observations ({observations.length})</summary>
            <AttentionTable caption="Other observations" items={observations} />
          </details>
        )}
        {hidden.length > 0 && (
          <details className="dashboard-snoozed">
            <summary>Snoozed work ({hidden.length})</summary>
            <ul>
              {hidden.map(({ item, until }) => (
                <li key={item.title}>
                  <span>
                    {item.title} · Hidden until{' '}
                    <time dateTime={until}>
                      {new Intl.DateTimeFormat(undefined, {
                        dateStyle: 'medium',
                      }).format(new Date(`${until}T00:00`))}
                    </time>
                  </span>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={() => snoozes.show(item)}
                  >
                    Show again
                  </Button>
                </li>
              ))}
            </ul>
          </details>
        )}
      </Panel>
    </section>
  )
}

function FleetChanges({
  items,
}: {
  readonly items: readonly DashboardAttentionItem[]
}) {
  const changes = items.filter((item) => item.priority === priority.routine)
  if (changes.length === 0) return null
  return (
    <Panel variant="flush">
      <header className="dashboard-panel__header">
        <h2 className="ui-panel__title">Fleet changes</h2>
      </header>
      <AttentionTable caption="Fleet changes" items={changes} />
    </Panel>
  )
}

// Blocking connector issues and failures come before drift. Working or retired
// targets are facts to keep, but not the next task for the operator.
const priority = {
  push: 0,
  failed: 1,
  aggregateFailure: 2,
  connector: 3,
  policy: 4,
  liveness: 5,
  drift: 6,
  routine: 7,
} as const

function latestEvidence(values: readonly (string | null)[]): string | null {
  return values.reduce<string | null>((latest, value) => {
    if (value === null) return latest
    return latest === null || Date.parse(value) > Date.parse(latest)
      ? value
      : latest
  }, null)
}

function dashboardPushExpiry(
  dashboard: FleetDashboard,
  access: DashboardAccess,
  healthReads: ShellHealthReads | undefined,
  now: Date | null,
): PushExpiryDecision {
  return decidePushExpiry(
    access.fleet ? dashboard.mdmPushExpiry : undefined,
    access.fleet || access.pushSetup ? healthReads?.alarms : undefined,
    now,
  )
}

const pushExpiryUrgency: Record<
  NonNullable<PushExpiryDecision['window']>,
  number
> = {
  '60d': 1,
  '30d': 2,
  '14d': 3,
  '7d': 4,
  expired: 5,
}

function pushAttention(
  access: DashboardAccess,
  { evidence: expiry, window }: PushExpiryDecision,
): DashboardAttentionItem | null {
  if (typeof expiry !== 'object' || window === undefined) return null
  const expired = window === 'expired'
  return {
    count: 1,
    detail: expired
      ? 'The push certificate has expired. Renew it to restore contact with managed Apple devices.'
      : `The push certificate expires within ${window.replace('d', ' days')}.`,
    href: access.pushSetup ? '/settings/mdm-onboarding' : undefined,
    icon: 'shield-check',
    observedAt: expiry.observedAt,
    priority: expired ? priority.push : priority.connector,
    snoozeUrgency: pushExpiryUrgency[window],
    source: expiry.source,
    staticObservation: true,
    state: expired ? 'Expired' : 'Expiring',
    title: 'Apple push certificate',
    tone: expired ? 'danger' : 'warn',
  }
}

function pushStatusAttention(
  access: DashboardAccess,
  setupRows: readonly ConnectorRow[],
): DashboardAttentionItem | null {
  if (!access.pushSetup || nextSetupStep(setupRows) !== undefined) return null
  // Expiry has its own shared decision. A non-expiry warning needs the Owner's
  // independently authorised status read, not just a fleet alarm or metadata.
  const row = setupRows.find(({ id }) => id === 'push-certificate')
  if (
    row?.state !== 'attention' ||
    row.expiryState !== undefined ||
    row.action === null ||
    row.evidence === undefined
  )
    return null
  return {
    count: 1,
    detail: row.detail,
    href: row.action.href,
    actionLabel: row.action.label,
    icon: 'shield-check',
    observedAt: row.evidence.at,
    priority: priority.push,
    source: row.evidence.source,
    state: connectorStateLabels.attention,
    title: 'Apple push credential',
    tone: connectorStateTones.attention,
  }
}

function collectDashboardAttentionItems(
  dashboard: FleetDashboard,
  access: DashboardAccess,
  maintenanceDomains: readonly MaintenanceHealthDomain[] | undefined,
  healthReads: ShellHealthReads | undefined,
  pushDecision: PushExpiryDecision,
  setupRows: readonly ConnectorRow[] = [],
  attentionReads?: DashboardAttentionReads,
): readonly DashboardAttentionItem[] {
  const items: DashboardAttentionItem[] = []
  const push = pushAttention(access, pushDecision)
  if (push !== null) items.push(push)
  const pushStatus = pushStatusAttention(access, setupRows)
  if (pushStatus !== null) items.push(pushStatus)
  const requestSources = [
    attentionReads?.catalogue,
    attentionReads?.managedApps,
  ]
  const requestPages = requestSources.flatMap((source) =>
    source?.kind === 'ready' ? [source] : [],
  )
  const pendingRequests = requestPages.reduce(
    (count, { value }) => count + value.count,
    0,
  )
  if (pendingRequests > 0)
    items.push({
      count: pendingRequests,
      countIsLowerBound:
        requestPages.some(({ value }) => value.more) ||
        requestSources.some(
          (source) => source !== undefined && source.kind !== 'ready',
        ),
      detail:
        'Review requests that are still waiting for an approval decision.',
      href: consoleHref(
        'requests',
        undefined,
        attentionReads?.catalogue?.kind === 'ready'
          ? { requestState: 'pending' }
          : undefined,
      ),
      icon: 'download',
      observedAt: latestEvidence(requestPages.map(({ readAt }) => readAt)),
      priority: priority.policy,
      source: 'Software request lists',
      staticObservation: true,
      state: 'Awaiting approval',
      title: 'Software requests awaiting approval',
      tone: 'warn',
    })
  const rollouts = attentionReads?.rollouts
  if (rollouts?.kind === 'ready' && rollouts.value > 0)
    items.push({
      count: rollouts.value,
      detail:
        'A gate halted these configuration rollouts. Review the latest gate and receipt before deciding how to proceed.',
      href: '/library/configuration/rollouts?status=halted',
      actionLabel: 'Review halted rollouts',
      icon: 'triangle-alert',
      observedAt: rollouts.readAt,
      priority: priority.failed,
      source: 'Configuration rollouts',
      staticObservation: true,
      state: 'Halted',
      title: 'Halted configuration rollouts',
      tone: 'danger',
    })
  const remediation = attentionReads?.remediation
  if (remediation?.kind === 'ready' && remediation.value)
    items.push({
      count: 1,
      detail:
        'An operation failure halted automatic remediation. Review the failure halt before resuming.',
      href: consoleHref('remediation'),
      icon: 'triangle-alert',
      observedAt: remediation.readAt,
      priority: priority.aggregateFailure,
      source: 'Remediation settings read',
      staticObservation: true,
      state: 'Halted',
      title: 'Automatic remediation halted',
      tone: 'danger',
    })
  const sinks = healthReads?.notificationSinks
  if (access.notifications && sinks?.kind === 'ready') {
    const paused = sinks.value.filter((sink) => sink.pausedAt !== null)
    const failing = sinks.value.filter(
      (sink) => sink.pausedAt === null && notificationSinkFailing(sink),
    )
    if (paused.length + failing.length > 0)
      items.push({
        count: paused.length + failing.length,
        detail: [
          paused.length > 0 ? `${paused.length} paused.` : null,
          failing.length > 0
            ? `${failing.length} failed after the last success.`
            : null,
        ]
          .filter((part) => part !== null)
          .join(' '),
        href: '/settings/notifications',
        icon: 'triangle-alert',
        observedAt: latestEvidence([
          ...paused.map((sink) => sink.pausedAt),
          ...failing.map((sink) => sink.lastFailureAt),
        ]),
        priority: priority.connector,
        source: 'Notification delivery records',
        state: 'Needs attention',
        title: 'Notification destination',
        tone: 'warn',
      })
  }
  const mdm = access.fleet ? dashboard.mdmDeclarations : undefined
  if (mdm !== undefined && mdm.invalid > 0) {
    const evidence = mdm.firstInvalid
    items.push({
      count: mdm.invalid,
      detail: `${mdm.firstName ?? 'MDM declaration'}${mdm.invalid > 1 ? ` and ${mdm.invalid - 1} more` : ''}. Invalid items reported by active device enrolments.`,
      href: `${consoleHref('mdm-declarations')}?status=invalid`,
      actionLabel: 'View invalid items',
      evidenceHref:
        evidence === undefined
          ? undefined
          : `${deviceRecordHref('enrolment', evidence.enrolmentId, 'compliance', { returnTo: '/#invalid-declarations' })}#${declarationFocusPrefix}${evidence.focusKey}`,
      icon: 'triangle-alert',
      observedAt: evidence?.observedAt ?? mdm.observedAt,
      priority:
        evidence === undefined ? priority.aggregateFailure : priority.failed,
      source: 'MDM declaration status reports on active device enrolments',
      state: 'Invalid',
      title: 'Invalid MDM declarations',
      tone: 'danger',
    })
  }
  const maintenance = access.governance
    ? maintenanceHealthConditions(maintenanceDomains ?? [])
    : []
  if (maintenance.length > 0)
    items.push({
      count: maintenance.length,
      detail: maintenance.map(({ message }) => message).join(' '),
      href: '/settings/system',
      icon: 'triangle-alert',
      observedAt: latestEvidence(
        (maintenanceDomains ?? [])
          .filter(hasCurrentMaintenanceFailure)
          .map(({ lastErrorAt }) => lastErrorAt),
      ),
      priority: priority.connector,
      source: 'Maintenance health and recorded errors',
      state: 'Needs attention',
      title: 'Maintenance health',
      tone: 'warn',
    })
  const outdated = access.fleet ? dashboard.outdatedPackages : undefined
  if (outdated !== undefined && outdated.count > 0)
    items.push({
      count: outdated.count,
      detail: 'Packages with updates available on at least one device.',
      href: '/software?outdated=true',
      icon: 'server',
      observedAt: outdated.observedAt,
      priority: priority.drift,
      source: 'Package inventory roll-ups',
      state: 'Outdated',
      title: 'Outdated package identities',
      tone: 'warn',
    })

  const release = access.updates ? dashboard.agentReleaseMismatch : undefined
  if (release !== undefined && release.count > 0)
    items.push({
      count: release.count,
      detail: dashboardAgentReleaseMismatchDetail,
      href: access.fleet ? dashboardDeviceLists.releaseMismatch : undefined,
      icon: 'download',
      observedAt: release.observedAt,
      priority: priority.drift,
      source: 'Agent inventory and active releases',
      state: 'Behind',
      title: 'Agents behind active release',
      tone: 'info',
    })

  const liveness = access.fleet ? dashboard.liveness : undefined
  if (liveness !== undefined && liveness.stale > 0)
    items.push({
      count: liveness.stale,
      detail: 'Active devices that have not checked in recently.',
      href: dashboardDeviceLists.stale,
      icon: 'monitor',
      observedAt: liveness.observedAt,
      priority: priority.liveness,
      source: 'Agent activity and MDM check-ins',
      state: 'Stale',
      title: 'Stale devices',
      tone: 'warn',
    })
  if (
    liveness !== undefined &&
    liveness.neverSeen !== null &&
    liveness.neverSeen > 0
  )
    items.push({
      count: liveness.neverSeen,
      detail: 'Active devices that have not checked in yet.',
      href: dashboardDeviceLists.neverSeen,
      icon: 'monitor',
      observedAt: liveness.observedAt,
      priority: priority.liveness,
      source: 'Device activity records',
      state: 'Never seen',
      title: 'Devices never seen',
      tone: 'warn',
    })
  if (liveness !== undefined && liveness.retired > 0)
    items.push({
      count: liveness.retired,
      detail: 'Retired devices remain visible in the fleet filter.',
      href: dashboardDeviceLists.retired,
      icon: 'monitor',
      observedAt: liveness.observedAt,
      priority: priority.routine,
      source: 'Device activity records',
      state: 'Retired',
      title: 'Retired devices',
      tone: 'neutral',
    })

  const policy = access.policy ? dashboard.policyDeviation : undefined
  if (policy !== undefined && policy.count > 0) {
    const href = access.fleet ? policyDeviationHref(policy) : undefined
    items.push({
      count: policy.count,
      detail:
        href === undefined
          ? 'Aggregate only. The combined read has no matching device list. Review the evidence by channel.'
          : 'Active devices with a recorded policy deviation.',
      href: href ?? (access.fleet ? consoleHref('mdm-posture') : undefined),
      ...(href === undefined && access.fleet
        ? { actionLabel: 'Investigate MDM posture' }
        : {}),
      ...(href === dashboardDeviceLists.policyReview
        ? { actionLabel: 'Review policy deviations' }
        : {}),
      icon: 'shield-check',
      observedAt: policy.observedAt,
      priority: priority.policy,
      source: 'Homebrew policy and MDM posture',
      state: 'Non-compliant',
      title: 'Policy deviations',
      tone: 'danger',
    })
  }

  const operations = access.operations ? dashboard.operations : undefined
  if (operations !== undefined && operations.running > 0)
    items.push({
      count: operations.running,
      detail: 'Operation targets currently running on the device.',
      href: '/activity?state=active',
      icon: 'activity',
      observedAt: operations.observedAt,
      priority: priority.routine,
      source: 'Operation target records (latest in summary)',
      state: 'Running',
      title: 'Running operation targets',
      tone: 'info',
    })
  if (operations !== undefined && operations.queued > 0)
    items.push({
      count: operations.queued,
      detail: 'Operation targets waiting for progress on the device.',
      href: '/activity?state=active',
      icon: 'activity',
      observedAt: operations.observedAt,
      priority: priority.routine,
      source: 'Operation target records (latest in summary)',
      state: 'Queued',
      title: 'Queued operation targets',
      tone: 'info',
    })
  const completed = operations?.completedFailures
  if (completed !== undefined && completed.count > 0) {
    items.push({
      count: completed.count,
      detail:
        'Operations that finished in the last 24 hours with at least one failed device.',
      href: `/activity?state=completed-with-failures&completedBy=${encodeURIComponent(completed.observedAt)}`,
      icon: 'triangle-alert',
      observedAt: completed.observedAt,
      priority: priority.failed,
      source: 'Operation completion times',
      state: 'Failed',
      title: 'Operations completed with failures',
      tone: 'danger',
    })
  }
  if (operations !== undefined && operations.recentlyFailed > 0) {
    const failure = operations.latestFailure
    const operationId = failure?.operationId ?? null
    items.push({
      count: operations.recentlyFailed,
      detail:
        operationId === null
          ? dashboardFailedOperationTargetsDetail
          : 'Failed targets observed in the last 24 hours. Open the operation with the latest failure to review its current failed targets.',
      href:
        operationId === null
          ? '/activity'
          : `/activity/operations/${encodeURIComponent(operationId)}?state=failed`,
      icon: 'triangle-alert',
      observedAt: failure?.observedAt ?? null,
      ...(operationId === null || !failure?.observedAt
        ? {}
        : { snoozeRevision: failure.observedAt }),
      priority:
        operationId === null ? priority.aggregateFailure : priority.failed,
      source: 'Operation target records (latest failure)',
      state: 'Failed',
      title: 'Recently failed operation targets',
      tone: 'danger',
    })
  }

  return items.sort(
    (left, right) =>
      Number(left.href === undefined) - Number(right.href === undefined) ||
      left.priority - right.priority,
  )
}

const attentionColumns: readonly TableColumn<DashboardAttentionItem>[] = [
  {
    key: 'title',
    header: 'Finding',
    primary: true,
    render: (item) => (
      <span
        className="dashboard-attention__title"
        id={
          item.title === 'Invalid MDM declarations'
            ? 'invalid-declarations'
            : undefined
        }
      >
        <Icon name={item.icon} size={16} />
        {item.title}
      </span>
    ),
    renderSecondary: (item) => (
      <span className="dashboard-attention__detail">
        {item.detail}
        {item.actionLabel === undefined || item.href === undefined ? null : (
          <>
            {' '}
            <DashboardLink href={item.href}>{item.actionLabel}</DashboardLink>
            {item.evidenceHref ? (
              <>
                {' '}
                ·{' '}
                <DashboardLink href={item.evidenceHref}>
                  Open declaration evidence
                </DashboardLink>
              </>
            ) : null}
          </>
        )}
      </span>
    ),
  },
  {
    key: 'state',
    header: 'State',
    render: (item) => <Badge tone={item.tone}>{item.state}</Badge>,
  },
  {
    key: 'count',
    header: 'Count',
    render: (item) => (
      <span className="ui-machine-value">
        {item.count}
        {item.countIsLowerBound ? '+' : ''}
      </span>
    ),
  },
  {
    key: 'source',
    header: 'Observation',
    render: (item) => (
      <Observation
        source={item.source}
        value={item.observedAt}
        showFreshness={item.staticObservation !== true}
      />
    ),
  },
]

function AttentionTable({
  caption,
  items,
  control,
}: {
  readonly caption: string
  readonly items: readonly DashboardAttentionItem[]
  readonly control?: ((item: DashboardAttentionItem) => ReactNode) | undefined
}) {
  return (
    <Table
      caption={caption}
      columns={
        control
          ? [
              ...attentionColumns,
              { key: 'emergencyEventId', header: 'Action', render: control },
            ]
          : attentionColumns
      }
      rows={items}
      rowKey={(item) => item.emergencyEventId ?? item.title}
      rowHref={(item) =>
        item.actionLabel === undefined ? item.href : undefined
      }
      density="dense"
      layout="cards"
    />
  )
}

function LivenessPanel({
  dashboard,
  access,
}: {
  readonly dashboard: FleetDashboard
  readonly access: DashboardAccess
}) {
  const tile = access.fleet ? dashboard.liveness : undefined
  if (tile === undefined)
    return (
      <UnavailableProjectionPanel
        title="Device liveness"
        description="Device liveness is not available for this session."
      />
    )
  return (
    <Panel>
      <header className="dashboard-panel__heading">
        <p className="ui-panel__eyebrow">Fleet observation</p>
        <h2 className="ui-panel__title">Device liveness</h2>
        <p className="dashboard-panel__description">
          Agent activity for devices with an agent, and check-ins for MDM-only
          devices.
        </p>
      </header>
      <dl className="dashboard-breakdown">
        <DashboardBreakdownRow
          href={dashboardDeviceLists.current}
          label="Current"
          value={tile.current}
          management={tile.currentByManagement}
        />
        <DashboardBreakdownRow
          href={dashboardDeviceLists.stale}
          label="Stale"
          value={tile.stale}
          management={tile.staleByManagement}
        />
        <DashboardBreakdownRow
          href={
            tile.neverSeen === null ? undefined : dashboardDeviceLists.neverSeen
          }
          label="Never seen"
          value={tile.neverSeen}
          unavailable="Not tracked yet"
        />
        <DashboardBreakdownRow
          href={dashboardDeviceLists.retired}
          label="Retired"
          value={tile.retired}
        />
      </dl>
      <Observation value={tile.observedAt} />
    </Panel>
  )
}

function DashboardBreakdownRow({
  href,
  label,
  management,
  unavailable,
  value,
}: {
  readonly href?: string
  readonly label: string
  readonly management?: DashboardManagementCounts | undefined
  readonly unavailable?: string
  readonly value: number | null
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        <span className="ui-machine-value">
          {value === null ? (
            unavailable
          ) : href === undefined ? (
            value
          ) : (
            <Link to={href}>{value}</Link>
          )}
        </span>
        {management === undefined ? null : (
          <div className="dashboard-breakdown__management">
            <ManagementCounts counts={management} />
          </div>
        )}
      </dd>
    </div>
  )
}

function OutdatedPanel({
  dashboard,
  access,
}: {
  readonly dashboard: FleetDashboard
  readonly access: DashboardAccess
}) {
  const tile = access.fleet ? dashboard.outdatedPackages : undefined
  if (tile === undefined)
    return (
      <UnavailableProjectionPanel
        title="Outdated packages"
        description="Outdated package data is not available for this session."
      />
    )
  return (
    <Panel>
      <header className="dashboard-panel__heading">
        <p className="ui-panel__eyebrow">Fleet observation</p>
        <h2 className="ui-panel__title">Outdated packages</h2>
        <p className="dashboard-panel__description">
          {dashboardOutdatedPackageListDescription}{' '}
          <Link to="/software?outdated=true">Review outdated packages</Link>
        </p>
      </header>
      {tile.packages.length === 0 ? (
        <EmptyState
          icon="server"
          title="No pending package updates reported"
          description="No devices have reported an outdated package."
        />
      ) : (
        <ul className="dashboard-package-list">
          {tile.packages.map((item) => (
            <li key={`${item.kind}:${item.identity}`}>
              <span className="dashboard-package-list__identity">
                <DashboardIdentifier
                  value={item.identity}
                  href={`/software/packages/${encodeURIComponent(item.kind)}~${encodeURIComponent(item.identity)}?outdated=true`}
                />
              </span>
              <Link
                className="dashboard-package-list__count ui-machine-value"
                to={`/software/packages/${encodeURIComponent(item.kind)}~${encodeURIComponent(item.identity)}?outdated=true`}
              >
                {item.deviceCount} device
                {item.deviceCount === 1 ? '' : 's'}
              </Link>
            </li>
          ))}
        </ul>
      )}
      <Observation value={tile.observedAt} />
    </Panel>
  )
}

function DashboardIdentifier({
  value,
  href,
}: {
  readonly value: string
  readonly href: string
}) {
  const [copied, setCopied] = useState(false)
  return (
    <span className="ui-machine-value">
      <Link to={href}>
        <code>{value}</code>
      </Link>{' '}
      <Button
        variant="ghost"
        size="sm"
        disabled={copied}
        onClick={() => {
          if (navigator.clipboard === undefined) return
          void navigator.clipboard.writeText(value).then(() => setCopied(true))
        }}
      >
        {copied ? 'Package identity copied' : 'Copy package identity'}
      </Button>
    </span>
  )
}

function UnavailableProjectionPanel({
  description,
  title,
}: {
  readonly description: string
  readonly title: string
}) {
  return (
    <Panel>
      <header className="dashboard-panel__heading">
        <p className="ui-panel__eyebrow">Data coverage</p>
        <h2 className="ui-panel__title">{title}</h2>
      </header>
      <EmptyState
        icon="info"
        title={`${title} unavailable`}
        description={description}
      />
    </Panel>
  )
}

function ProjectionSourcesPanel({
  dashboard,
  access,
  pushExpiry,
}: {
  readonly dashboard: FleetDashboard
  readonly access: DashboardAccess
  readonly pushExpiry: PushExpiryDecision['evidence']
}) {
  return (
    <Panel>
      <header className="dashboard-panel__heading">
        <p className="ui-panel__eyebrow">Evidence</p>
        <h2 className="ui-panel__title">Observation sources</h2>
        <p className="dashboard-panel__description">
          Each available figure above carries its newest source observation.
        </p>
      </header>
      <dl className="dashboard-source-list">
        <SourceRow
          label="MDM declarations"
          observedAt={
            access.fleet ? dashboard.mdmDeclarations?.observedAt : undefined
          }
        />
        <SourceRow
          label="APNs certificate"
          showFreshness={false}
          observedAt={
            access.fleet && typeof pushExpiry === 'object'
              ? pushExpiry.observedAt
              : undefined
          }
          source={
            access.fleet && typeof pushExpiry === 'object'
              ? pushExpiry.source
              : undefined
          }
        />
        <SourceRow
          label="Outdated packages"
          observedAt={
            access.fleet ? dashboard.outdatedPackages?.observedAt : undefined
          }
        />
        <SourceRow
          label="Agent release mismatch"
          observedAt={
            access.updates
              ? dashboard.agentReleaseMismatch?.observedAt
              : undefined
          }
        />
        <SourceRow
          label="Device liveness"
          observedAt={access.fleet ? dashboard.liveness?.observedAt : undefined}
        />
        <SourceRow
          label="Policy deviation"
          observedAt={
            access.policy ? dashboard.policyDeviation?.observedAt : undefined
          }
        />
        <SourceRow
          label="Operations"
          observedAt={
            access.operations ? dashboard.operations?.observedAt : undefined
          }
        />
      </dl>
    </Panel>
  )
}

function SourceRow({
  label,
  observedAt,
  showFreshness,
  source,
}: {
  readonly label: string
  readonly observedAt: string | null | undefined
  readonly showFreshness?: boolean | undefined
  readonly source?: string | undefined
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        {observedAt === undefined ? (
          <Badge tone="outline">Unavailable</Badge>
        ) : (
          <Observation
            source={source}
            value={observedAt}
            showFreshness={showFreshness}
          />
        )}
      </dd>
    </div>
  )
}

function MachineValue({
  unavailable,
  value,
}: {
  readonly unavailable?: string
  readonly value: number | null
}) {
  return (
    <span className="ui-machine-value">
      {value === null ? (unavailable ?? 'Unavailable') : value}
    </span>
  )
}

export function dashboardObservationState(
  value: string | null,
  now: Date | null,
): 'current' | 'stale' | 'unknown' {
  if (value === null || now === null) return 'unknown'
  const observed = Date.parse(value)
  if (!Number.isFinite(observed) || observed > now.getTime()) return 'unknown'
  return now.getTime() - observed > 24 * 60 * 60 * 1000 ? 'stale' : 'current'
}

function Observation({
  source,
  value,
  showFreshness = true,
}: {
  readonly source?: string
  readonly value: string | null
  readonly showFreshness?: boolean | undefined
}) {
  const now = useContext(DashboardObservationClock)
  const state = showFreshness
    ? dashboardObservationState(value, now)
    : 'current'
  return (
    <span className={`dashboard-observation dashboard-observation--${state}`}>
      {source === undefined ? null : (
        <span className="dashboard-observation__source">{source}</span>
      )}
      {state === 'stale' ? (
        <Badge tone="warn">Older than 24 hours</Badge>
      ) : null}
      {state === 'unknown' ? <Badge tone="outline">Age unknown</Badge> : null}
      {value === null ? (
        'Source observation unavailable'
      ) : (
        <>
          <span className="dashboard-visually-hidden">
            Source observation as of{' '}
          </span>
          <Timestamp
            now={now ?? undefined}
            value={{ kind: 'rfc3339', value }}
          />
        </>
      )}
    </span>
  )
}
