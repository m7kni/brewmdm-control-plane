import { getControlPlaneNodes } from '../../app/platform-health-api'
import { useLivePage } from '../../lib/use-live-page'
import { record } from '../../lib/wire-json'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { Button } from '@m7kni/ui'
import { ArrowsClockwiseIcon, CopyIcon } from '@phosphor-icons/react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import goNoticesUrl from '../../../third-party/go-notices.txt?url'
import npmNoticesUrl from '../../../third-party/npm-notices.txt?url'
import {
  createOwnerApiClient,
  OwnerApiError,
  type MaintenanceHealthDomain,
} from '../../admin-api'
import type { AvailabilityBaseline } from './availability-baseline-api'
import {
  localWarningMessages,
  type ControlPlaneNode,
  type ControlPlaneNodeWarning,
  type ControlPlaneNodes,
} from './nodes-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  EmptyState,
  PageHeader,
  Panel,
  QueryBoundary,
  StatusWord,
  Table,
  Timestamp,
  type StatusWordStatus,
  type TableColumn,
} from '../../components'
import {
  checkInWarningSentence,
  hasCurrentMaintenanceFailure,
} from '../../lib/maintenance-health'
import { useConsoleQuery } from '../../lib/use-console-query'
import './system.css'

interface SystemSnapshot {
  readonly service: string
  readonly version: string
  readonly health: string
  readonly readiness: string
}

async function readJSON(
  path: string,
  accepted: readonly number[] = [200],
  options?: ConsoleReadOptions,
): Promise<{ httpStatus: number; payload: Record<string, unknown> }> {
  const response = await fetch(path, {
    headers: consolePollHeaders(options?.background),
    credentials: 'same-origin',
    redirect: 'error',
  })
  const payload: unknown = await response.json()
  if (!accepted.includes(response.status) || !record(payload))
    throw new Error('invalid system response')
  return { httpStatus: response.status, payload }
}

export async function loadSystemSnapshot(
  options?: ConsoleReadOptions,
): Promise<SystemSnapshot | null> {
  const [infoResult, health, readiness] = await Promise.allSettled([
    readJSON('/api/v1/system/info', undefined, options),
    readJSON('/healthz', undefined, options),
    readJSON('/readyz', [200, 503], options).then(({ httpStatus, payload }) =>
      httpStatus !== 200 && payload.status === 'ready'
        ? 'unavailable'
        : payload.status,
    ),
  ])
  if (infoResult.status === 'rejected')
    throw new Error('invalid system response')
  const info = infoResult.value.payload
  if (typeof info.service !== 'string' || typeof info.version !== 'string')
    throw new Error('invalid system response')
  if (info.service === '' && info.version === '') return null
  return {
    service: info.service,
    version: info.version,
    health:
      health.status === 'fulfilled' &&
      typeof health.value.payload.status === 'string'
        ? health.value.payload.status
        : 'unavailable',
    readiness:
      readiness.status === 'fulfilled' && typeof readiness.value === 'string'
        ? readiness.value
        : 'unavailable',
  }
}

export type StatusReading = {
  readonly status: StatusWordStatus
  readonly note: string
}

/** Liveness reads OK only when the service says so; anything else is a fault. */
export function livenessReading(value: string): StatusReading {
  return {
    status: value === 'ok' ? 'ok' : 'fail',
    note: `Liveness: ${value}`,
  }
}

/**
 * Readiness that cannot be read is unknown (INFO), never a pass. A service that
 * answers not ready is a warning, because it is up but not taking work.
 */
export function readinessReading(value: string): StatusReading {
  if (value === 'ready') return { status: 'ok', note: 'Readiness: ready' }
  if (value === 'unavailable')
    return { status: 'info', note: 'Readiness: unavailable' }
  return { status: 'warn', note: `Readiness: ${value}` }
}

/** These pages say a passing check is healthy, not that something succeeded. */
export function healthyReading<Reading extends StatusReading>(
  reading: Reading,
) {
  return reading.status === 'ok' ? { ...reading, label: 'Healthy' } : reading
}

export function SystemPage() {
  const [refresh, setRefresh] = useState(0)
  const [copyMessage, setCopyMessage] = useState<{
    readonly kind: 'success' | 'error'
    readonly text: string
  } | null>(null)
  const snapshotQuery = useConsoleQuery<SystemSnapshot | null>({
    key: `system-snapshot-${refresh}`,
    load: () => loadSystemSnapshot(),
    poll: loadSystemSnapshot,
    missing: 'Version, health and readiness',
  })

  async function copyVersion(version: string) {
    setCopyMessage(null)
    try {
      if (navigator.clipboard === undefined)
        throw new Error('clipboard unavailable')
      await navigator.clipboard.writeText(version)
      setCopyMessage({ kind: 'success', text: 'Version copied.' })
    } catch {
      setCopyMessage({
        kind: 'error',
        text: 'Version could not be copied. Select the version text and copy it manually.',
      })
    }
  }

  return (
    <section className="console-page system-page" aria-label="System">
      <PageHeader
        eyebrow="Settings"
        title="System"
        description="The control plane's version, service and maintenance health, and readiness."
        actions={
          <Button
            variant="outline"
            onClick={() => setRefresh((value) => value + 1)}
          >
            <ArrowsClockwiseIcon aria-hidden="true" />
            Refresh
          </Button>
        }
      />
      {snapshotQuery.lastRead && (
        <p>
          Last read{' '}
          <Timestamp
            value={{
              kind: 'rfc3339',
              value: snapshotQuery.lastRead.toISOString(),
            }}
          />
          .
        </p>
      )}
      <QueryBoundary
        state={snapshotQuery.state}
        subject="system status"
        empty={{
          when: (data) => data === null,
          view: (
            <EmptyState
              title="System details are not published"
              description="This control plane has not published version and health metadata yet."
            />
          ),
        }}
        onRetry={() => setRefresh((value) => value + 1)}
      >
        {(snapshot) =>
          snapshot === null ? null : (
            <Panel>
              <header className="ui-panel__header">
                <div className="ui-panel__heading">
                  <p className="ui-panel__eyebrow">System</p>
                  <h2 className="ui-panel__title">Control plane</h2>
                </div>
              </header>
              <dl className="system-summary">
                <div>
                  <dt>Service</dt>
                  <dd>{snapshot.service}</dd>
                </div>
                <div>
                  <dt>Version</dt>
                  <dd>
                    <code className="ui-machine-value">{snapshot.version}</code>{' '}
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => void copyVersion(snapshot.version)}
                    >
                      <CopyIcon aria-hidden="true" />
                      Copy version
                    </Button>
                    {copyMessage === null ? null : (
                      <span
                        className={
                          copyMessage.kind === 'error'
                            ? 'ui-text-danger'
                            : undefined
                        }
                        role={copyMessage.kind === 'error' ? 'alert' : 'status'}
                      >
                        {copyMessage.text}
                      </span>
                    )}
                  </dd>
                </div>
                <div>
                  <dt>Server process</dt>
                  <dd>
                    <StatusWord
                      {...healthyReading(livenessReading(snapshot.health))}
                    />
                  </dd>
                </div>
                <div>
                  <dt>Readiness</dt>
                  <dd>
                    <StatusWord
                      {...healthyReading(readinessReading(snapshot.readiness))}
                    />
                  </dd>
                </div>
              </dl>
              <p>
                Server process and readiness checks do not report background
                maintenance health.
              </p>
            </Panel>
          )
        }
      </QueryBoundary>
      <ControlPlaneNodesPanel refresh={refresh} />
      <AvailabilityBaselinePanel refresh={refresh} />
      <MaintenanceHealthPanel refresh={refresh} />
      <ThirdPartyNoticesPanel />
    </section>
  )
}

function ThirdPartyNoticesPanel() {
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Licences</p>
          <h2 className="ui-panel__title">Third-party notices</h2>
        </div>
      </header>
      <p>The licences of the open source software this control plane ships.</p>
      <ul>
        <li>
          <a href={goNoticesUrl} target="_blank" rel="noreferrer">
            Server software notices
          </a>
        </li>
        <li>
          <a href={npmNoticesUrl} target="_blank" rel="noreferrer">
            Console software and font notices
          </a>
        </li>
      </ul>
    </Panel>
  )
}

/**
 * A node whose heartbeat has stopped reads as a fault whatever state it last
 * recorded: its row stays until it is removed, and it is serving nothing.
 */
export function nodeStateReading(
  node: Pick<ControlPlaneNode, 'state' | 'live'>,
): StatusReading {
  if (!node.live) return { status: 'fail', note: 'Not responding' }
  if (node.state === 'serving') return { status: 'ok', note: 'Serving' }
  if (node.state === 'starting') return { status: 'info', note: 'Starting' }
  return { status: 'warn', note: 'Stopping' }
}

const nodeWarningText: Record<ControlPlaneNodeWarning, string> = {
  ...localWarningMessages,
  'mixed-release':
    'Nodes are running different releases. This is expected during an upgrade and clears when every node runs the new release.',
  'configuration-differs':
    'A node started with configuration that differs from the others. Give every node the same start-up settings, then restart the node marked below.',
  'no-lease-holder':
    'No node holds the maintenance lease, so scheduled work is not running.',
  'superseded-waiting':
    'A node on an older release is still serving while a newer release waits to take over.',
  'storage-not-verified':
    'The node that answered has not been able to check its package bucket, so it takes no uploads and serves only the packages it has a copy of. Check the bucket and its keys in Package storage.',
}

export function nodeWarningSentence(warning: ControlPlaneNodeWarning): string {
  return nodeWarningText[warning]
}

const nodeColumns: readonly TableColumn<ControlPlaneNode>[] = [
  {
    key: 'hostLabel',
    header: 'Host',
    primary: true,
    render: (node) => (
      <>
        {node.hostLabel}
        {node.live && !node.configurationMatches ? (
          <>
            {' '}
            <StatusWord status="warn" note="Configuration differs" />
          </>
        ) : null}
      </>
    ),
  },
  {
    key: 'releaseVersion',
    header: 'Release',
    render: (node) => (
      <code className="ui-machine-value">{node.releaseVersion}</code>
    ),
  },
  {
    key: 'state',
    header: 'State',
    render: (node) => (
      <StatusWord {...healthyReading(nodeStateReading(node))} />
    ),
  },
  {
    key: 'lastSeenAt',
    header: 'Last seen',
    render: (node) => (
      <Timestamp value={{ kind: 'rfc3339', value: node.lastSeenAt }} />
    ),
  },
  {
    key: 'holdsMaintenanceLease',
    header: 'Scheduled work',
    render: (node) => (node.holdsMaintenanceLease ? 'Runs on this node' : '—'),
  },
]

/** One row per node and the warnings in words; one node shows one row and no warning. */
export function ControlPlaneNodesView({
  view,
}: {
  readonly view: ControlPlaneNodes
}) {
  return (
    <>
      {view.refusedDeviceCount !== undefined && (
        <StatusWord
          status="warn"
          note={checkInWarningSentence(view.refusedDeviceCount)}
        />
      )}
      {view.warnings.length === 0 ? null : (
        <ul className="system-node-warnings">
          {view.warnings.map((warning) => (
            <li key={warning}>
              <StatusWord status="warn" note={nodeWarningSentence(warning)} />
            </li>
          ))}
        </ul>
      )}
      <Table
        caption="Control plane nodes"
        columns={nodeColumns}
        rows={view.nodes}
        rowKey={(node) => node.nodeId}
        empty="No node has registered yet."
      />
      <p>
        Check free space on the database host and the age of the latest
        successful backup in your storage and backup tools. These checks are
        outside the server’s view.
      </p>
    </>
  )
}

function ControlPlaneNodesPanel({ refresh }: { readonly refresh: number }) {
  const { hasCapability } = useCapabilities()
  const canRead = hasCapability('governance.read')
  const [result, setResult] = useState<{
    readonly refresh: number
    readonly view: ControlPlaneNodes | null
  } | null>(null)

  const live = useLivePage(
    canRead && result?.refresh === refresh,
    (options) => getControlPlaneNodes(options),
    (value) => setResult({ refresh, view: value }),
    () => setResult({ refresh, view: null }),
    refresh,
  )
  useEffect(() => {
    if (!canRead) return
    let active = true
    void createOwnerApiClient()
      .controlPlaneNodes.read()
      .then((view) => {
        if (active) setResult({ refresh, view })
      })
      .catch(() => {
        if (active) setResult({ refresh, view: null })
      })
    return () => {
      active = false
    }
  }, [canRead, refresh])

  const current = result?.refresh === refresh ? result : null
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">System</p>
          <h2 className="ui-panel__title">Control plane nodes</h2>
        </div>
      </header>
      {live.status && <p>{live.status}</p>}
      {!canRead ? (
        <p>Governance read access required.</p>
      ) : current === null ? (
        <p role="status">Loading control plane nodes…</p>
      ) : current.view === null ? (
        <p role="alert">
          Control plane nodes unavailable. Check the server logs and confirm
          that the server can write to the primary database, then refresh.
        </p>
      ) : (
        <ControlPlaneNodesView view={current.view} />
      )}
    </Panel>
  )
}

export function formatBaselineAge(ageSeconds: number): string {
  const days = Math.floor(ageSeconds / 86400)
  if (days >= 1) return `${days} day${days === 1 ? '' : 's'}`
  const hours = Math.floor(ageSeconds / 3600)
  return `${hours} hour${hours === 1 ? '' : 's'}`
}

// An embedded baseline ships inside this control plane and is never checked upstream, so its
// copy says how old the answer is rather than implying a refresh that failed.
export function availabilityBaselineReading(
  baseline: AvailabilityBaseline,
): StatusReading {
  const age = formatBaselineAge(baseline.ageSeconds)
  const origin = baseline.embedded
    ? 'Embedded in this release, not checked upstream'
    : 'Published baseline'
  if (baseline.freshnessState === 'fresh')
    return { status: 'ok', note: `${origin}. Current, ${age} old.` }
  if (baseline.freshnessState === 'stale')
    return {
      status: 'warn',
      note: `${origin}. Stale, ${age} old. Upgrade to a release with a newer index.`,
    }
  if (baseline.freshnessState === 'invalid')
    return {
      status: 'fail',
      note: `${origin}. Invalid: its source date is in the future. Authoring treats availability as unknown.`,
    }
  if (baseline.freshnessState === 'expired')
    return {
      status: 'fail',
      note: `${origin}. Expired, ${age} old. Authoring treats availability as unknown.`,
    }
  return { status: 'info', note: `${origin}. Partial.` }
}

function AvailabilityBaselinePanel({ refresh }: { readonly refresh: number }) {
  const { hasCapability } = useCapabilities()
  const canRead = hasCapability('catalogue.requests.read')
  const [result, setResult] = useState<{
    readonly refresh: number
    readonly baseline: AvailabilityBaseline | null
    readonly failed: boolean
  } | null>(null)

  useEffect(() => {
    if (!canRead) return
    let active = true
    void createOwnerApiClient()
      .availabilityBaseline.read()
      .then((baseline) => {
        if (active) setResult({ refresh, baseline, failed: false })
      })
      .catch((error: unknown) => {
        const missing = error instanceof OwnerApiError && error.status === 404
        if (active) setResult({ refresh, baseline: null, failed: !missing })
      })
    return () => {
      active = false
    }
  }, [canRead, refresh])

  const current = result?.refresh === refresh ? result : null
  const baseline = current?.baseline ?? null
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">System</p>
          <h2 className="ui-panel__title">Package availability index</h2>
        </div>
      </header>
      {!canRead ? (
        <p>Catalogue read access required.</p>
      ) : current === null ? (
        <p role="status">Loading availability index…</p>
      ) : current.failed ? (
        <p role="alert">Availability index unavailable. Refresh to retry.</p>
      ) : baseline === null ? (
        <p>
          No availability index is active. This release carries none that is
          current enough to use, so package availability reads as unknown.
        </p>
      ) : (
        <dl className="system-summary">
          <div>
            <dt>State</dt>
            <dd>
              <StatusWord
                {...healthyReading(availabilityBaselineReading(baseline))}
              />
            </dd>
          </div>
          <div>
            <dt>Built</dt>
            <dd>
              <Timestamp
                value={{ kind: 'rfc3339', value: baseline.generatedAt }}
              />
            </dd>
          </div>
          <div>
            <dt>Source as of</dt>
            <dd>
              <Timestamp
                value={{ kind: 'rfc3339', value: baseline.sourceAsOf }}
              />
            </dd>
          </div>
          <div>
            <dt>Digest</dt>
            <dd>
              <code className="ui-machine-value">{baseline.payloadDigest}</code>
            </dd>
          </div>
        </dl>
      )}
    </Panel>
  )
}

type MaintenanceSummary = Readonly<{
  state: 'attention' | 'incomplete' | 'clear'
  details: readonly string[]
}>

export function summarizeMaintenanceHealth(
  domains: readonly MaintenanceHealthDomain[],
): MaintenanceSummary {
  const attention: string[] = []
  const incomplete: string[] = []
  for (const domain of domains) {
    const label = domain.domain.replaceAll('_', ' ')
    const signals: string[] = []
    if (domain.dueState === 'overdue') signals.push('overdue')
    if (domain.leaseState === 'expired') signals.push('lease expired')
    if (hasCurrentMaintenanceFailure(domain))
      signals.push(domain.lastErrorClass.replaceAll('-', ' '))
    if (domain.backlogState === 'possible') signals.push('possible backlog')
    if (signals.length > 0) attention.push(`${label}: ${signals.join('; ')}`)
    else if (domain.dueState === 'unknown')
      incomplete.push(`${label}: schedule unknown`)
  }
  if (attention.length > 0)
    return { state: 'attention', details: [...attention, ...incomplete] }
  if (incomplete.length > 0) return { state: 'incomplete', details: incomplete }
  return { state: 'clear', details: [] }
}

export function maintenanceReading(summary: MaintenanceSummary): StatusReading {
  if (summary.state === 'attention')
    return { status: 'fail', note: 'Attention needed' }
  if (summary.state === 'incomplete')
    return { status: 'warn', note: 'Status incomplete' }
  return { status: 'ok', note: 'No attention signals' }
}

// What the panel says once health is read. A source nobody set up is named, and
// is neither a warning nor an unfinished reading.
export function MaintenanceSignals({
  domains,
}: {
  readonly domains: readonly MaintenanceHealthDomain[]
}) {
  const summary = summarizeMaintenanceHealth(domains)
  const notSetUp = domains.filter(
    (domain) => domain.dueState === 'not-configured',
  )
  return (
    <>
      {summary.details.length > 0 ? (
        <section aria-labelledby="system-attention-heading">
          <h3 id="system-attention-heading">Maintenance signals</h3>
          <ul>
            {summary.details.map((detail) => (
              <li key={detail}>{detail}</li>
            ))}
          </ul>
        </section>
      ) : null}
      {notSetUp.map((domain) => (
        <p key={domain.domain}>
          {domain.domain.replaceAll('_', ' ')}: not set up
        </p>
      ))}
    </>
  )
}

function MaintenanceHealthPanel({ refresh }: { readonly refresh: number }) {
  const { hasCapability } = useCapabilities()
  const canRead = hasCapability('governance.read')
  const [result, setResult] = useState<{
    readonly refresh: number
    readonly domains: readonly MaintenanceHealthDomain[] | null
    readonly failed: boolean
  } | null>(null)

  const live = useLivePage(
    canRead && result?.refresh === refresh,
    (options) => createOwnerApiClient().getMaintenanceHealth(options),
    (value) => setResult({ refresh, domains: value.domains, failed: false }),
    () => setResult({ refresh, domains: null, failed: true }),
    refresh,
  )
  useEffect(() => {
    if (!canRead) return
    let active = true
    void createOwnerApiClient()
      .getMaintenanceHealth()
      .then((value) => {
        if (active)
          setResult({ refresh, domains: value.domains, failed: false })
      })
      .catch(() => {
        if (active) setResult({ refresh, domains: null, failed: true })
      })
    return () => {
      active = false
    }
  }, [canRead, refresh])

  const current = result?.refresh === refresh ? result : null
  const summary =
    current?.domains == null
      ? null
      : summarizeMaintenanceHealth(current.domains)
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">System</p>
          <h2 className="ui-panel__title">Maintenance</h2>
        </div>
      </header>
      {live.status && <p>{live.status}</p>}
      <dl className="system-summary">
        <div>
          <dt>Maintenance health</dt>
          <dd>
            {!canRead ? (
              'Governance read access required.'
            ) : current?.failed ? (
              <span role="alert">
                Maintenance health unavailable. Refresh to retry.
              </span>
            ) : summary === null ? (
              <span role="status">Loading maintenance health…</span>
            ) : (
              <StatusWord {...healthyReading(maintenanceReading(summary))} />
            )}
          </dd>
        </div>
      </dl>
      {current?.domains != null ? (
        <MaintenanceSignals domains={current.domains} />
      ) : null}
      {canRead && summary !== null ? (
        <Link to="/settings/governance">View maintenance details</Link>
      ) : null}
    </Panel>
  )
}
