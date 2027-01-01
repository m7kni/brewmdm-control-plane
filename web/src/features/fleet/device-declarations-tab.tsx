import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link } from 'react-router'
import { Input } from '@m7kni/ui'

import {
  createOwnerApiClient,
  OwnerApiError,
  type MaintenanceJob,
  type MDMDeclarativeChannel,
  type MDMDeclarativeFact,
  type MDMDeclarationState,
  type MDMDeviceRead,
} from '../../admin-api'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  Panel,
  Table,
  IdentifierCopy,
  Timestamp,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { correlatedMDMEnrolmentId } from '../mdm-configuration/load-device-mdm-identity'
import {
  unverifiedPairMessage,
  type EnrolmentQueueRequests,
} from '../device-record/paired-enrolment-write'
import { TypedDeviceFacts } from './typed-device-facts'
import { AgentPackageStatusPanel } from './agent-package-status-panel'
import { MDMCommandReceiptLink } from '../mdm-enrolments/MDMCommandHistory'
import {
  queueDeclarativeSync,
  unknownSyncOutcome,
} from '../mdm-enrolments/mdm-queue-outcome'

import {
  isMigrationProgressPath,
  MigrationProgressPanel,
} from './migration-progress'

const ownerApi = createOwnerApiClient()

export function DeviceDeclarationsTab({
  deviceId,
  expectedEnrolmentId,
  view = 'delivery',
  queueRequests,
}: {
  readonly deviceId: string
  readonly expectedEnrolmentId?: string
  readonly view?: 'delivery' | 'facts'
  readonly queueRequests?: EnrolmentQueueRequests
}) {
  const session = useCapabilities()
  const [snapshot, setSnapshot] = useState<{
    read: MDMDeviceRead
    session: object
  } | null>(null)
  const read =
    snapshot?.session === session.sessionIdentity ? snapshot.read : null
  const [loading, setLoading] = useState(true)
  const [failure, setFailure] = useState<OwnerApiError | null>(null)
  const [selectedChannel, setSelectedChannel] = useState<string | null>(null)
  const [receipt, setReceipt] = useState<{
    deviceId: string
    session: object
    enrolmentId: string
    commandUuid: string
  } | null>(null)
  const channelPanelId = useId()
  const channelTabRefs = useRef<Array<HTMLButtonElement | null>>([])
  const requestGeneration = useRef(0)
  const load = useCallback(async () => {
    const generation = ++requestGeneration.current
    setLoading(true)
    setFailure(null)
    setSnapshot(null)
    try {
      const value = await ownerApi.getDeviceMDM(deviceId)
      if (generation !== requestGeneration.current) return
      setSnapshot({ read: value, session: session.sessionIdentity })
      setSelectedChannel((current) =>
        current !== null &&
        value.mdm.declarative.channels.some(
          (channel) => channel.enrolmentId === current,
        )
          ? current
          : (value.mdm.declarative.channels[0]?.enrolmentId ?? null),
      )
    } catch (error) {
      if (generation !== requestGeneration.current) return
      setFailure(error instanceof OwnerApiError ? error : new OwnerApiError())
    } finally {
      if (generation === requestGeneration.current) setLoading(false)
    }
  }, [deviceId, session.sessionIdentity])
  const invalidateRequests = useCallback(() => {
    requestGeneration.current++
  }, [])

  useEffect(() => {
    const scheduledGeneration = requestGeneration.current
    void Promise.resolve().then(() => {
      if (scheduledGeneration === requestGeneration.current) void load()
    })
    return invalidateRequests
  }, [invalidateRequests, load])
  if (loading) return <DataLoadingState label="Loading declarations" rows={5} />
  if (failure !== null)
    return <WholeReadUnavailable failure={failure} retry={load} />
  if (
    read === null ||
    read.deviceId !== deviceId ||
    (expectedEnrolmentId !== undefined &&
      correlatedMDMEnrolmentId(read.mdm) !== expectedEnrolmentId)
  )
    return <WholeReadUnavailable retry={load} />
  if (read.mdm.declarative.status === 'unavailable')
    return (
      <Panel>
        <h2>No MDM channel linked</h2>
        <p>
          This Mac's MDM enrolment is not linked to this agent-managed device
          yet.
          {consoleLinkVisible('mdm-enrolments', session) ? (
            <>
              {' '}
              Review uncorrelated channels in{' '}
              <Link to={consoleHref('mdm-enrolments')}>
                MDM-only enrolments
              </Link>
              .
            </>
          ) : null}
        </p>
      </Panel>
    )

  const channels = read.mdm.declarative.channels
  const channel =
    channels.find((item) => item.enrolmentId === selectedChannel) ?? null
  if (channel === null)
    return (
      <Panel>
        <p className="fleet-muted">No declarative channels are available.</p>
      </Panel>
    )
  const selectedChannelIndex = channels.findIndex(
    (item) => item.enrolmentId === channel.enrolmentId,
  )
  const selectedChannelTabId = `${channelPanelId}-tab-${selectedChannelIndex}`
  const selectAndFocusChannel = (index: number) => {
    const item = channels[index]
    if (item === undefined) return
    setSelectedChannel(item.enrolmentId)
    channelTabRefs.current[index]?.focus()
  }
  return (
    <section
      className="device-declarations-tab"
      aria-labelledby="declarative-management"
    >
      <header className="fleet-section__header">
        <div>
          <h2 id="declarative-management" className="fleet-section__title">
            {view === 'facts'
              ? 'Reported declarative facts'
              : 'Declarative device management'}
          </h2>
          <p className="fleet-muted">
            {view === 'facts'
              ? 'Browse the status and inventory observations for this channel.'
              : 'Drift shows the device report. Receipts show what the server sent.'}
          </p>
        </div>
        <Button variant="secondary" onClick={() => void load()}>
          Refresh declarations
        </Button>
      </header>
      <div
        role="tablist"
        className="console-navigation__tabs device-declarations-tab__scope-tabs"
        aria-label="Declarative channels"
      >
        {channels.map((item, index) => (
          <button
            key={item.enrolmentId}
            ref={(element) => {
              channelTabRefs.current[index] = element
            }}
            id={`${channelPanelId}-tab-${index}`}
            type="button"
            role="tab"
            className={
              item.enrolmentId === channel.enrolmentId
                ? 'console-navigation__tab-link console-navigation__tab-link--active'
                : 'console-navigation__tab-link'
            }
            aria-selected={item.enrolmentId === channel.enrolmentId}
            aria-controls={channelPanelId}
            tabIndex={item.enrolmentId === channel.enrolmentId ? 0 : -1}
            onClick={() => setSelectedChannel(item.enrolmentId)}
            onKeyDown={(event) => {
              const lastIndex = channels.length - 1
              const nextIndex =
                event.key === 'ArrowRight'
                  ? (index + 1) % channels.length
                  : event.key === 'ArrowLeft'
                    ? (index - 1 + channels.length) % channels.length
                    : event.key === 'Home'
                      ? 0
                      : event.key === 'End'
                        ? lastIndex
                        : null
              if (nextIndex === null) return
              event.preventDefault()
              selectAndFocusChannel(nextIndex)
            }}
          >
            {channelLabel(item, channels)}
          </button>
        ))}
      </div>
      <div
        id={channelPanelId}
        role="tabpanel"
        aria-labelledby={selectedChannelTabId}
      >
        {receipt?.deviceId === deviceId &&
        receipt.session === session.sessionIdentity &&
        receipt.enrolmentId === channel.enrolmentId ? (
          <p role="status">
            Sync request accepted.{' '}
            <MDMCommandReceiptLink
              enrolmentId={receipt.enrolmentId}
              commandUuid={receipt.commandUuid}
            />
          </p>
        ) : null}
        {view === 'facts' ? (
          <>
            <TypedDeviceFacts facts={channel.deviceFacts} />
            <ExchangeStatus facts={channel.statusFacts} />
            <FactTable key={channel.enrolmentId} channel={channel} />
          </>
        ) : (
          <>
            <DeclarationDrift channel={channel} />
            <ChannelSummary
              key={channel.enrolmentId}
              channel={channel}
              queueRequests={queueRequests}
              canSync={session.hasCapability('mdm.remote-operations')}
              onSyncStart={() => setReceipt(null)}
              reload={async (commandUuid) => {
                if (channel.channel === 'device' && commandUuid !== undefined)
                  setReceipt({
                    deviceId,
                    session: session.sessionIdentity,
                    enrolmentId: channel.enrolmentId,
                    commandUuid,
                  })
                await load()
              }}
            />
            <ReceiptTable channel={channel} />
            <AgentPackageStatusPanel
              packages={channel.agentPackages}
              truncated={channel.agentPackagesTruncated === true}
            />
            <BetaProgrammeStatus facts={channel.statusFacts} />
            <MigrationProgressPanel channel={channel} />
          </>
        )}
      </div>
    </section>
  )
}

function WholeReadUnavailable({
  failure,
  retry,
}: {
  readonly failure?: OwnerApiError
  readonly retry: () => Promise<void>
}) {
  const requestId = failure?.failure?.cause.requestId
  return (
    <DataErrorState
      subject="declarations"
      statusCode={failure?.status ?? undefined}
      failure={failure?.failure ?? undefined}
      unchanged={
        requestId === null || requestId === undefined
          ? 'The complete declaration read is unavailable. No stale tables are shown.'
          : `The complete declaration read is unavailable (request ${requestId}). No stale tables are shown.`
      }
      action={
        <Button variant="outline" size="sm" onClick={() => void retry()}>
          Try again
        </Button>
      }
    />
  )
}

const maintenanceJobLabels: Record<MaintenanceJob, string> = {
  'status-subscriptions': 'status subscriptions',
  'app-configuration': 'app configuration',
  'enterprise-verification': 'app installation check',
  'push-rewake': 'push reminder',
}

export function ChannelSummary({
  channel,
  reload,
  canOperate = true,
  canSync = canOperate,
  queueRequests,
  sendSync,
  onSyncStart,
}: {
  readonly channel: MDMDeclarativeChannel
  readonly reload: (commandUuid?: string) => Promise<void>
  readonly canOperate?: boolean
  readonly canSync?: boolean
  readonly queueRequests?: EnrolmentQueueRequests
  readonly sendSync?: (
    enrolmentId: string,
    requestKey: string,
  ) => Promise<string>
  readonly onSyncStart?: () => void
}) {
  const [mutating, setMutating] = useState<'enable' | 'sync' | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [enableConfirmationOpen, setEnableConfirmationOpen] = useState(false)
  const [localQueueRequests] = useState<EnrolmentQueueRequests>(() => new Map())
  const requests = queueRequests ?? localQueueRequests
  const [syncMessage, setSyncMessage] = useState<{
    requests: EnrolmentQueueRequests
    message: string
  } | null>(null)
  const syncGeneration = useRef(0)
  useLayoutEffect(
    () => () => {
      syncGeneration.current++
    },
    [requests, channel.enrolmentId, canSync],
  )
  const syncAvailable =
    canSync && channel.enabled && !channel.preSyncRefusal.refused
  const reportSync = async () => {
    if (!syncAvailable || mutating !== null) return
    const generation = syncGeneration.current
    const current = () => generation === syncGeneration.current
    const { enrolmentId } = channel
    setMutating('sync')
    setMessage(null)
    setSyncMessage(null)
    onSyncStart?.()
    const show = (message: string) => {
      if (current()) setSyncMessage({ requests, message })
    }
    try {
      const result = await queueDeclarativeSync(
        requests,
        enrolmentId,
        (requestKey) =>
          sendSync
            ? sendSync(enrolmentId, requestKey)
            : ownerApi.syncDeclarativeManagement(enrolmentId, requestKey),
      )
      if (!current()) return
      if (result.kind === 'queued') {
        try {
          await reload(result.commandUuid)
        } catch {
          show('Sync request accepted. The channel could not be refreshed.')
        }
      } else if (result.kind === 'unknown') show(unknownSyncOutcome)
      else if (result.kind === 'unverified') show(unverifiedPairMessage)
      else if (result.kind === 'refused')
        show(declarationsRefusalMessage(result.error))
    } finally {
      setMutating(null)
    }
  }
  const enable = async () => {
    setMutating('enable')
    setMessage(null)
    setSyncMessage(null)
    try {
      await ownerApi.enableDeclarativeManagement(channel.enrolmentId)
      await reload()
    } catch (error) {
      setMessage(declarationsRefusalMessage(error))
    } finally {
      setMutating(null)
    }
  }
  const refusal = channel.preSyncRefusal.refused
    ? channel.preSyncRefusal.reason
    : null
  const canEnable =
    !channel.enabled && (refusal === null || refusal === 'not-enabled')
  const stuck = stuckDeliveryStage(channel.receipts)
  return (
    <Panel>
      <dl className="fleet-summary" aria-label="Declarative channel summary">
        <Fact
          label="Channel drift"
          value={
            <>
              <Status value={channel.drift} /> {channel.drift}
            </>
          }
        />
        <Fact
          label="Supervision"
          value={
            channel.supervisionKnown
              ? channel.supervised
                ? 'supervised'
                : 'unsupervised'
              : 'unknown'
          }
        />
        <Fact label="Assigned" value={String(channel.assignedCount)} />
        <Fact
          label="Last report"
          value={
            channel.lastReportAt === null ? (
              'Not reported'
            ) : (
              <Timestamp
                value={{ kind: 'rfc3339', value: channel.lastReportAt }}
              />
            )
          }
        />
        {channel.statusEntriesDropped === undefined ? null : (
          <Fact
            label="Left out of reports"
            value={`${channel.statusEntriesDropped} entries since the last full report`}
          />
        )}
        <Fact
          label="Enabled"
          value={
            channel.enabled ? (
              channel.enabledAt === null ? (
                'enabled'
              ) : (
                <>
                  <Timestamp
                    value={{ kind: 'rfc3339', value: channel.enabledAt }}
                  />
                  {channel.enabledBy === null ? null : (
                    <>
                      {' '}
                      by {channel.enabledByDisplayName ?? 'Name unavailable'}
                    </>
                  )}
                </>
              )
            ) : (
              'not enabled'
            )
          }
        />
      </dl>
      {refusal === null ? null : (
        <p className="fleet-muted" role="status">
          <Badge tone="warn">WARN</Badge> {preSyncRefusalText(refusal)}
        </p>
      )}
      {channel.maintenanceRetries?.map((job) => (
        <p key={job} className="fleet-muted" role="status">
          <Badge tone="warn">WARN</Badge> This server could not complete the{' '}
          {maintenanceJobLabels[job]} for this enrolment. It will retry
          automatically.
        </p>
      ))}
      {channel.manifestRecomputeFailedAt === null ? null : (
        <p className="fleet-muted" role="status">
          {channel.manifestEvaluationKind === 'stale-answer'
            ? 'The device received a stale manifest'
            : channel.manifestEvaluationKind === 'evaluation-failed'
              ? 'Manifest evaluation failed'
              : 'An unresolved manifest evaluation was recorded'}{' '}
          <Timestamp
            value={{
              kind: 'rfc3339',
              value: channel.manifestRecomputeFailedAt,
            }}
          />
        </p>
      )}
      {stuck !== null && channel.enabled && !channel.preSyncRefusal.refused ? (
        <p className="fleet-muted" role="status">
          <Badge tone="warn">WARN</Badge> The latest declaration sync was{' '}
          {stuck === 'parked'
            ? 'parked by the server'
            : 'refused by the device'}
          . Retry delivery is transport recovery: it queues a fresh sync for
          this device without editing any assignment.{' '}
          {syncAvailable ? (
            <Button
              variant="secondary"
              disabled={mutating !== null}
              onClick={() => void reportSync()}
            >
              {mutating === 'sync'
                ? 'Retrying delivery…'
                : 'Retry delivery (transport recovery)'}
            </Button>
          ) : null}
        </p>
      ) : null}
      {syncAvailable ? (
        <Button
          variant="secondary"
          disabled={mutating !== null}
          onClick={() => void reportSync()}
        >
          {mutating === 'sync'
            ? 'Syncing current declarations…'
            : 'Sync current declarations'}
        </Button>
      ) : canOperate && canEnable ? (
        <Button
          variant="secondary"
          disabled={mutating !== null}
          onClick={() => setEnableConfirmationOpen(true)}
        >
          {mutating === 'enable'
            ? 'Enabling declarative management…'
            : 'Enable declarative management'}
        </Button>
      ) : null}
      <ConfirmWithBlastRadius
        open={canOperate && enableConfirmationOpen}
        title="Enable declarative management?"
        actionLabel="Enable declarative management"
        object={{
          kind: 'Declarative channel',
          name: channelLabel(channel, [channel]),
        }}
        blastRadius="This channel can receive its assigned declarations through MDM."
        impact={{
          kind: 'irreversible',
          description:
            'Enabling declarative management permits the server to queue the current declaration manifest for this channel.',
          notUndone:
            'Declarative management cannot be turned off on this channel. Its assignments can still be removed.',
        }}
        busy={mutating === 'enable'}
        onCancel={() => setEnableConfirmationOpen(false)}
        onConfirm={() => {
          setEnableConfirmationOpen(false)
          void enable()
        }}
      />
      {channel.enabled &&
      channel.assignedCount === 0 &&
      channel.declarations.length === 0 ? (
        <p className="fleet-muted">
          Enabled with an empty declaration manifest.
        </p>
      ) : null}
      {message === null ? null : (
        <p className="fleet-muted" role="alert">
          {message}
        </p>
      )}
      {syncMessage?.requests === requests ? (
        <p className="fleet-muted" role="alert">
          {syncMessage.message}
        </p>
      ) : null}
    </Panel>
  )
}

function declarationsRefusalMessage(error: unknown) {
  return error instanceof OwnerApiError && error.status === 403
    ? 'This action requires current authority to create operations.'
    : 'The request was not accepted. Try again when the service is available.'
}

export function ReceiptTable({
  channel,
}: {
  readonly channel: MDMDeclarativeChannel
}) {
  return (
    <Table
      caption="Declaration receipts"
      rows={channel.receipts}
      rowKey={(item) => item.commandUuid}
      empty="No declaration receipts are available for this channel."
      columns={[
        {
          key: 'commandUuid',
          header: 'Command UUID',
          render: (item) => (
            <IdentifierCopy
              variant="ghost"
              label="command UUID"
              value={item.commandUuid}
            />
          ),
        },
        {
          key: 'requestedAt',
          header: 'Requested',
          render: (item) => (
            <Timestamp value={{ kind: 'rfc3339', value: item.requestedAt }} />
          ),
        },
        {
          key: 'receivedAt',
          header: 'Received',
          render: (item) =>
            item.receivedAt === null ? (
              'Not received'
            ) : (
              <Timestamp value={{ kind: 'rfc3339', value: item.receivedAt }} />
            ),
        },
        {
          key: 'queueStage',
          header: 'Status',
          render: (item) => (
            <>
              <Status value={item.queueStage} />
              <br />
              <span className="fleet-muted">
                {receiptNote(
                  item.queueStage,
                  item.resultStage,
                  item.failureStage,
                )}
              </span>
            </>
          ),
        },
      ]}
    />
  )
}

export function DeclarationDrift({
  channel,
}: {
  readonly channel: MDMDeclarativeChannel
}) {
  const rows = useMemo(
    () =>
      [...channel.declarations].sort(
        (left, right) => declarationRank(right) - declarationRank(left),
      ),
    [channel.declarations],
  )
  return (
    <Table
      caption="Declaration drift"
      rows={rows}
      rowKey={(item) => `${item.class}:${item.identifier}`}
      empty="No declarations are assigned to this channel."
      columns={[
        {
          key: 'identifier',
          header: 'Identifier',
          render: (item) => (
            <span className="ui-machine-value">{item.identifier}</span>
          ),
        },
        { key: 'class', header: 'Class', render: (item) => item.class },
        {
          key: 'active',
          header: 'Active',
          render: (item) =>
            item.active === null ? 'unknown' : String(item.active),
        },
        {
          key: 'valid',
          header: 'Valid',
          render: (item) => item.valid ?? 'unknown',
        },
        {
          key: 'state',
          header: 'State',
          render: (item) => (
            <>
              <Status value={item.state} /> {item.state}
              <br />
              <span className="fleet-muted">{declarationNote(item)}</span>
            </>
          ),
        },
        {
          key: 'reasonCodes',
          header: 'Reason codes',
          render: (item) =>
            item.reasonCodes.length === 0 ? (
              'None'
            ) : (
              <span className="ui-machine-value">
                {item.reasonCodes.join(', ')}
              </span>
            ),
        },
      ]}
    />
  )
}

function statusRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

export function ExchangeStatus({
  facts,
}: {
  readonly facts: readonly MDMDeclarativeFact[]
}) {
  const rows = facts.flatMap((fact) => {
    if (!fact.path.startsWith('account.list.exchange[')) return []
    const row = statusRecord(fact.value)
    const {
      identifier,
      'protocol-type': protocol,
      'graph-support': support,
    } = row
    if (typeof identifier !== 'string') return []
    const migration = statusRecord(row['graph-migration-state'])
    const states = (
      [
        ['mail', 'Mail'],
        ['contacts', 'Contacts'],
        ['other', 'Other'],
      ] as const
    ).flatMap(([key, label]) => {
      const value = migration[key]
      return typeof value === 'string' ? [`${label}: ${value}`] : []
    })
    if (
      typeof protocol !== 'string' &&
      typeof support !== 'string' &&
      states.length === 0
    )
      return []
    return [
      {
        identifier,
        protocol: typeof protocol === 'string' ? protocol : 'Not reported',
        support: typeof support === 'string' ? support : 'Not reported',
        states: states.length === 0 ? 'Not reported' : states.join(', '),
        observedAt: fact.observedAt,
      },
    ]
  })
  if (rows.length === 0) return null
  return (
    <Table
      caption="Device-reported Exchange status"
      rows={rows}
      rowKey={(row) => row.identifier}
      columns={[
        {
          key: 'identifier',
          header: 'Account',
          render: (row) => row.identifier,
        },
        { key: 'protocol', header: 'Protocol', render: (row) => row.protocol },
        {
          key: 'support',
          header: 'Mailbox Graph support',
          render: (row) => row.support,
        },
        {
          key: 'states',
          header: 'Graph migration',
          render: (row) => row.states,
        },
        {
          key: 'observedAt',
          header: 'Observed',
          render: (row) => (
            <Timestamp value={{ kind: 'rfc3339', value: row.observedAt }} />
          ),
        },
      ]}
    />
  )
}

const betaEnrollmentPath = 'softwareupdate.beta-enrollment'

export function BetaProgrammeStatus({
  facts,
}: {
  readonly facts: readonly MDMDeclarativeFact[]
}) {
  const fact = facts.find(({ path }) => path === betaEnrollmentPath)
  if (fact === undefined || typeof fact.value !== 'string') return null

  return (
    <Panel>
      <h3>Device-reported beta enrolment</h3>
      <dl className="fleet-summary">
        <Fact
          label="Beta programme"
          value={
            fact.value === '' ? (
              'Not enrolled'
            ) : (
              <FactValue value={fact.value} />
            )
          }
        />
        <Fact
          label="Observed"
          value={
            <Timestamp value={{ kind: 'rfc3339', value: fact.observedAt }} />
          }
        />
      </dl>
      <p className="fleet-muted">
        Enrolment does not confirm a beta OS is installed.
      </p>
    </Panel>
  )
}

function FactTable({ channel }: { readonly channel: MDMDeclarativeChannel }) {
  // Update values already handled above never fall back to this raw table.
  const rows = [...channel.statusFacts, ...channel.inventoryFacts].filter(
    (fact) =>
      fact.path !== betaEnrollmentPath &&
      !isMigrationProgressPath(fact.path) &&
      !channel.deviceFacts.items.some(
        (item) =>
          item.statusItem.startsWith('softwareupdate.') &&
          fact.path === item.statusItem,
      ),
  )
  return <DeclarativeFactsTable rows={rows} />
}

export function DeclarativeFactsTable({
  rows,
  caption = 'Declarative facts',
}: {
  readonly rows: readonly MDMDeclarativeFact[]
  readonly caption?: string
}) {
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const inputId = useId()
  const pageSize = 25
  const needle = query.trim().toLowerCase()
  const matching =
    needle === ''
      ? rows
      : rows.filter((fact) =>
          [fact.source, fact.path, JSON.stringify(fact.value) ?? ''].some(
            (value) => value.toLowerCase().includes(needle),
          ),
        )
  const pageCount = Math.max(1, Math.ceil(matching.length / pageSize))
  const currentPage = Math.min(page, pageCount)
  const offset = (currentPage - 1) * pageSize
  const visible = matching.slice(offset, offset + pageSize)
  return (
    <div className="device-record__fact-results">
      {rows.length === 0 ? null : (
        <div className="device-record__control-row">
          <label htmlFor={inputId}>Search declarative facts</label>
          <Input
            id={inputId}
            type="search"
            value={query}
            onChange={(event) => {
              setQuery(event.currentTarget.value)
              setPage(1)
            }}
          />
          <span role="status">
            {visible.length === 0
              ? `0 of ${rows.length} facts match`
              : `${offset + 1}–${offset + visible.length} of ${matching.length} matching · ${rows.length} reported facts`}
          </span>
        </div>
      )}
      <Table
        caption={caption}
        rows={visible}
        rowKey={(item) => `${item.source}:${item.path}:${item.observedAt}`}
        empty={
          needle === ''
            ? 'No declarative status or inventory facts are available for this channel.'
            : 'No declarative facts match this search.'
        }
        columns={[
          { key: 'source', header: 'Source', render: (item) => item.source },
          {
            key: 'path',
            header: 'Path',
            render: (item) => (
              <span className="ui-machine-value">{item.path}</span>
            ),
          },
          {
            key: 'value',
            header: 'Value',
            render: (item) => <DeclarativeFactValue fact={item} />,
          },
          {
            key: 'observedAt',
            header: 'Observed',
            render: (item) => (
              <Timestamp value={{ kind: 'rfc3339', value: item.observedAt }} />
            ),
          },
        ]}
      />
      {pageCount === 1 ? null : (
        <nav
          className="device-record__control-row"
          aria-label="Declarative facts pages"
        >
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={currentPage <= 1}
            onClick={() => setPage(currentPage - 1)}
          >
            Previous page
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={currentPage >= pageCount}
            onClick={() => setPage(currentPage + 1)}
          >
            Next page
          </Button>
        </nav>
      )}
    </div>
  )
}

const unresolvedScreenSharingPath =
  'screensharing.connection.group.unresolved-connection'

function DeclarativeFactValue({ fact }: { readonly fact: MDMDeclarativeFact }) {
  const fallback = <FactValue value={fact.value} />
  if (
    fact.source !== unresolvedScreenSharingPath ||
    !fact.path.startsWith(`${unresolvedScreenSharingPath}[`)
  )
    return fallback

  const {
    identifier,
    unresolved_connections: members,
    _removed,
    ...other
  } = statusRecord(fact.value)
  if (
    typeof identifier !== 'string' ||
    identifier === '' ||
    fact.path !== `${unresolvedScreenSharingPath}[${identifier}]` ||
    (_removed !== undefined && _removed !== false) ||
    Object.keys(other).length > 0 ||
    (members !== undefined &&
      (!Array.isArray(members) ||
        members.some((member) => typeof member !== 'string')))
  )
    return fallback

  return (
    <>
      <dl>
        <Fact
          label="Screen Sharing group UUID"
          value={<FactValue value={identifier} />}
        />
        <Fact
          label="Unresolved member connection UUIDs"
          value={
            members === undefined ? (
              'Member UUIDs not reported'
            ) : members.length === 0 ? (
              'No member UUIDs listed'
            ) : (
              <FactValue value={members.join(', ')} />
            )
          }
        />
      </dl>
      <p className="fleet-muted">
        Check the group’s Members against the connection declarations available
        to this channel. This report does not show whether a connection was
        attempted.
      </p>
    </>
  )
}

function Fact({
  label,
  value,
}: {
  readonly label: string
  readonly value: ReactNode
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  )
}
function FactValue({ value }: { readonly value: unknown }) {
  const text =
    typeof value === 'string' || typeof value === 'number'
      ? String(value)
      : JSON.stringify(value)
  return text.length <= 120 ? (
    <span className="ui-machine-value">{text}</span>
  ) : (
    <details>
      <summary>Expand</summary>
      <span className="ui-machine-value">{text}</span>
    </details>
  )
}
function channelLabel(
  channel: MDMDeclarativeChannel,
  channels: readonly MDMDeclarativeChannel[],
) {
  if (channel.channel === 'device') return 'Device channel'
  const users = channels.filter((item) => item.channel === 'user')
  return users.length <= 1
    ? 'User channel'
    : `User channel ${users.findIndex((item) => item.enrolmentId === channel.enrolmentId) + 1}`
}
function declarationRank(value: MDMDeclarationState) {
  return (
    {
      unexpected: 6,
      invalid: 5,
      inactive: 4,
      'stale-token': 3,
      pending: 2,
      matched: 1,
    } as const
  )[value.state]
}
function declarationNote(value: MDMDeclarationState) {
  const note = (
    {
      matched: 'matched',
      pending: 'sent, not yet reported',
      'stale-token': 'reported against an earlier token',
      invalid: 'reported invalid',
      inactive: 'reported inactive',
      unexpected: 'reported, not assigned',
    } as const
  )[value.state]
  return value.reasonCodes.length === 0
    ? note
    : `${note}; ${value.reasonCodes.join(', ')}`
}
function stuckDeliveryStage(
  receipts: MDMDeclarativeChannel['receipts'] | undefined,
): 'parked' | 'failed' | null {
  let latest: MDMDeclarativeChannel['receipts'][number] | null = null
  for (const item of receipts ?? [])
    if (
      latest === null ||
      Date.parse(item.requestedAt) > Date.parse(latest.requestedAt)
    )
      latest = item
  return latest?.queueStage === 'parked' || latest?.queueStage === 'failed'
    ? latest.queueStage
    : null
}
function receiptNote(
  stage: string,
  result: string | null,
  failure: string | null,
) {
  return (
    [
      stage === 'parked' ? 'parked, held by the server' : null,
      result === null ? null : `result ${result}`,
      failure === null ? null : `failure stage ${failure}`,
    ]
      .filter((value) => value !== null)
      .join('; ') || 'No command result is reported.'
  )
}
function preSyncRefusalText(reason: string) {
  return (
    (
      {
        'not-enabled': 'Declarative management is not enabled.',
        'unsupported-target':
          'This target does not support declarative management.',
        'checked-out': 'This channel is checked out.',
        'manifest-unavailable': 'The declaration manifest is unavailable.',
      } as Record<string, string>
    )[reason] ?? reason
  )
}
function Status({ value }: { readonly value: string }) {
  const presentation =
    (
      {
        queued: ['neutral', '◇ QUEUED'],
        parked: ['neutral', '◇ QUEUED'],
        in_flight: ['info', '▶ RUNNING'],
        acknowledged: ['info', '◆ INFO'],
        failed: ['danger', '● FAIL'],
        matched: ['success', 'OK'],
        converged: ['success', 'OK'],
        drifting: ['warn', 'WARN'],
        unreported: ['info', 'INFO'],
        unexpected: ['neutral', '□ RETIRED'],
        pending: ['warn', 'WARN'],
        'stale-token': ['warn', 'WARN'],
        invalid: ['danger', 'FAIL'],
        inactive: ['warn', 'WARN'],
      } as const
    )[value] ?? (['neutral', value] as const)
  return <Badge tone={presentation[0]}>{presentation[1]}</Badge>
}
