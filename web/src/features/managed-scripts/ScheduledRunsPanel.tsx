import { useId, useState } from 'react'
import { Link } from 'react-router'
import {
  Button,
  ConfirmWithBlastRadius,
  DataEmptyState,
  Panel,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createManagedScriptsApiClient,
  managedScriptLimits,
  type ManagedScriptScheduledRun,
  type ManagedScriptScheduledRunPage,
  type ManagedScriptsApiClient,
} from './managed-scripts-api'

const defaultClient = createManagedScriptsApiClient()

type ScheduleBoundary = {
  readonly after: string
  readonly afterId: string
}

export function ScheduledRunsPanel({
  scriptId,
  client = defaultClient,
  refreshToken = 0,
  onCancelled,
}: {
  readonly scriptId: string
  readonly client?: Pick<
    ManagedScriptsApiClient,
    'scheduledRuns' | 'cancelScheduledRun'
  >
  readonly refreshToken?: number
  readonly onCancelled?: (message: string) => void
}) {
  const headingId = useId()
  const [paging, setPaging] = useState<{
    refreshToken: number
    boundaries: readonly ScheduleBoundary[]
  }>({ refreshToken, boundaries: [] })
  const [cancelling, setCancelling] =
    useState<ManagedScriptScheduledRun | null>(null)
  const [cancelBusy, setCancelBusy] = useState(false)
  const [cancelError, setCancelError] = useState('')

  const limit = managedScriptLimits.pageSize
  const boundaries =
    paging.refreshToken === refreshToken ? paging.boundaries : []
  const boundary = boundaries.at(-1)
  const queryKey = JSON.stringify([scriptId, refreshToken, boundary])

  const { state, reload } = useConsoleQuery<ManagedScriptScheduledRunPage>({
    key: queryKey,
    load: async (signal) =>
      client.scheduledRuns(scriptId, { limit, ...boundary }, signal),
    count: (page) => page.items.length,
    missing: 'Pending scheduled runs',
  })

  const last =
    state.status === 'ready' &&
    !state.refreshing &&
    state.data.items.length === limit
      ? state.data.items.at(-1)
      : undefined

  async function confirmCancel() {
    if (cancelling === null || cancelBusy) return
    setCancelBusy(true)
    setCancelError('')
    try {
      await client.cancelScheduledRun(scriptId, cancelling.id)
      const label = cancelling.deviceName || cancelling.deviceId
      const requestId = cancelling.id
      setCancelling(null)
      onCancelled?.(
        `Cancelled scheduled run ${requestId} for ${label}. It will not be handed out.`,
      )
      void reload()
    } catch (error: unknown) {
      setCancelError(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'The scheduled run could not be cancelled.',
      )
    } finally {
      setCancelBusy(false)
    }
  }

  return (
    <Panel>
      <section
        aria-labelledby={headingId}
        style={{ display: 'grid', gap: 'var(--space-3)' }}
      >
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 'var(--space-2)',
          }}
        >
          <div>
            <h2 id={headingId}>Pending scheduled runs</h2>
            <p className="ui-text-secondary" style={{ margin: 0 }}>
              One-off runs waiting for their start time or handoff. Each keeps
              the requester&apos;s live rights and revision approval and can be
              cancelled before handoff.
            </p>
          </div>
          <RefreshButton
            disabled={state.status === 'loading'}
            onClick={() => void reload()}
          />
        </div>

        <QueryBoundary
          state={state}
          subject="pending scheduled runs"
          capability="scripts.run"
          onRetry={() => void reload()}
          empty={{
            when: ({ items }) => items.length === 0,
            view: (
              <DataEmptyState
                kind="no-data"
                subject="pending scheduled runs"
                description={
                  boundary !== undefined
                    ? 'No later pending scheduled runs match this page.'
                    : 'No one-off runs are currently scheduled for this script.'
                }
              />
            ),
          }}
        >
          {({ items }) => (
            <Table<ManagedScriptScheduledRun>
              caption="Pending scheduled runs"
              rows={items}
              rowKey={(row) => row.id}
              columns={[
                {
                  key: 'deviceName',
                  header: 'Device',
                  primary: true,
                  render: (row) => (
                    <Link to={`/devices/${encodeURIComponent(row.deviceId)}`}>
                      {row.deviceName || row.deviceId}
                    </Link>
                  ),
                },
                {
                  key: 'scriptRevision',
                  header: 'Revision',
                  render: (row) => (
                    <span className="ui-machine-value">
                      r{row.scriptRevision}
                    </span>
                  ),
                },
                {
                  key: 'startsAt',
                  header: 'Starts',
                  render: (row) => (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.startsAt }}
                    />
                  ),
                },
                {
                  key: 'expiresAt',
                  header: 'Expires',
                  render: (row) => (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.expiresAt }}
                    />
                  ),
                },
                {
                  key: 'id',
                  header: 'Request ID',
                  render: (row) => <code>{row.id}</code>,
                },
                {
                  // A column needs a row key; this one holds the row's action.
                  key: 'requestedAt',
                  header: 'Actions',
                  hideable: false,
                  render: (row) => (
                    <Button
                      variant="destructive"
                      size="sm"
                      onClick={() => {
                        setCancelError('')
                        setCancelling(row)
                      }}
                    >
                      Cancel
                    </Button>
                  ),
                },
              ]}
            />
          )}
        </QueryBoundary>

        {boundary !== undefined || last !== undefined ? (
          <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
            {boundary !== undefined ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  setPaging({
                    refreshToken,
                    boundaries: boundaries.slice(0, -1),
                  })
                }
              >
                Earlier scheduled runs
              </Button>
            ) : null}
            {last !== undefined ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  setPaging({
                    refreshToken,
                    boundaries: [
                      ...boundaries,
                      { after: last.startsAt, afterId: last.id },
                    ],
                  })
                }
              >
                Later scheduled runs
              </Button>
            ) : null}
          </div>
        ) : null}

        <ConfirmWithBlastRadius
          open={cancelling !== null}
          title={
            cancelling === null
              ? 'Cancel scheduled run?'
              : `Cancel scheduled run on ${cancelling.deviceName || cancelling.deviceId}?`
          }
          actionLabel="Cancel scheduled run"
          object={{
            kind: 'Scheduled script run',
            name:
              cancelling === null
                ? ''
                : cancelling.deviceName || cancelling.deviceId,
          }}
          blastRadius={
            cancelling === null
              ? ''
              : `Stops revision r${cancelling.scriptRevision} (request ${cancelling.id}) from being handed to this Mac.`
          }
          impact={{
            kind: 'irreversible',
            description:
              'If the Mac has already received this run, cancellation is refused and the handed-out run stays unchanged.',
            notUndone:
              'A cancelled schedule cannot be resumed; queue a new scheduled run instead.',
          }}
          busy={cancelBusy}
          onCancel={() => {
            setCancelError('')
            setCancelling(null)
          }}
          onConfirm={() => void confirmCancel()}
        >
          {cancelError === '' ? null : (
            <p className="ui-text-danger" role="alert">
              {cancelError}
            </p>
          )}
        </ConfirmWithBlastRadius>
      </section>
    </Panel>
  )
}
