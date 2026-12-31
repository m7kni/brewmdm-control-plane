import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  Field,
  ListPage,
  Table,
  Timestamp,
} from '../../components'
import {
  consoleAPIErrorIsPermission,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { useConsolePoll } from '../../lib/use-console-poll'
import { OperationsPermissionDenied } from './operation-view'
import {
  createUbuntuUpdatesApiClient,
  isUbuntuRequestOpen,
  rfc3339Timestamp,
  ubuntuReasonLabel,
  ubuntuRebootLabel,
  ubuntuRequestStateOptions,
  ubuntuStatePresentation,
  type UbuntuListCursor,
  type UbuntuRequestSummary,
  type UbuntuUpdatesApiClient,
} from './ubuntu-updates-api'
import './operations.css'

export function UbuntuUpdatesPage({
  client,
}: {
  readonly client?: UbuntuUpdatesApiClient
}) {
  const api = useMemo(() => client ?? createUbuntuUpdatesApiClient(), [client])
  const session = useCapabilities()
  const mayRead = session.hasCapability('operations.read')
  const canOpenDevices = consoleLinkVisible('fleet-device', session)
  const [searchParams, setSearchParams] = useSearchParams()
  const stateFilter = searchParams.get('state') ?? ''

  const [items, setItems] = useState<readonly UbuntuRequestSummary[]>([])
  const [nextCursor, setNextCursor] = useState<UbuntuListCursor | null>(null)
  const [loadedFilter, setLoadedFilter] = useState<string | null>(null)
  const [loadingMore, setLoadingMore] = useState(false)
  const [errorFilter, setErrorFilter] = useState<string | null>(null)
  const [deniedFilter, setDeniedFilter] = useState<string | null>(null)
  const generation = useRef(0)
  const inFlight = useRef(0)

  const loadFirstPage = useCallback(
    (options?: ConsoleReadOptions) => {
      if (!mayRead) return Promise.resolve()
      const seq = ++generation.current
      const filter = stateFilter
      inFlight.current++
      return api
        .listRequests(filter === '' ? {} : { state: filter }, options)
        .then(
          (result) => {
            if (seq !== generation.current) return
            setItems(result.items)
            setNextCursor(result.nextCursor)
            setLoadedFilter(filter)
            setErrorFilter(null)
            setDeniedFilter(null)
          },
          (error: unknown) => {
            if (seq !== generation.current) return
            const fault = toConsoleAPIError(error)
            if (fault && consoleAPIErrorIsPermission(fault)) {
              setItems([])
              setNextCursor(null)
              setLoadedFilter(null)
              setDeniedFilter(filter)
            }
            setErrorFilter(filter)
          },
        )
        .finally(() => {
          inFlight.current--
          if (seq === generation.current) setLoadingMore(false)
        })
    },
    [api, mayRead, stateFilter],
  )

  useEffect(() => {
    void loadFirstPage()
  }, [loadFirstPage])

  const hasCurrentData = loadedFilter === stateFilter
  const visibleItems = hasCurrentData ? items : []
  const visibleCursor = hasCurrentData ? nextCursor : null
  const hasCurrentError = errorFilter === stateFilter
  const loading = !hasCurrentData && !hasCurrentError

  const hasOpen = visibleItems.some((row) => isUbuntuRequestOpen(row.state))
  useConsolePoll(
    (options) => (inFlight.current === 0 ? loadFirstPage(options) : undefined),
    mayRead && hasOpen,
  )

  const handleLoadMore = async () => {
    if (!visibleCursor || loadingMore) return
    const requestGeneration = generation.current
    const filter = stateFilter
    const cursor = visibleCursor
    setLoadingMore(true)
    try {
      const result = await api.listRequests({
        ...(filter === '' ? {} : { state: filter }),
        before: cursor.before,
        beforeRunId: cursor.beforeRunId,
      })
      if (requestGeneration !== generation.current) return
      setItems((prev) => [...prev, ...result.items])
      setNextCursor(result.nextCursor)
      setErrorFilter(null)
    } catch (error) {
      if (requestGeneration !== generation.current) return
      const fault = toConsoleAPIError(error)
      if (fault && consoleAPIErrorIsPermission(fault)) {
        setItems([])
        setNextCursor(null)
        setLoadedFilter(null)
        setDeniedFilter(filter)
      }
      setErrorFilter(filter)
    } finally {
      if (requestGeneration === generation.current) setLoadingMore(false)
    }
  }

  if (!mayRead) {
    return <OperationsPermissionDenied title="Ubuntu security updates" />
  }

  return (
    <ListPage
      eyebrow="Activity"
      title="Ubuntu security updates"
      description="Authorised Ubuntu 24.04 LTS security update runs, reviewed package lists and APT execution outcomes."
      actions={<Link to="/activity">Back to Operations</Link>}
      filters={
        <Field id="ubuntu-updates-filter-state" label="State">
          <NativeSelect
            aria-label="Filter by state"
            value={stateFilter}
            onChange={(event) => {
              const next = new URLSearchParams(searchParams)
              if (event.target.value === '') next.delete('state')
              else next.set('state', event.target.value)
              setSearchParams(next, { replace: true })
            }}
          >
            <NativeSelectOption value="">All states</NativeSelectOption>
            {ubuntuRequestStateOptions.map((option) => (
              <NativeSelectOption key={option.value} value={option.value}>
                {option.label}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
      }
      toolbarActions={
        <Button
          variant="outline"
          size="sm"
          onClick={() => void loadFirstPage()}
        >
          Refresh
        </Button>
      }
    >
      {loading ? (
        <DataLoadingState label="Loading Ubuntu security updates" rows={4} />
      ) : deniedFilter === stateFilter ? (
        <p role="alert">You are not permitted to read these update runs.</p>
      ) : hasCurrentError && visibleItems.length === 0 ? (
        <DataErrorState
          subject="Ubuntu security updates"
          unchanged="No security update requests were changed."
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={() => void loadFirstPage()}
            >
              Try again
            </Button>
          }
        />
      ) : visibleItems.length === 0 ? (
        <DataEmptyState
          kind="no-data"
          subject="Ubuntu security updates"
          description="No authorised Ubuntu security update runs match this view. Open an Ubuntu 24.04 device in Devices to review eligible security updates."
        />
      ) : (
        <>
          {hasCurrentError && (
            <p role="alert">
              The latest read failed. Showing the last loaded runs. Refresh to
              check the current state.
            </p>
          )}
          <Table
            caption="Authorised Ubuntu 24.04 security update requests"
            columns={[
              {
                key: 'deviceName',
                header: 'Device',
                render: (row) =>
                  canOpenDevices ? (
                    <Link
                      to={consoleHref('fleet-device', {
                        deviceId: row.deviceId,
                      })}
                    >
                      {row.deviceName}
                    </Link>
                  ) : (
                    row.deviceName
                  ),
              },
              {
                key: 'state',
                header: 'State',
                render: (row) => {
                  const pres = ubuntuStatePresentation(row.state)
                  const reason =
                    ubuntuReasonLabel(row.refusalReason) ??
                    ubuntuReasonLabel(row.closedReason)
                  return (
                    <>
                      <Badge tone={pres.tone}>{pres.label}</Badge>
                      {reason ? (
                        <div className="fleet-muted">{reason}</div>
                      ) : null}
                    </>
                  )
                },
              },
              {
                key: 'packageCount',
                header: 'Reviewed packages',
                render: (row) =>
                  row.linkedCount > 0
                    ? `${row.requestedCount} requested, ${row.linkedCount} linked`
                    : `${row.packageCount} requested`,
              },
              {
                key: 'requestedByUserId',
                header: 'Requested by',
                render: (row) => (
                  <>
                    <span>
                      {row.requestedByDisplayName ?? row.requestedByUserId}
                    </span>
                    {row.viaAgentCredential ? (
                      <div className="fleet-muted">Agent credential</div>
                    ) : null}
                  </>
                ),
              },
              {
                key: 'rebootRequiredAfter',
                header: 'Reboot after',
                render: (row) =>
                  row.finishedAt === null
                    ? 'Pending'
                    : ubuntuRebootLabel(row.rebootRequiredAfter),
              },
              {
                key: 'createdAt',
                header: 'Requested',
                render: (row) => (
                  <Timestamp value={rfc3339Timestamp(row.createdAt)} />
                ),
              },
              {
                key: 'runId',
                header: 'Run',
                render: (row) => (
                  <Link
                    state={{ listState: stateFilter }}
                    to={`/activity/ubuntu-security-updates/${row.runId}`}
                  >
                    View details
                  </Link>
                ),
              },
            ]}
            rows={visibleItems}
            rowKey={(row) => row.runId}
            layout="cards"
            density="dense"
          />
          {visibleCursor !== null ? (
            <div className="ui-panel__actions">
              <Button
                variant="outline"
                size="sm"
                disabled={loadingMore}
                onClick={() => void handleLoadMore()}
              >
                {loadingMore ? 'Loading...' : 'Load more'}
              </Button>
            </div>
          ) : null}
        </>
      )}
    </ListPage>
  )
}
