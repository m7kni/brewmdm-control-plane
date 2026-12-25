import {
  Alert,
  AlertAction,
  AlertDescription,
  AlertTitle,
  Input,
  NativeSelect,
  NativeSelectOption,
} from '@m7kni/ui'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  Field,
  Icon,
  Panel,
  StatusWord,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { presentation } from './device-detail-shared'
import {
  createDeviceLogStreamClient,
  endpointLogCauses,
  endpointLogComponents,
  endpointLogDispositions,
  endpointLogEvents,
  endpointLogExactResolveCauses,
  endpointLogStages,
  endpointLogStreamDisableLifetimeSeconds,
  endpointLogStreamMaximumLifetimeSeconds,
  endpointLogStreamMaximumQueryWindowSeconds,
  endpointLogStreamMaximumRecords,
  isExactResolveCause,
  type DeviceLogStreamClient,
  type DeviceLogStreamConfiguration,
  type DeviceLogStreamQueryResult,
  type DeviceLogStreamRecord,
} from './device-log-stream-api'

const defaultDeviceLogStreamApi = createDeviceLogStreamClient()

const streamDurationOptions: readonly {
  readonly value: string
  readonly label: string
}[] = [
  { value: '900', label: '15 minutes' },
  { value: '3600', label: '1 hour' },
  { value: '14400', label: '4 hours' },
  { value: '43200', label: '12 hours' },
  {
    value: String(endpointLogStreamMaximumLifetimeSeconds),
    label: '24 hours',
  },
]

type QueryRangePreset = '1h' | '24h' | '7d' | 'custom'

const rangePresetSeconds: Readonly<
  Record<Exclude<QueryRangePreset, 'custom'>, number>
> = {
  '1h': 3_600,
  '24h': 86_400,
  '7d': endpointLogStreamMaximumQueryWindowSeconds,
}

type LogRecordRow = DeviceLogStreamRecord & {
  readonly rowId: string
}

const maximumRecordCountLabel =
  endpointLogStreamMaximumRecords.toLocaleString('en-GB')

const recordColumns: readonly TableColumn<LogRecordRow>[] = [
  {
    key: 'occurredAt',
    header: 'Time',
    primary: true,
    render: (row) => (
      <Timestamp value={{ kind: 'rfc3339', value: row.occurredAt }} />
    ),
  },
  {
    key: 'component',
    header: 'Component',
    render: (row) => <code className="ui-machine-value">{row.component}</code>,
  },
  {
    key: 'event',
    header: 'Event',
    render: (row) => <code className="ui-machine-value">{row.event}</code>,
  },
  {
    key: 'stage',
    header: 'Stage',
    render: (row) =>
      row.stage ? <code className="ui-machine-value">{row.stage}</code> : '-',
  },
  {
    key: 'cause',
    header: 'Cause',
    render: (row) =>
      row.cause ? <code className="ui-machine-value">{row.cause}</code> : '-',
  },
  {
    key: 'disposition',
    header: 'Result',
    render: (row) => (row.disposition ? presentation(row.disposition) : '-'),
  },
]

function localDateTimeInput(ms: number): string {
  const date = new Date(ms)
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000)
  return local.toISOString().slice(0, 16)
}

function asConsoleError(error: unknown): ConsoleAPIError | undefined {
  return error instanceof ConsoleAPIError ? error : undefined
}

function isRevisionConflict(error: unknown): boolean {
  return (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 409
  )
}

export function DeviceLogStreamPanel({
  deviceId,
  api = defaultDeviceLogStreamApi,
  now = Date.now,
}: {
  readonly deviceId: string
  readonly api?: DeviceLogStreamClient
  readonly now?: () => number
}) {
  const [configState, setConfigState] = useState<{
    readonly deviceId: string
    readonly configuration: DeviceLogStreamConfiguration
  } | null>(null)
  const [refreshingDeviceId, setRefreshingDeviceId] = useState<string | null>(
    null,
  )
  const [loadErrorState, setLoadErrorState] = useState<{
    readonly deviceId: string
    readonly failure: ConsoleAPIError | undefined
    readonly message: string
  } | null>(null)
  const [configBusyDeviceId, setConfigBusyDeviceId] = useState<string | null>(
    null,
  )
  const [expiresInSeconds, setExpiresInSeconds] = useState('3600')
  const [configFeedbackState, setConfigFeedbackState] = useState<{
    readonly deviceId: string
    readonly kind: 'status' | 'alert'
    readonly text: string
  } | null>(null)

  const [rangePreset, setRangePreset] = useState<QueryRangePreset>('24h')
  const [fromDraft, setFromDraft] = useState(() =>
    localDateTimeInput(now() - 86_400 * 1000),
  )
  const [toDraft, setToDraft] = useState(() => localDateTimeInput(now()))
  const [componentFilter, setComponentFilter] = useState('')
  const [eventFilter, setEventFilter] = useState('')
  const [stageFilter, setStageFilter] = useState('')
  const [causeFilter, setCauseFilter] = useState('')
  const [dispositionFilter, setDispositionFilter] = useState('')
  const [queryBusyDeviceId, setQueryBusyDeviceId] = useState<string | null>(
    null,
  )
  const [queryValidationError, setQueryValidationError] = useState('')
  const [queryState, setQueryState] = useState<{
    readonly deviceId: string
    readonly result: DeviceLogStreamQueryResult | null
    readonly error: ConsoleAPIError | undefined
    readonly exactCause: boolean
  }>({
    deviceId,
    result: null,
    error: undefined,
    exactCause: false,
  })

  const lifecycleScope = useRef({ active: true })
  const configGeneration = useRef(0)
  const writeInFlight = useRef(false)
  const queryGeneration = useRef(0)

  const refreshing = refreshingDeviceId === deviceId
  const configBusy = configBusyDeviceId === deviceId
  const queryBusy = queryBusyDeviceId === deviceId
  const configuration =
    configState?.deviceId === deviceId ? configState.configuration : null
  const loadError =
    loadErrorState?.deviceId === deviceId ? loadErrorState : null
  const configFeedback =
    configFeedbackState?.deviceId === deviceId ? configFeedbackState : null
  const queryResult =
    queryState.deviceId === deviceId ? queryState.result : null
  const queryError =
    queryState.deviceId === deviceId ? queryState.error : undefined
  const lastQueriedExactCause =
    queryState.deviceId === deviceId ? queryState.exactCause : false

  const [refreshNonce, setRefreshNonce] = useState(0)

  useEffect(() => {
    const scope = { active: true }
    lifecycleScope.current = scope
    return () => {
      scope.active = false
    }
  }, [api, deviceId])

  useEffect(() => {
    const scope = { active: true }
    if (writeInFlight.current)
      return () => {
        scope.active = false
      }
    const generation = ++configGeneration.current
    void (async () => {
      try {
        const next = await api.getConfiguration(deviceId)
        if (
          !scope.active ||
          generation !== configGeneration.current ||
          writeInFlight.current
        )
          return
        setConfigState({ deviceId, configuration: next })
        setLoadErrorState(null)
      } catch (error) {
        if (
          !scope.active ||
          generation !== configGeneration.current ||
          writeInFlight.current
        )
          return
        const failure = asConsoleError(error)
        setLoadErrorState({
          deviceId,
          failure,
          message:
            failure?.cause.kind === 'http-status' &&
            failure.cause.status === 403
              ? 'Reading the device log stream requires the diagnostics.manage capability.'
              : 'The rest of this device view is unchanged.',
        })
      } finally {
        if (scope.active && generation === configGeneration.current) {
          setRefreshingDeviceId((current) =>
            current === deviceId ? null : current,
          )
        }
      }
    })()
    return () => {
      scope.active = false
    }
  }, [api, deviceId, refreshNonce])

  function refreshConfiguration() {
    if (writeInFlight.current) return
    setRefreshingDeviceId(deviceId)
    setLoadErrorState(null)
    setRefreshNonce((current) => current + 1)
  }

  async function updateConfiguration(
    nextState: 'enabled' | 'disabled',
    lifetimeSeconds: number,
  ) {
    if (configuration === null || writeInFlight.current) return
    const scope = lifecycleScope.current
    const priorState = configuration.state
    const expectedRevision = configuration.revision
    writeInFlight.current = true
    const generation = ++configGeneration.current
    setRefreshingDeviceId((current) => (current === deviceId ? null : current))
    setConfigBusyDeviceId(deviceId)
    setConfigFeedbackState(null)
    try {
      const updated = await api.setConfiguration(deviceId, {
        state: nextState,
        expiresInSeconds: lifetimeSeconds,
        expectedRevision,
      })
      if (!scope.active || generation !== configGeneration.current) return
      setConfigState({ deviceId, configuration: updated })
      setLoadErrorState(null)
      setConfigFeedbackState({
        deviceId,
        kind: 'status',
        text:
          nextState === 'enabled'
            ? priorState === 'enabled'
              ? 'Device log stream duration updated.'
              : 'Device log stream turned on.'
            : 'Device log stream turned off.',
      })
    } catch (error) {
      if (!scope.active || generation !== configGeneration.current) return
      if (isRevisionConflict(error)) {
        try {
          const current = await api.getConfiguration(deviceId)
          if (!scope.active || generation !== configGeneration.current) return
          setConfigState({ deviceId, configuration: current })
          setLoadErrorState(null)
          setConfigFeedbackState({
            deviceId,
            kind: 'alert',
            text: 'Revision conflict: the stream configuration changed before your update was saved. The current state has been read again.',
          })
        } catch {
          if (!scope.active || generation !== configGeneration.current) return
          setConfigFeedbackState({
            deviceId,
            kind: 'alert',
            text: 'Revision conflict: the stream configuration changed before your update was saved, and the current state could not be read again. Refresh stream state and try again.',
          })
        }
      } else {
        const failure = asConsoleError(error)
        setConfigFeedbackState({
          deviceId,
          kind: 'alert',
          text:
            failure === undefined
              ? 'Stream configuration could not be updated.'
              : consoleAPIErrorMessage(failure, 'write'),
        })
      }
    } finally {
      writeInFlight.current = false
      if (scope.active && generation === configGeneration.current) {
        setConfigBusyDeviceId((current) =>
          current === deviceId ? null : current,
        )
      }
    }
  }

  function handleTurnOn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const duration = Number(expiresInSeconds)
    if (
      !Number.isSafeInteger(duration) ||
      duration < 1 ||
      duration > endpointLogStreamMaximumLifetimeSeconds
    ) {
      setConfigFeedbackState({
        deviceId,
        kind: 'alert',
        text: 'Choose a stream duration between 1 second and 24 hours.',
      })
      return
    }
    void updateConfiguration('enabled', duration)
  }

  function handleRangePresetChange(next: string) {
    const preset = next as QueryRangePreset
    setRangePreset(preset)
    setQueryValidationError('')
    if (preset === 'custom') {
      const currentMs = now()
      setToDraft(localDateTimeInput(currentMs))
      setFromDraft(localDateTimeInput(currentMs - 86_400 * 1000))
    }
  }

  function resolveQueryWindow(): {
    readonly from: string
    readonly to: string
  } | null {
    if (rangePreset !== 'custom') {
      const endMs = now()
      const startMs = endMs - rangePresetSeconds[rangePreset] * 1000
      return {
        from: new Date(startMs).toISOString(),
        to: new Date(endMs).toISOString(),
      }
    }
    const fromDate = new Date(fromDraft)
    const toDate = new Date(toDraft)
    const fromMs = fromDate.getTime()
    const toMs = toDate.getTime()
    if (!Number.isFinite(fromMs) || !Number.isFinite(toMs)) {
      setQueryValidationError('Enter both a start time and an end time.')
      return null
    }
    if (toMs <= fromMs) {
      setQueryValidationError('End time must be after start time.')
      return null
    }
    if (toMs - fromMs > endpointLogStreamMaximumQueryWindowSeconds * 1000) {
      setQueryValidationError('Time range cannot exceed 7 days.')
      return null
    }
    return {
      from: fromDate.toISOString(),
      to: toDate.toISOString(),
    }
  }

  async function runQuery() {
    setQueryValidationError('')
    const window = resolveQueryWindow()
    if (window === null) return

    const scope = lifecycleScope.current
    const generation = ++queryGeneration.current
    const exactCause = isExactResolveCause(causeFilter)
    setQueryBusyDeviceId(deviceId)
    setQueryState((current) => ({
      deviceId,
      result: current.deviceId === deviceId ? current.result : null,
      error: undefined,
      exactCause,
    }))
    try {
      const result = await api.queryRecords(deviceId, {
        from: window.from,
        to: window.to,
        ...(componentFilter ? { component: componentFilter } : {}),
        ...(eventFilter ? { event: eventFilter } : {}),
        ...(stageFilter ? { stage: stageFilter } : {}),
        ...(causeFilter ? { cause: causeFilter } : {}),
        ...(dispositionFilter ? { disposition: dispositionFilter } : {}),
      })
      if (!scope.active || generation !== queryGeneration.current) return
      setQueryState({ deviceId, result, error: undefined, exactCause })
    } catch (error) {
      if (!scope.active || generation !== queryGeneration.current) return
      setQueryState((current) => ({
        deviceId,
        result: current.deviceId === deviceId ? current.result : null,
        error: asConsoleError(error) ?? ConsoleAPIError.invalidResponse(),
        exactCause,
      }))
    } finally {
      if (scope.active && generation === queryGeneration.current) {
        setQueryBusyDeviceId((current) =>
          current === deviceId ? null : current,
        )
      }
    }
  }

  function handleQuerySubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void runQuery()
  }

  function clearFilters() {
    setComponentFilter('')
    setEventFilter('')
    setStageFilter('')
    setCauseFilter('')
    setDispositionFilter('')
  }

  if (configuration === null && loadError === null) {
    return (
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Diagnostics</p>
            <h2 className="ui-panel__title">Device log stream</h2>
          </div>
        </header>
        <DataLoadingState
          label="Loading device log stream configuration"
          rows={2}
        />
      </Panel>
    )
  }

  if (configuration === null) {
    return (
      <DataErrorState
        subject="device log stream configuration"
        failure={loadError?.failure}
        capability="diagnostics.manage"
        unchanged={
          loadError?.message ?? 'The rest of this device view is unchanged.'
        }
        action={
          <Button
            variant="outline"
            size="sm"
            onClick={() => refreshConfiguration()}
          >
            Try again
          </Button>
        }
      />
    )
  }

  const enabled = configuration.state === 'enabled'
  const expired = enabled && Date.parse(configuration.expiresAt) <= now()
  const stateStatus = !enabled ? 'info' : expired ? 'warn' : 'ok'
  const stateLabel = !enabled
    ? 'Disabled'
    : expired
      ? 'Enabled (expired)'
      : 'Enabled'

  const rows: readonly LogRecordRow[] =
    queryResult === null
      ? []
      : queryResult.records.map((record, index) => ({
          ...record,
          rowId: `${record.occurredAt}:${index}`,
        }))

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Diagnostics</p>
          <h2 className="ui-panel__title">Device log stream</h2>
        </div>
        <Button
          variant="secondary"
          size="sm"
          disabled={refreshing || configBusy}
          onClick={() => refreshConfiguration()}
        >
          Refresh stream state
        </Button>
      </header>

      {loadError !== null ? (
        <Alert variant="warn" role="alert">
          <Icon name="triangle-alert" size={16} />
          <AlertTitle>Stream state could not be refreshed</AlertTitle>
          <AlertDescription>
            {loadError.failure === undefined
              ? 'The stream state request did not finish. The previously loaded configuration remains shown and may be out of date.'
              : `${consoleAPIErrorMessage(loadError.failure, 'read')} The previously loaded configuration remains shown and may be out of date.`}
          </AlertDescription>
          <AlertAction>
            <Button
              variant="outline"
              size="sm"
              disabled={refreshing || configBusy}
              onClick={() => refreshConfiguration()}
            >
              Try again
            </Button>
          </AlertAction>
        </Alert>
      ) : null}

      <dl
        className="fleet-summary"
        aria-label="Device log stream configuration"
      >
        <div className="fleet-summary__item">
          <dt className="fleet-summary__label">State</dt>
          <dd className="fleet-summary__value">
            <StatusWord status={stateStatus} label={stateLabel} />
          </dd>
        </div>
        <div className="fleet-summary__item">
          <dt className="fleet-summary__label">Expires</dt>
          <dd className="fleet-summary__value">
            {enabled ? (
              <Timestamp
                value={{ kind: 'rfc3339', value: configuration.expiresAt }}
              />
            ) : (
              'Not active'
            )}
          </dd>
        </div>
        <div className="fleet-summary__item">
          <dt className="fleet-summary__label">Revision</dt>
          <dd className="fleet-summary__value">
            {String(configuration.revision)}
          </dd>
        </div>
      </dl>

      <form
        className="fleet-diagnostics__form"
        onSubmit={handleTurnOn}
        aria-label="Stream configuration controls"
      >
        <Field id="log-stream-expiry" label="Stream duration">
          <NativeSelect
            id="log-stream-expiry"
            disabled={configBusy}
            value={expiresInSeconds}
            onChange={(event) => setExpiresInSeconds(event.target.value)}
          >
            {streamDurationOptions.map((option) => (
              <NativeSelectOption key={option.value} value={option.value}>
                {option.label}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
        <Button variant="primary" type="submit" disabled={configBusy}>
          {enabled ? 'Update stream duration' : 'Turn on stream'}
        </Button>
        <Button
          variant="outline"
          type="button"
          disabled={configBusy || !enabled}
          onClick={() =>
            void updateConfiguration(
              'disabled',
              endpointLogStreamDisableLifetimeSeconds,
            )
          }
        >
          Turn off stream
        </Button>
      </form>

      {configFeedback !== null ? (
        <p
          role={configFeedback.kind}
          aria-live="polite"
          className="fleet-muted"
        >
          {configFeedback.text}
        </p>
      ) : null}

      <section
        className="fleet-log-stream__records"
        aria-label="Stream records"
      >
        <h3>Stream records</h3>
        <p className="fleet-muted">
          Records are read only when requested. Each query records an audit
          event.
        </p>
        <form
          className="fleet-diagnostics__form"
          onSubmit={handleQuerySubmit}
          aria-label="Stream record filters"
        >
          <Field id="log-stream-range" label="Time range">
            <NativeSelect
              id="log-stream-range"
              disabled={queryBusy}
              value={rangePreset}
              onChange={(event) => handleRangePresetChange(event.target.value)}
            >
              <NativeSelectOption value="1h">Last 1 hour</NativeSelectOption>
              <NativeSelectOption value="24h">Last 24 hours</NativeSelectOption>
              <NativeSelectOption value="7d">Last 7 days</NativeSelectOption>
              <NativeSelectOption value="custom">
                Custom range
              </NativeSelectOption>
            </NativeSelect>
          </Field>
          {rangePreset === 'custom' ? (
            <>
              <Field id="log-stream-from" label="From">
                <Input
                  id="log-stream-from"
                  type="datetime-local"
                  required
                  disabled={queryBusy}
                  value={fromDraft}
                  onChange={(event) => setFromDraft(event.target.value)}
                />
              </Field>
              <Field id="log-stream-to" label="To">
                <Input
                  id="log-stream-to"
                  type="datetime-local"
                  required
                  disabled={queryBusy}
                  value={toDraft}
                  onChange={(event) => setToDraft(event.target.value)}
                />
              </Field>
            </>
          ) : null}
          <Field id="log-stream-component" label="Component">
            <NativeSelect
              id="log-stream-component"
              disabled={queryBusy}
              value={componentFilter}
              onChange={(event) => setComponentFilter(event.target.value)}
            >
              <NativeSelectOption value="">All components</NativeSelectOption>
              {endpointLogComponents.map((value) => (
                <NativeSelectOption key={value} value={value}>
                  {value}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <Field id="log-stream-event" label="Event">
            <NativeSelect
              id="log-stream-event"
              disabled={queryBusy}
              value={eventFilter}
              onChange={(event) => setEventFilter(event.target.value)}
            >
              <NativeSelectOption value="">All events</NativeSelectOption>
              {endpointLogEvents.map((value) => (
                <NativeSelectOption key={value} value={value}>
                  {value}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <Field id="log-stream-stage" label="Stage">
            <NativeSelect
              id="log-stream-stage"
              disabled={queryBusy}
              value={stageFilter}
              onChange={(event) => setStageFilter(event.target.value)}
            >
              <NativeSelectOption value="">All stages</NativeSelectOption>
              {endpointLogStages.map((value) => (
                <NativeSelectOption key={value} value={value}>
                  {value}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <Field id="log-stream-cause" label="Cause">
            <NativeSelect
              id="log-stream-cause"
              disabled={queryBusy}
              value={causeFilter}
              onChange={(event) => setCauseFilter(event.target.value)}
            >
              <NativeSelectOption value="">All causes</NativeSelectOption>
              {endpointLogCauses.map((value) => (
                <NativeSelectOption key={value} value={value}>
                  {value}
                </NativeSelectOption>
              ))}
              {endpointLogExactResolveCauses.map((value) => (
                <NativeSelectOption key={value} value={value}>
                  {value}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <Field id="log-stream-disposition" label="Result">
            <NativeSelect
              id="log-stream-disposition"
              disabled={queryBusy}
              value={dispositionFilter}
              onChange={(event) => setDispositionFilter(event.target.value)}
            >
              <NativeSelectOption value="">All results</NativeSelectOption>
              {endpointLogDispositions.map((value) => (
                <NativeSelectOption key={value} value={value}>
                  {presentation(value)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <Button variant="secondary" type="submit" disabled={queryBusy}>
            Read records
          </Button>
        </form>

        {isExactResolveCause(causeFilter) ? (
          <p className="fleet-muted">
            Exact resolve cause filters match retained diagnostic evidence only;
            matching records still display invalid-response as their cause.
          </p>
        ) : null}

        {queryValidationError !== '' ? (
          <p role="alert" className="fleet-muted">
            {queryValidationError}
          </p>
        ) : null}

        {queryBusy ? (
          <p className="fleet-muted" role="status">
            Reading device log records...
          </p>
        ) : null}

        {!queryBusy && queryError !== undefined ? (
          <DataErrorState
            subject="device log records"
            failure={queryError}
            capability="diagnostics.manage"
            unchanged={
              lastQueriedExactCause &&
              queryError.cause.kind === 'http-status' &&
              queryError.cause.status === 503
                ? 'Try a narrower time window.'
                : 'No records were loaded.'
            }
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => void runQuery()}
              >
                Try again
              </Button>
            }
          />
        ) : null}

        {!queryBusy && queryError === undefined && queryResult !== null ? (
          <>
            {queryResult.truncated ? (
              <Alert variant="warn" role="status">
                <Icon name="triangle-alert" size={16} />
                <AlertTitle>
                  Showing newest {maximumRecordCountLabel} records only
                </AlertTitle>
                <AlertDescription>
                  Only the newest {maximumRecordCountLabel} records in this
                  range are shown. Narrow the time range or add filters to see
                  older matches.
                </AlertDescription>
              </Alert>
            ) : null}
            {rows.length === 0 ? (
              <DataEmptyState
                kind="no-matches"
                subject="device log records"
                description="No records matched the selected time range and filters."
                clearFiltersAction={
                  <Button
                    variant="outline"
                    size="sm"
                    type="button"
                    onClick={clearFilters}
                  >
                    Clear filters
                  </Button>
                }
              />
            ) : (
              <Table
                caption="Device log stream records"
                columns={recordColumns}
                rows={rows}
                rowKey={(row) => row.rowId}
                density="dense"
                layout="cards"
              />
            )}
          </>
        ) : null}
      </section>
    </Panel>
  )
}
