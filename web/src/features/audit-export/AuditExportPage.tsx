import { EmergencyEventReview } from '../../app/HealthBanner'
import { CreateDrawer } from '../../components/create-drawer'
import { useUnsavedChanges } from '../../components/unsaved-changes'
import { NativeSelect } from '@m7kni/ui'
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import {
  Link,
  useLocation,
  useSearchParams,
  type NavigateOptions,
} from 'react-router'
import {
  Button,
  CreateDialog,
  DataErrorState,
  DataLoadingState,
  Field,
  FilterBar,
  ListPage,
  PermissionState,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  consoleAPIErrorRetryable,
} from '../../lib/console-api-error'
import { useCapabilities, useCapability } from '../../auth/CapabilityContext'
import { consoleHref } from '../../lib/console-links'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { listFailure } from '../operations/list-query-state'
import { AuditStreamPanel } from './AuditStreamPanel'
import {
  createAuditExportApiClient,
  auditExportScope,
  auditEventLabel,
  auditNamesForCategory,
  groupAuditEventTypes,
  localCommandDispositionLabels,
  localCommandLabels,
  type AuditTimelineEvent,
  type AuditExportDownload,
  type AuditExportFormat,
  type AuditExportHistoryItem,
  type AuditExportRangePreset,
  type AuditPersonOption,
} from './audit-export-api'
import './audit-export.css'

const connectorChanges = new Map([
  ['mail.connection', 'Outbound email changed'],
  ['connections.intune', 'Intune connection changed'],
  ['fleet.git.credential', 'Configuration repository token changed'],
  ['fleet.git.proposal', 'Configuration proposal token changed'],
  ['fleet.git.webhook', 'GitHub webhook changed'],
  ['packages.storage', 'Package storage changed'],
])

function timelineLabel(event: AuditTimelineEvent) {
  if (event.eventType === 'settings.runtime.changed' && event.changes?.field) {
    const label = connectorChanges.get(event.changes.field)
    if (label) return label
  }
  return auditEventLabel(event.eventType)
}

/** The timeline table: the console Table, one row per recorded event. */
export function AuditTimelineTable({
  items,
  onSelect,
  timelineQuery,
}: {
  readonly items: readonly AuditTimelineEvent[]
  readonly onSelect: (item: AuditTimelineEvent) => void
  readonly timelineQuery?: string
}) {
  const timelineColumns: readonly TableColumn<AuditTimelineEvent>[] = [
    {
      key: 'occurredAt',
      header: 'Occurred',
      primary: true,
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.occurredAt }} />
      ),
    },
    {
      key: 'eventType',
      header: 'Event',
      render: (item) => {
        const outcome = item.localCommandOutcome
        return outcome ? (
          <>
            <div>{timelineLabel(item)}</div>
            <div>
              {localCommandLabels[outcome.commandKind]}:{' '}
              {localCommandDispositionLabels[outcome.disposition]}
            </div>
          </>
        ) : (
          timelineLabel(item)
        )
      },
    },
    {
      key: 'actorUserId',
      header: 'Actor',
      render: (item) => <AuditActor event={item} />,
    },
    {
      key: 'subjectId',
      header: 'Subject',
      render: (item) => (
        <AuditSubject event={item} timelineQuery={timelineQuery} />
      ),
    },
    {
      key: 'id',
      header: 'Details',
      render: (item) => (
        <Button
          type="button"
          variant="secondary"
          size="sm"
          onClick={() => onSelect(item)}
        >
          View
        </Button>
      ),
    },
  ]
  return (
    <Table
      caption="Audit event timeline"
      columns={timelineColumns}
      rows={items}
      rowKey={(item) => item.id}
      empty="No matching events."
      density="dense"
      stickyHeader
      layout="cards"
    />
  )
}

/**
 * A request in flight reads as loading even when the previous one failed: the
 * stale error is replaced by the skeleton until the new read settles.
 */
export function auditTimelineView(
  loading: boolean,
  failure: ConsoleAPIError | null,
): 'loading' | 'failed' | 'table' {
  if (loading) return 'loading'
  return failure === null ? 'table' : 'failed'
}

/** Sort only loaded jobs; an untouched table keeps the order from the API. */
export function sortAuditExportHistory(
  items: readonly AuditExportHistoryItem[],
  sort: TableSort<'createdAt'> | null,
): readonly AuditExportHistoryItem[] {
  if (sort === null) return items
  const direction = sort.direction === 'ascending' ? 1 : -1
  // The API can emit microseconds, which Date.parse alone would discard.
  const fraction = (value: string) => Number(value.match(/\.\d+/)?.[0] ?? 0)
  return [...items].sort((left, right) => {
    const byCreated =
      Date.parse(left.createdAt) - Date.parse(right.createdAt) ||
      fraction(left.createdAt) - fraction(right.createdAt)
    return byCreated * direction || left.id.localeCompare(right.id)
  })
}

const auditEventIdPattern = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u
const nilAuditEventId = '00000000-0000-0000-0000-000000000000'

/** Open an exact selection on the Audit route without loading the list view. */
export function AuditExportRoute() {
  const [parameters] = useSearchParams()
  const { state } = useLocation()
  const { hasFleetCapability } = useCapabilities()
  if (!hasFleetCapability('audit.read'))
    return (
      <ListPage eyebrow="Activity" title="Audit log">
        <PermissionState capability="audit.read" />
      </ListPage>
    )

  const eventId = parameters.get('eventId')
  if (eventId === null) return <AuditExportPage />
  const from = parameters.get('from') ?? ''
  const until = parameters.get('until') ?? ''
  const valid =
    [...parameters.keys()].every(
      (key) =>
        ['eventId', 'from', 'until'].includes(key) &&
        parameters.getAll(key).length === 1,
    ) &&
    (!parameters.has('from') || from !== '') &&
    (!parameters.has('until') || until !== '') &&
    eventId.length === 36 &&
    auditEventIdPattern.test(eventId) &&
    eventId !== nilAuditEventId
  const returnFilters =
    state !== null &&
    typeof state === 'object' &&
    typeof state.auditTimelineQuery === 'string'
      ? new URLSearchParams(state.auditTimelineQuery)
      : new URLSearchParams()
  returnFilters.delete('eventId')
  const returnQuery = returnFilters.toString()
  return (
    <ListPage eyebrow="Activity" title="Audit log">
      <section aria-labelledby="audit-timeline-heading">
        <h2 id="audit-timeline-heading">Event timeline</h2>
        {valid ? (
          <ExactAuditEvent
            key={parameters.toString()}
            eventId={eventId}
            from={from}
            until={until}
            timelineQuery={returnQuery}
          />
        ) : (
          <p role="alert">Audit event unavailable.</p>
        )}
        <Link
          to={
            returnQuery
              ? `${consoleHref('audit-export')}?${returnQuery}`
              : consoleHref('audit-export')
          }
        >
          {returnQuery ? 'Back to filtered events' : 'Show all events'}
        </Link>
      </section>
    </ListPage>
  )
}

function ExactAuditEvent({
  eventId,
  from,
  until,
  timelineQuery,
}: {
  readonly eventId: string
  readonly from: string
  readonly until: string
  readonly timelineQuery: string
}) {
  const { sessionIdentity } = useCapabilities()
  const [result, setResult] = useState<{
    readonly sessionIdentity: object
    readonly event: AuditTimelineEvent | null
  } | null>(null)
  const [details, setDetails] = useState<AuditTimelineEvent | null>(null)
  const fromHome =
    useLocation().state?.reviewFromHome === 'emergency:' + eventId
  useEffect(() => {
    const controller = new AbortController()
    const settle = (event: AuditTimelineEvent | null) => {
      if (controller.signal.aborted) return
      setResult({ sessionIdentity, event })
      if (fromHome) setDetails(event)
    }
    void createAuditExportApiClient()
      .timeline(
        {
          category: '',
          actor: '',
          search: '',
          eventNames: [],
          eventId,
          from,
          until,
        },
        controller.signal,
      )
      .then(
        ({ items }) => {
          const [event] = items
          settle(items.length === 1 && event?.id === eventId ? event : null)
        },
        () => settle(null),
      )
    return () => controller.abort()
  }, [eventId, from, until, sessionIdentity, fromHome])
  if (result?.sessionIdentity !== sessionIdentity)
    return <DataLoadingState label="Loading audit event" rows={1} />
  const { event } = result
  if (event === null) return <p role="alert">Audit event unavailable.</p>
  return (
    <>
      <AuditTimelineTable
        items={[event]}
        onSelect={setDetails}
        timelineQuery={timelineQuery}
      />
      {details === event ? (
        <AuditEventDetails
          event={event}
          close={() => setDetails(null)}
          fromHome={fromHome}
          from={from}
          until={until}
          timelineQuery={timelineQuery}
        />
      ) : null}
    </>
  )
}

function AuditName({
  id,
  name,
  kind,
  timelineQuery,
}: {
  readonly id: string
  readonly name: string
  readonly kind: NonNullable<AuditTimelineEvent['subjectKind']>
  readonly timelineQuery?: string
}) {
  const { hasCapability } = useCapabilities()
  let href: string | undefined
  switch (kind) {
    case 'person':
      href = hasCapability('access.read')
        ? consoleHref('access', undefined, { usersSearch: id })
        : consoleHref('audit-export', undefined, { actor: id })
      break
    case 'group':
      if (hasCapability('device-groups.read'))
        href = consoleHref('fleet-group-detail', { groupId: id })
      break
    case 'operation':
      if (hasCapability('operations.read'))
        href = consoleHref('operation-detail', { operationId: id })
      break
    case 'signed-package':
      if (hasCapability('fleet.read'))
        href = consoleHref('mdm-package-catalogue', undefined, { item: id })
      break
    case 'brewfile':
      if (hasCapability('brewfiles.manage'))
        href = consoleHref('brewfiles', undefined, { search: id })
      break
    case 'device':
      href = hasCapability('fleet.read')
        ? consoleHref('fleet-device', { deviceId: id })
        : consoleHref('audit-export', undefined, { device: id })
      break
    case 'enrolment':
      href = hasCapability('fleet.read')
        ? consoleHref('mdm-enrolment-detail', { enrolmentId: id })
        : consoleHref('audit-export', undefined, { device: id })
      break
  }
  return href ? (
    <Link
      to={href}
      state={
        kind === 'operation'
          ? { auditTimelineQuery: timelineQuery ?? '' }
          : undefined
      }
    >
      {name}
    </Link>
  ) : (
    <>{name}</>
  )
}

function AuditActor({ event }: { readonly event: AuditTimelineEvent }) {
  if (event.actorTokenId)
    return (
      <>
        <span title={event.actorTokenId}>
          {event.actorTokenName || 'API token (name unavailable)'}
        </span>
        {event.actorUserId ? (
          <span title={event.actorUserId}>
            {' · '}
            {event.actorUserName ? (
              <AuditName
                id={event.actorUserId}
                name={event.actorUserName}
                kind="person"
              />
            ) : (
              'Person (name unavailable)'
            )}
          </span>
        ) : null}
      </>
    )
  const id = event.actorUserId ?? event.actorDeviceId
  if (id === null) return 'System'
  const kind = event.actorUserId === null ? 'device' : 'person'
  const name = kind === 'person' ? event.actorUserName : event.actorDeviceName
  return (
    <span title={id}>
      {name ? (
        <AuditName id={id} name={name} kind={kind} />
      ) : (
        `${kind === 'person' ? 'Person' : 'Device'} (name unavailable)`
      )}
    </span>
  )
}

function AuditSubject({
  event,
  timelineQuery,
}: {
  readonly event: AuditTimelineEvent
  readonly timelineQuery?: string
}) {
  return event.subjectId && event.subjectName && event.subjectKind ? (
    <AuditName
      id={event.subjectId}
      name={event.subjectName}
      kind={event.subjectKind}
      timelineQuery={timelineQuery}
    />
  ) : (
    <code>{event.subjectId ?? 'None'}</code>
  )
}

function AuditEventDetails({
  event,
  fromHome = false,
  close,
  timelineQuery,
  from,
  until,
  filterDevice,
}: {
  readonly event: AuditTimelineEvent
  readonly close: () => void
  readonly timelineQuery?: string
  readonly from: string
  readonly until: string
  readonly filterDevice?: (id: string) => void
  readonly fromHome?: boolean
}) {
  const canReadOperations = useCapability('operations.read')
  const exact = new URLSearchParams({ eventId: event.id })
  if (from) exact.set('from', from)
  if (until) exact.set('until', until)
  const device =
    event.subjectKind === 'device' || event.subjectKind === 'enrolment'
      ? event.subjectId
      : event.actorDeviceId
  return (
    <CreateDrawer open title="Audit event details" onClose={close}>
      <dl className="audit-event-facts">
        <dt>Source</dt>
        <dd>
          {event.localCommandOutcome
            ? 'Reported by the device'
            : 'Audit log record'}
        </dd>
        <dt>Local time</dt>
        <dd>
          <Timestamp value={{ kind: 'rfc3339', value: event.occurredAt }} />
        </dd>
        <dt>{event.occurredAt.endsWith('Z') ? 'UTC time' : 'Recorded time'}</dt>
        <dd>
          <code>{event.occurredAt}</code>
        </dd>
        <dt>Event ID</dt>
        <dd>
          <Link
            to={`${consoleHref('audit-export')}?${exact}`}
            state={
              timelineQuery === undefined
                ? undefined
                : { auditTimelineQuery: timelineQuery }
            }
          >
            <code>{event.id}</code>
          </Link>
        </dd>
        <dt>Event</dt>
        <dd>{timelineLabel(event)}</dd>
        <dt>Event type</dt>
        <dd>
          <code>{event.eventType}</code>
        </dd>
        <dt>Actor</dt>
        <dd>
          <AuditActor event={event} />
        </dd>
        <dt>Subject</dt>
        <dd>
          <AuditSubject event={event} timelineQuery={timelineQuery} />
          {event.eventType === 'operation.created' ? (
            <p>
              This audit entry records creation, not a device outcome.
              {canReadOperations && event.subjectId ? (
                <>
                  {' '}
                  <Link
                    to={consoleHref('operation-detail', {
                      operationId: event.subjectId,
                    })}
                    state={{ auditTimelineQuery: timelineQuery ?? '' }}
                  >
                    View operation outcomes
                  </Link>
                </>
              ) : null}
            </p>
          ) : null}
        </dd>
        {event.localCommandOutcome ? (
          <>
            <dt>Local command</dt>
            <dd>{localCommandLabels[event.localCommandOutcome.commandKind]}</dd>
            <dt>Outcome</dt>
            <dd>
              {
                localCommandDispositionLabels[
                  event.localCommandOutcome.disposition
                ]
              }
            </dd>
          </>
        ) : null}
        {event.exportSummary ? (
          <>
            <dt>Export kind</dt>
            <dd>Compliance posture</dd>
            <dt>Export scope</dt>
            <dd>Devices</dd>
            <dt>Export rows</dt>
            <dd>{event.exportSummary.rowCount}</dd>
          </>
        ) : null}
      </dl>
      <EmergencyEventReview eventId={event.id} />
      {fromHome && (
        <Link className="ui-inline-link mt-3 inline-block" to="/">
          Back to Home
        </Link>
      )}
      {device ? (
        filterDevice ? (
          <Button
            type="button"
            variant="secondary"
            onClick={() => filterDevice(device)}
          >
            Filter events for this device
          </Button>
        ) : (
          <Link
            to={`${consoleHref('audit-export')}?${new URLSearchParams({ device, ...(from ? { from } : {}), ...(until ? { until } : {}) })}`}
          >
            Filter events for this device
          </Link>
        )
      ) : null}
      {event.changes ? (
        <section aria-label="Recorded changes">
          <h3>Recorded changes</h3>
          {event.changes.field ? (
            <p>
              <code>{event.changes.field}</code>
            </p>
          ) : null}
          <dl>
            <dt>Before</dt>
            <dd>
              <pre>{JSON.stringify(event.changes.before, null, 2)}</pre>
            </dd>
            <dt>After</dt>
            <dd>
              <pre>{JSON.stringify(event.changes.after, null, 2)}</pre>
            </dd>
          </dl>
        </section>
      ) : null}
    </CreateDrawer>
  )
}

export function AuditExportPage() {
  const { sessionIdentity, hasFleetCapability } = useCapabilities()
  const canExport = hasFleetCapability('audit.export')
  const [scope, setScope] = useState({
    sessionIdentity,
    canExport,
    generation: 0,
  })
  let current = scope
  if (
    scope.sessionIdentity !== sessionIdentity ||
    scope.canExport !== canExport
  ) {
    current = { sessionIdentity, canExport, generation: scope.generation + 1 }
    setScope(current)
  }
  // Replace the page state in the same commit as the authority change. An
  // effect that clears it later would leave old rows, cursors and draft
  // actions mounted under the replacement session.
  return (
    <SessionAuditExportPage
      key={current.generation}
      sessionIdentity={current.sessionIdentity}
      canExport={current.canExport}
    />
  )
}

function SessionAuditExportPage({
  sessionIdentity,
  canExport,
}: {
  readonly sessionIdentity: object
  readonly canExport: boolean
}) {
  const { hash, key: routeKey, pathname } = useLocation()
  const { hasCapability, hasFleetCapability } = useCapabilities()
  const [parameters, setParameters] = useSearchParams()
  const requestedView = parameters.get('view')
  const view =
    requestedView === 'history' ||
    (requestedView === null && hash === '#audit-export-history')
      ? 'history'
      : requestedView === 'delivery' ||
          (requestedView === null && hash === '#audit-stream-heading')
        ? 'delivery'
        : 'timeline'
  const showTimeline = view === 'timeline'
  const showHistory = view === 'history' && canExport
  function auditViewHref(next: 'timeline' | 'history' | 'delivery') {
    const target = new URLSearchParams(parameters)
    if (next === 'timeline') target.delete('view')
    else target.set('view', next)
    return { pathname, search: target.toString() }
  }
  const api = useMemo(() => createAuditExportApiClient(), [])
  const [currentFormat, setCurrentFormat] = useState<AuditExportFormat>('json')
  const [retainedFormat, setRetainedFormat] =
    useState<AuditExportFormat>('json')
  const [eventTypes, setEventTypes] = useState<readonly string[]>([])
  const [eventTypeOptions, setEventTypeOptions] = useState<readonly string[]>(
    [],
  )
  const [eventTypeSearch, setEventTypeSearch] = useState('')
  const [history, setHistory] = useState<readonly AuditExportHistoryItem[]>([])
  const [historySort, setHistorySort] = useState<TableSort<'createdAt'> | null>(
    null,
  )
  const historyRows = useMemo(
    () => sortAuditExportHistory(history, historySort),
    [history, historySort],
  )
  const [from, setFrom] = useState('')
  const [until, setUntil] = useState('')
  const [rangePreset, setRangePreset] = useState<AuditExportRangePreset>('24h')
  // The retained export keeps these options when the dialog closes.
  const retainedDraft = JSON.stringify([
    retainedFormat,
    eventTypes,
    from,
    until,
    rangePreset,
  ])
  const [lastExport, setLastExport] = useState(retainedDraft)
  useUnsavedChanges(retainedDraft !== lastExport)
  const [historyAttempt, setHistoryAttempt] = useState(0)
  const [historyResult, setHistoryResult] = useState<{
    readonly attempt: number
    readonly error?: string
  } | null>(null)
  const historyLoading = historyResult?.attempt !== historyAttempt
  const historyError = historyLoading ? undefined : historyResult?.error
  const [timeline, setTimeline] = useState<readonly AuditTimelineEvent[]>([])
  const timelineCategory = parameters.get('category') ?? ''
  const timelineNames = useMemo(() => parameters.getAll('name'), [parameters])
  const timelineActor = parameters.get('actor') ?? ''
  const timelineDevice = parameters.get('device') ?? ''
  const timelineFrom = parameters.get('from') ?? ''
  const timelineUntil = parameters.get('until') ?? ''
  const [timelineFromDraft, writeTimelineFrom] = useAddressDraft(
    timelineFrom.slice(0, 10),
  )
  const [timelineUntilDraft, writeTimelineUntil] = useAddressDraft(
    timelineUntil.slice(0, 10),
  )
  const [timelineActorDraft, setTimelineActorDraft] = useState(timelineActor)
  const [peopleSearch, setPeopleSearch] = useState('')
  const [peopleResult, setPeopleResult] = useState<{
    readonly search: string
    readonly items: readonly AuditPersonOption[]
    readonly failed?: boolean
  } | null>(null)
  const [peopleAttempt, setPeopleAttempt] = useState(0)
  const people = peopleResult?.search === peopleSearch ? peopleResult.items : []
  const actorLabel = (id: string) =>
    id === 'system'
      ? 'System'
      : (people.find((person) => person.id === id)?.name ??
        timeline.find(
          (event) => event.actorUserId === id && event.actorUserName,
        )?.actorUserName ??
        id)
  const deviceLabel =
    timeline.find(
      (event) => event.subjectId === timelineDevice && event.subjectName,
    )?.subjectName ??
    timeline.find(
      (event) =>
        event.actorDeviceId === timelineDevice && event.actorDeviceName,
    )?.actorDeviceName ??
    timelineDevice
  const timelineSearch = parameters.get('search') ?? ''
  const [timelineSearchDraft, writeTimelineSearch] =
    useAddressDraft(timelineSearch)
  const [settledSearch, setSettledSearch] = useState(timelineSearch)
  const [timelinePage, setTimelinePage] = useState(1)
  const [timelineHasMore, setTimelineHasMore] = useState(false)
  const [windowTruncated, setWindowTruncated] = useState(false)
  const [windowToken, setWindowToken] = useState('')
  const [windowReset, setWindowReset] = useState(0)
  const timelineQuery = parameters.toString()
  const [windowQuery, setWindowQuery] = useState(timelineQuery)
  const windowRef = useRef<{
    query: string
    token: string
    cursors: readonly string[]
  }>({ query: timelineQuery, token: '', cursors: [] })
  const [timelineLoading, setTimelineLoading] = useState(true)
  const [timelineFailure, setTimelineFailure] =
    useState<ConsoleAPIError | null>(null)
  const [timelineAttempt, setTimelineAttempt] = useState(0)
  const [selectedEvent, setSelectedEvent] = useState<AuditTimelineEvent | null>(
    null,
  )
  const [catalogueFailure, setCatalogueFailure] = useState<{
    readonly detail: string
    readonly retryable: boolean
  } | null>(null)
  const [catalogueAttempt, setCatalogueAttempt] = useState(0)

  // All downloads belong to this visit, even when navigation returns to the
  // same URL. Only current-filter downloads also depend on the timeline window.
  const retainedContext = useMemo(
    () => ({ sessionIdentity, canExport, routeKey, timelineQuery }),
    [sessionIdentity, canExport, routeKey, timelineQuery],
  )
  const windowContext = useMemo(
    () => ({ retainedContext, windowToken, windowReset }),
    [retainedContext, windowToken, windowReset],
  )
  const activeExportContexts = useRef<{
    retained: typeof retainedContext
    window: typeof windowContext
  } | null>(null)
  useLayoutEffect(() => {
    // Publish only committed contexts and invalidate them on unmount, before
    // a late response can save a Blob or publish a receipt.
    activeExportContexts.current = canExport
      ? { retained: retainedContext, window: windowContext }
      : null
    return () => {
      activeExportContexts.current = null
    }
  }, [canExport, retainedContext, windowContext])
  const [download, setDownload] = useState<{
    readonly context: typeof retainedContext | typeof windowContext
    readonly busy?: boolean
    readonly error?: string
    readonly createError?: string
    readonly receipt?: AuditExportDownload
  } | null>(null)
  const currentDownload =
    download?.context === retainedContext || download?.context === windowContext
      ? download
      : null
  if (download !== currentDownload) setDownload(null)
  const busy = currentDownload?.busy ?? false
  const error = currentDownload?.error
  const createError = currentDownload?.createError
  const receipt = currentDownload?.receipt

  // The Audit log tab and browser history can change the applied query without
  // remounting this page. Reset the window UI before it renders those filters.
  if (windowQuery !== timelineQuery) {
    setWindowQuery(timelineQuery)
    setTimelineActorDraft(timelineActor)
    setPeopleSearch('')
    setTimelinePage(1)
    setTimeline([])
    setTimelineHasMore(false)
    setWindowTruncated(false)
    setWindowToken('')
    setTimelineLoading(true)
    setTimelineFailure(null)
    setSelectedEvent(null)
  }

  useEffect(() => {
    if (!showTimeline) return
    const controller = new AbortController()
    const timer = window.setTimeout(
      () => {
        void api.people(peopleSearch, controller.signal).then(
          (items) => {
            if (!controller.signal.aborted)
              setPeopleResult({ search: peopleSearch, items })
          },
          () => {
            if (!controller.signal.aborted)
              setPeopleResult({ search: peopleSearch, items: [], failed: true })
          },
        )
      },
      peopleSearch ? 300 : 0,
    )
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [api, peopleSearch, peopleAttempt, showTimeline])

  useEffect(() => {
    if (!showTimeline) return
    let active = true
    void api.eventTypes().then(
      (types) => {
        if (!active) return
        setEventTypeOptions(types)
        setCatalogueFailure(null)
      },
      (caught: unknown) => {
        if (!active) return
        setCatalogueFailure(
          caught instanceof ConsoleAPIError
            ? {
                detail: consoleAPIErrorMessage(caught),
                retryable: consoleAPIErrorRetryable(caught),
              }
            : { detail: '', retryable: true },
        )
      },
    )
    return () => {
      active = false
    }
  }, [api, catalogueAttempt, showTimeline])
  useEffect(() => {
    if (!showHistory) return
    let active = true
    void api.list().then(
      (jobs) => {
        if (!active) return
        setHistory(jobs)
        setHistoryResult({ attempt: historyAttempt })
      },
      (caught: unknown) => {
        if (!active) return
        setHistoryResult({
          attempt: historyAttempt,
          error:
            caught instanceof ConsoleAPIError
              ? consoleAPIErrorMessage(caught, 'read')
              : 'Audit export history could not be loaded.',
        })
      },
    )
    return () => {
      active = false
    }
  }, [api, historyAttempt, showHistory])
  useEffect(() => {
    const timer = window.setTimeout(() => {
      if (timelineSearch !== settledSearch) {
        setTimelineLoading(true)
        setSettledSearch(timelineSearch)
      }
    }, 300)
    return () => window.clearTimeout(timer)
  }, [timelineSearch, settledSearch])
  useEffect(() => {
    if (!showTimeline) return
    // A server-issued cursor belongs to the query that acquired it. Invalidate
    // it even if the new search is still settling and this effect cannot read.
    if (windowRef.current.query !== timelineQuery)
      windowRef.current = { query: timelineQuery, token: '', cursors: [] }
    if (timelineSearch !== settledSearch) return
    let active = true
    const controller = new AbortController()
    const cursorWindow = windowRef.current
    const cursor =
      timelinePage === 1
        ? cursorWindow.token
        : cursorWindow.cursors[timelinePage - 2]
    void api
      .timeline(
        {
          category: timelineCategory,
          actor: timelineActor,
          search: settledSearch,
          eventNames: timelineNames,
          from: timelineFrom,
          until: timelineUntil,
          device: timelineDevice,
          ...(cursor ? { cursor } : {}),
        },
        controller.signal,
      )
      .then(
        (result) => {
          if (active) {
            setTimeline(result.items)
            setTimelineHasMore(result.hasMore)
            setWindowTruncated(result.windowTruncated)
            cursorWindow.token = result.windowToken
            setWindowToken(result.windowToken)
            if (result.nextCursor && result.hasMore) {
              cursorWindow.cursors = [
                ...cursorWindow.cursors.slice(0, timelinePage - 1),
                result.nextCursor,
              ]
            }
            setTimelineLoading(false)
            setTimelineFailure(null)
          }
        },
        (caught: unknown) => {
          if (active) {
            setTimeline([])
            setTimelineHasMore(false)
            cursorWindow.token = ''
            setWindowToken('')
            setTimelineLoading(false)
            setTimelineFailure(listFailure(caught))
          }
        },
      )
    return () => {
      active = false
      controller.abort()
    }
  }, [
    api,
    timelineCategory,
    timelineNames,
    timelineActor,
    timelineFrom,
    timelineUntil,
    timelineDevice,
    timelineSearch,
    settledSearch,
    showTimeline,
    timelineQuery,
    timelinePage,
    timelineAttempt,
  ])
  const groupedEventTypes = groupAuditEventTypes(eventTypeOptions)
  const matchingEventTypes = eventTypeOptions.filter(
    (item) =>
      item.toLowerCase().includes(eventTypeSearch.trim().toLowerCase()) ||
      auditEventLabel(item)
        .toLowerCase()
        .includes(eventTypeSearch.trim().toLowerCase()),
  )

  function updateTimelineFilters(
    filters: Partial<{
      category: string
      actor: string
      device: string
      from: string
      until: string
      search: string
      name: readonly string[]
    }>,
    options?: NavigateOptions,
  ) {
    const next = new URLSearchParams(parameters)
    for (const [key, value] of Object.entries(filters)) {
      if (value === undefined) continue
      next.delete(key)
      if (typeof value === 'string') {
        if (value !== '') next.set(key, value)
      } else {
        for (const name of value) next.append(key, name)
      }
    }
    const changed = next.toString() !== timelineQuery
    // A typed draft can be ahead of the rendered address, so always write it.
    if (changed || options !== undefined)
      setParameters(next, { replace: true, ...options })
    if (changed || timelinePage === 1) return
    setSelectedEvent(null)
    setTimelineLoading(true)
    windowRef.current = { query: timelineQuery, token: '', cursors: [] }
    setWindowToken('')
    setWindowReset((reset) => reset + 1)
    setTimelinePage(1)
  }

  const currentExportBlocked =
    busy ||
    timelineLoading ||
    !windowToken ||
    timelineSearch !== settledSearch ||
    timelineActorDraft !== timelineActor
  const currentExportScope = {
    eventTypes: timelineNames,
    windowToken,
    ...(timelineCategory ? { category: timelineCategory } : {}),
    ...(timelineActor ? { actorId: timelineActor } : {}),
    ...(timelineDevice ? { deviceId: timelineDevice } : {}),
    ...(timelineFrom ? { from: timelineFrom } : {}),
    ...(timelineUntil ? { until: timelineUntil } : {}),
    ...(settledSearch ? { search: settledSearch } : {}),
  }

  async function runDownload(
    load: () => Promise<AuditExportDownload>,
    kind: 'retained' | 'window' | 'redownload',
    close?: () => void,
  ) {
    const scope = kind === 'window' ? 'window' : 'retained'
    const context = scope === 'window' ? windowContext : retainedContext
    const isActive = () => activeExportContexts.current?.[scope] === context
    if (busy || !isActive()) return
    setDownload({ context, busy: true })
    try {
      const artifact = await load()
      if (!isActive()) return
      downloadAuditExportArtifact(artifact)
      setDownload({ context, receipt: artifact })
      if (kind !== 'redownload') setHistoryAttempt((attempt) => attempt + 1)
      if (kind === 'retained') {
        setCatalogueAttempt((attempt) => attempt + 1)
        close?.()
      }
    } catch (caught) {
      if (!isActive()) return
      const message =
        caught instanceof ConsoleAPIError
          ? caught.message
          : kind === 'redownload'
            ? 'The retained audit export could not be downloaded.'
            : 'The audit export could not be created.'
      // A refused create stays in the open dialog, not behind it.
      setDownload(
        kind === 'retained'
          ? { context, createError: message }
          : { context, error: message },
      )
    }
  }

  function submit(close: () => void) {
    return runDownload(
      () =>
        api.exportArtifact({
          format: retainedFormat,
          scope: auditExportScope({
            eventTypes,
            preset: rangePreset,
            customFrom: from,
            customUntil: until,
          }),
        }),
      'retained',
      () => {
        setLastExport(retainedDraft)
        close()
      },
    )
  }

  function exportCurrentView() {
    if (currentExportBlocked) return
    return runDownload(
      () =>
        api.exportArtifact({
          format: currentFormat,
          scope: currentExportScope,
        }),
      'window',
    )
  }

  function redownload(item: AuditExportHistoryItem) {
    return runDownload(() => api.downloadArtifact(item.id), 'redownload')
  }

  const historyColumns: readonly TableColumn<
    AuditExportHistoryItem,
    'createdAt'
  >[] = [
    {
      key: 'createdAt',
      header: 'Created',
      primary: true,
      sortKey: 'createdAt',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.createdAt }} />
      ),
    },
    {
      key: 'requestedByUserId',
      header: 'Requester',
      render: (item) => <code>{item.requestedByUserId}</code>,
    },
    {
      key: 'scope',
      header: 'Artifact scope',
      render: (item) => (
        <span id={`audit-artifact-scope-${item.id}`}>
          <strong>
            {item.scope.windowToken ? 'Filtered timeline' : 'Retained history'}
          </strong>
          {': '}
          {item.scope.eventTypes.length === 0
            ? 'All event types'
            : item.scope.eventTypes.join(', ')}
          {item.scope.category ? `; category: ${item.scope.category}` : ''}
          {item.scope.actorId
            ? `; actor: ${item.scope.actorId === 'system' ? 'System' : item.scope.actorId}`
            : ''}
          {item.scope.deviceId ? `; device: ${item.scope.deviceId}` : ''}
          {item.scope.search ? `; text: ${item.scope.search}` : ''}
          {item.scope.windowToken ? (
            <>
              ; recent 10,000-event window: {item.scope.windowLower?.at} /{' '}
              {item.scope.windowLower?.id} to {item.scope.windowUpper?.at} /{' '}
              {item.scope.windowUpper?.id}; older raw events{' '}
              {item.scope.windowTruncated ? 'excluded' : 'not present'}
            </>
          ) : null}
          {item.scope.from ? (
            <>
              {' '}
              from{' '}
              <Timestamp value={{ kind: 'rfc3339', value: item.scope.from }} />
            </>
          ) : null}
          {item.scope.until ? (
            <>
              {' '}
              until{' '}
              <Timestamp value={{ kind: 'rfc3339', value: item.scope.until }} />
            </>
          ) : null}
        </span>
      ),
    },
    {
      key: 'rowCount',
      header: 'Rows',
      render: (item) => (
        <>
          {item.rowCount} of {item.maximumRows}
          {item.truncated ? ' (truncated)' : ''}
        </>
      ),
    },
    {
      key: 'state',
      header: 'State and expiry',
      render: (item) =>
        item.state === 'expired' ? (
          <>
            Expired{' '}
            <Timestamp value={{ kind: 'rfc3339', value: item.expiresAt }} />
          </>
        ) : (
          <>
            Available until{' '}
            <Timestamp value={{ kind: 'rfc3339', value: item.expiresAt }} />
          </>
        ),
    },
    {
      key: 'id',
      header: 'Download',
      render: (item) => (
        <Button
          type="button"
          variant="secondary"
          disabled={busy || item.state === 'expired'}
          aria-describedby={`audit-artifact-scope-${item.id}`}
          onClick={() => void redownload(item)}
        >
          Download {item.format.toUpperCase()}
        </Button>
      ),
    },
  ]
  const timelineView = auditTimelineView(timelineLoading, timelineFailure)
  return (
    <ListPage
      eyebrow="Activity"
      title="Audit log"
      description={
        view === 'history'
          ? 'Find and download a previously generated audit file.'
          : view === 'delivery'
            ? 'Configure continuous delivery of audit events.'
            : 'Investigate recorded events and export the evidence in scope.'
      }
      about={
        showTimeline
          ? 'Pages use fixed upper and lower event boundaries. Retention removals or backdated insertions can change membership.'
          : undefined
      }
      actions={
        <nav
          aria-label="Audit workspaces"
          className="audit-log-export__navigation"
        >
          <Link
            to={auditViewHref('timeline')}
            aria-current={showTimeline ? 'page' : undefined}
          >
            Event timeline
          </Link>
          {canExport ? (
            <>
              <Link
                to={auditViewHref('history')}
                aria-current={showHistory ? 'page' : undefined}
              >
                Export history
              </Link>
              <Link
                to={auditViewHref('delivery')}
                aria-current={view === 'delivery' ? 'page' : undefined}
              >
                Log stream destination
              </Link>
            </>
          ) : null}
        </nav>
      }
      filters={
        !showTimeline ? undefined : (
          <FilterBar label="Audit log filters">
            <Field id="audit-timeline-search" label="Search event names">
              <input
                type="search"
                value={timelineSearchDraft}
                onChange={(event) => {
                  const next = event.currentTarget.value
                  updateTimelineFilters(
                    { search: next },
                    writeTimelineSearch(next),
                  )
                }}
              />
            </Field>
            <Field id="audit-timeline-category" label="Category">
              <NativeSelect
                value={timelineCategory}
                onChange={(event) => {
                  const category = event.currentTarget.value
                  updateTimelineFilters({
                    category,
                    name: auditNamesForCategory(timelineNames, category),
                  })
                }}
              >
                <option value="">All categories</option>
                {groupedEventTypes.map((group) => (
                  <option key={group.category} value={group.category}>
                    {group.label}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field id="audit-timeline-from" label="From (UTC)">
              <input
                type="date"
                value={timelineFromDraft}
                onChange={(event) => {
                  const date = event.currentTarget.value
                  updateTimelineFilters(
                    { from: date ? `${date}T00:00:00Z` : '' },
                    writeTimelineFrom(date),
                  )
                }}
              />
            </Field>
            <Field id="audit-timeline-until" label="Until (UTC, exclusive)">
              <input
                type="date"
                value={timelineUntilDraft}
                onChange={(event) => {
                  const date = event.currentTarget.value
                  updateTimelineFilters(
                    { until: date ? `${date}T00:00:00Z` : '' },
                    writeTimelineUntil(date),
                  )
                }}
              />
            </Field>
            <Field id="audit-timeline-person-search" label="Find a person">
              <input
                type="search"
                maxLength={50}
                value={peopleSearch}
                onChange={(event) => setPeopleSearch(event.currentTarget.value)}
              />
            </Field>
            <Field id="audit-timeline-actor" label="Actor">
              <NativeSelect
                value={timelineActorDraft}
                onChange={(event) =>
                  setTimelineActorDraft(event.currentTarget.value)
                }
              >
                <option value="">All actors</option>
                <option value="system">System</option>
                {timelineActorDraft &&
                timelineActorDraft !== 'system' &&
                !people.some((person) => person.id === timelineActorDraft) ? (
                  <option value={timelineActorDraft}>
                    {actorLabel(timelineActorDraft)}
                  </option>
                ) : null}
                {people.map((person) => (
                  <option key={person.id} value={person.id}>
                    {person.name}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            {peopleResult?.search !== peopleSearch ? (
              <span>Loading people…</span>
            ) : peopleResult.failed ? (
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setPeopleResult(null)
                  setPeopleAttempt((attempt) => attempt + 1)
                }}
              >
                Retry people search
              </Button>
            ) : people.length === 0 ? (
              <span>No matching people.</span>
            ) : null}
            <Button
              type="button"
              variant="secondary"
              onClick={() =>
                updateTimelineFilters({ actor: timelineActorDraft })
              }
            >
              Apply actor
            </Button>
            {timelineDevice ? (
              <Button
                type="button"
                variant="secondary"
                onClick={() => updateTimelineFilters({ device: '' })}
              >
                Clear device: {deviceLabel}
              </Button>
            ) : null}
          </FilterBar>
        )
      }
      toolbarActions={
        canExport && showTimeline ? (
          <div
            className="audit-log-export"
            role="toolbar"
            aria-label="Audit log toolbar"
          >
            <Field
              id="audit-current-export-format"
              label="Current filters format"
            >
              <NativeSelect
                value={currentFormat}
                disabled={busy}
                onChange={(event) =>
                  setCurrentFormat(
                    event.currentTarget.value as AuditExportFormat,
                  )
                }
              >
                <option value="json">JSON</option>
                <option value="csv">CSV</option>
              </NativeSelect>
            </Field>
            <Button
              type="button"
              variant="secondary"
              disabled={currentExportBlocked}
              aria-describedby="audit-current-export-scope"
              onClick={() => void exportCurrentView()}
            >
              Export current filters
            </Button>
            <details className="audit-log-export__scope">
              <summary>Export scope</summary>
              <p id="audit-current-export-scope">
                {currentFormat.toUpperCase()} of matching events across the
                fixed recent timeline window across all pages, up to 10,000
                rows. Event times are in UTC. This creates a file in Export
                history for 24 hours. The download reports any truncation.
                {currentExportScope.category
                  ? ` Category: ${currentExportScope.category}.`
                  : ''}
                {currentExportScope.actorId
                  ? ` Actor: ${actorLabel(currentExportScope.actorId)}.`
                  : ''}
                {currentExportScope.deviceId ? ` Device: ${deviceLabel}.` : ''}
                {timelineFrom ? ` From: ${timelineFrom}.` : ''}
                {timelineUntil ? ` Until: ${timelineUntil} (exclusive).` : ''}
                {currentExportScope.search
                  ? ` Search: ${currentExportScope.search}.`
                  : ''}
                {currentExportScope.eventTypes.length > 0
                  ? ` Exact names: ${currentExportScope.eventTypes.join(', ')}.`
                  : ''}
              </p>
            </details>
            {timelineActorDraft !== timelineActor ? (
              <small>Apply the actor filter before downloading.</small>
            ) : null}
          </div>
        ) : undefined
      }
      create={
        canExport && showTimeline
          ? {
              label: 'Export retained history',
              dialog: ({ open, close }) => (
                <CreateDialog
                  open={open}
                  dirty={false}
                  title="Retained-history export"
                  description="Search retained audit events using the time range and event types below. Downloads use UTC and include up to 10,000 rows, with sensitive values redacted. The saved file expires after 24 hours. The download reports any truncation."
                  submitLabel="Create and download export"
                  busy={busy}
                  error={createError}
                  onSubmit={() => void submit(close)}
                  onClose={() => {
                    if (createError) setDownload(null)
                    close()
                  }}
                >
                  <Field id="audit-export-format" label="Format">
                    <NativeSelect
                      value={retainedFormat}
                      onChange={(event) =>
                        setRetainedFormat(
                          event.currentTarget.value as AuditExportFormat,
                        )
                      }
                    >
                      <option value="json">JSON</option>
                      <option value="csv">CSV</option>
                    </NativeSelect>
                  </Field>
                  <fieldset>
                    <legend>Event types</legend>
                    <p>
                      Choose only from the server's closed audit vocabulary.
                      Leave every option clear to include all events.
                    </p>
                    <Field
                      id="audit-export-type-search"
                      label="Search event types"
                    >
                      <input
                        type="search"
                        value={eventTypeSearch}
                        onChange={(event) =>
                          setEventTypeSearch(event.currentTarget.value)
                        }
                      />
                    </Field>
                    {matchingEventTypes.length === 0 ? (
                      <p>No event types match.</p>
                    ) : (
                      groupAuditEventTypes(matchingEventTypes).map((group) => (
                        <div key={group.category}>
                          <h3>{group.label}</h3>
                          {group.types.map((item) => (
                            <label key={item}>
                              <input
                                type="checkbox"
                                aria-label={`Retained-history export event type: ${item}`}
                                checked={eventTypes.includes(item)}
                                onChange={(event) =>
                                  setEventTypes(
                                    event.currentTarget.checked
                                      ? [...eventTypes, item]
                                      : eventTypes.filter(
                                          (selected) => selected !== item,
                                        ),
                                  )
                                }
                              />{' '}
                              {auditEventLabel(item)} <code>{item}</code>
                            </label>
                          ))}
                        </div>
                      ))
                    )}
                  </fieldset>
                  <fieldset>
                    <legend>Time range</legend>
                    <Field id="audit-export-preset" label="Preset">
                      <NativeSelect
                        value={rangePreset}
                        onChange={(event) =>
                          setRangePreset(
                            event.currentTarget.value as AuditExportRangePreset,
                          )
                        }
                      >
                        <option value="24h">Last 24 hours</option>
                        <option value="7d">Last 7 days</option>
                        <option value="30d">Last 30 days</option>
                        <option value="custom">Custom range</option>
                      </NativeSelect>
                    </Field>
                    {rangePreset === 'custom' ? (
                      <>
                        <p>
                          Enter dates and times in{' '}
                          {Intl.DateTimeFormat().resolvedOptions().timeZone}.
                        </p>
                        <Field id="audit-export-from" label="From">
                          <input
                            type="datetime-local"
                            value={from}
                            onChange={(event) =>
                              setFrom(event.currentTarget.value)
                            }
                          />
                        </Field>
                        <Field id="audit-export-until" label="Until">
                          <input
                            type="datetime-local"
                            value={until}
                            onChange={(event) =>
                              setUntil(event.currentTarget.value)
                            }
                          />
                        </Field>
                      </>
                    ) : null}
                  </fieldset>
                </CreateDialog>
              ),
            }
          : undefined
      }
    >
      {showTimeline ? (
        <section aria-labelledby="audit-timeline-heading">
          <h2 id="audit-timeline-heading">Event timeline</h2>
          {catalogueFailure ? (
            <div role="alert">
              <p>
                Audit event types could not be loaded.
                {catalogueFailure.detail ? ` ${catalogueFailure.detail}` : ''}
              </p>
              {catalogueFailure.retryable ? (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setCatalogueFailure(null)
                    setCatalogueAttempt((attempt) => attempt + 1)
                  }}
                >
                  Retry event types
                </Button>
              ) : null}
            </div>
          ) : null}
          <details>
            <summary>
              Exact event names
              {timelineNames.length > 0
                ? ` (${timelineNames.length} selected)`
                : ''}
            </summary>
            <fieldset>
              <legend>Exact event names</legend>
              <p>Leave clear to include all names in the selected category.</p>
              {groupAuditEventTypes(
                auditNamesForCategory(eventTypeOptions, timelineCategory),
              ).map((group) => (
                <div key={group.category}>
                  <h3>{group.label}</h3>
                  {group.types.map((name) => (
                    <label key={name}>
                      <input
                        type="checkbox"
                        checked={timelineNames.includes(name)}
                        onChange={(event) =>
                          updateTimelineFilters({
                            name: event.currentTarget.checked
                              ? [...timelineNames, name]
                              : timelineNames.filter(
                                  (selected) => selected !== name,
                                ),
                          })
                        }
                      />{' '}
                      {auditEventLabel(name)} <code>{name}</code>
                    </label>
                  ))}
                </div>
              ))}
            </fieldset>
          </details>
          {timelineView === 'failed' && timelineFailure !== null ? (
            <DataErrorState
              subject="audit events"
              failure={timelineFailure}
              capability="audit.read"
              unchanged="Nothing on the server was changed."
              action={
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setTimelineLoading(true)
                    setTimelineFailure(null)
                    setTimelineAttempt((attempt) => attempt + 1)
                  }}
                >
                  Try again
                </Button>
              }
            />
          ) : timelineView === 'loading' ? (
            <DataLoadingState label="Loading audit events" rows={4} />
          ) : (
            <AuditTimelineTable
              items={timeline}
              onSelect={setSelectedEvent}
              timelineQuery={timelineQuery}
            />
          )}
          <Button
            type="button"
            variant="secondary"
            disabled={
              timelineLoading ||
              timelineSearch !== settledSearch ||
              timelinePage === 1
            }
            onClick={() => {
              setSelectedEvent(null)
              setTimelineLoading(true)
              setTimelinePage((page) => page - 1)
            }}
          >
            Previous
          </Button>
          <span> Page {timelinePage} </span>
          {windowTruncated ? (
            <span>
              Showing the newest 10,000 events in the selected time range before
              other filters. Narrow the dates to see older events.
            </span>
          ) : null}
          <Button
            type="button"
            variant="secondary"
            disabled={
              timelineLoading ||
              timelineSearch !== settledSearch ||
              !timelineHasMore ||
              timelinePage >= 200
            }
            onClick={() => {
              setSelectedEvent(null)
              setTimelineLoading(true)
              setTimelinePage((page) => page + 1)
            }}
          >
            Next
          </Button>
          {timelinePage >= 200 && timelineHasMore ? (
            <span>The viewer stops at 10,000 matching rows.</span>
          ) : null}
          {selectedEvent ? (
            <AuditEventDetails
              event={selectedEvent}
              close={() => setSelectedEvent(null)}
              timelineQuery={timelineQuery}
              from={timelineFrom}
              until={timelineUntil}
              filterDevice={(device) => updateTimelineFilters({ device })}
            />
          ) : null}
        </section>
      ) : null}
      {!showTimeline && !canExport ? (
        <PermissionState capability="audit.export" />
      ) : null}
      {canExport ? (
        <>
          {error ? <p role="alert">{error}</p> : null}
          {receipt ? (
            <section aria-labelledby="audit-export-receipt">
              <h2 id="audit-export-receipt">Export receipt</h2>
              <dl>
                <dt>Rows</dt>
                <dd>
                  {receipt.rowCount} of {receipt.maximumRows}
                  {receipt.truncated ? ' (truncated)' : ''}
                </dd>
                <dt>Evidence digest</dt>
                <dd>
                  <code>{receipt.digest}</code>
                </dd>
                <dt>Retained until</dt>
                <dd>
                  <Timestamp
                    value={{ kind: 'rfc3339', value: receipt.expiresAt }}
                  />
                </dd>
              </dl>
            </section>
          ) : null}
          {showHistory ? (
            <section aria-labelledby="audit-export-history">
              <h2 id="audit-export-history">Export history</h2>
              <p>
                Files record the scope and results saved at creation. Each file
                expires after 24 hours. History lists the latest 100 jobs and
                disables downloads of expired files.
              </p>
              <nav
                aria-label="Other report and export workspaces"
                className="audit-log-export__navigation"
              >
                {hasFleetCapability('reports.read') ? (
                  <Link
                    to={consoleHref('reports', undefined, {
                      view: 'schedules',
                    })}
                  >
                    Scheduled digests
                  </Link>
                ) : null}
                {hasCapability('fleet.read') ? (
                  <Link to={consoleHref('exports')}>Saved fleet exports</Link>
                ) : null}
              </nav>
              {historyError ? (
                <div role="alert">
                  <p>Export history could not be refreshed. {historyError}</p>
                  <Button
                    variant="secondary"
                    onClick={() => setHistoryAttempt((attempt) => attempt + 1)}
                  >
                    Retry export history
                  </Button>
                </div>
              ) : null}
              <Table
                caption="Audit export history"
                columns={historyColumns}
                rows={historyRows}
                sort={historySort}
                onSortChange={setHistorySort}
                rowKey={(item) => item.id}
                busy={historyLoading}
                empty={
                  historyLoading
                    ? 'Loading audit export history…'
                    : historyError
                      ? 'Export history is unavailable.'
                      : 'No audit export jobs yet.'
                }
                stickyHeader
                layout="cards"
              />
            </section>
          ) : null}
          {view === 'delivery' ? <AuditStreamPanel /> : null}
        </>
      ) : null}
    </ListPage>
  )
}

export function downloadAuditExportArtifact(artifact: AuditExportDownload) {
  const url = URL.createObjectURL(artifact.blob)
  const link = document.createElement('a')
  link.href = url
  link.download = artifact.filename
  link.style.display = 'none'
  document.body.appendChild(link)
  try {
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1_000)
  }
}
