import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useMemo, useState } from 'react'
import {
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  EmptyState,
  Field,
  FilterBar,
  ListPage,
  QueryBoundary,
  StatusWord,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { TargetPicker } from '../../components/target-picker'
import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { useConsoleQuery, type QueryState } from '../../lib/use-console-query'
import { NotificationLinkPanel } from './NotificationLinkPanel'
import {
  createNotificationSink,
  createNotificationSubscriptions,
  deleteNotificationSink,
  deleteNotificationSubscription,
  listNotificationEvents,
  listNotificationSinks,
  listNotificationSubscriptions,
  notificationSinkFailing as sinkIsDegraded,
  resumeNotificationSink,
  testNotificationSink,
  updateNotificationSink,
  type NotificationEvent,
  type NotificationSink,
  type NotificationSinkInput,
  type NotificationSubscription,
} from './notifications-api'

type Kind = NotificationSinkInput['kind']

const emptyInput: NotificationSinkInput = {
  kind: 'webhook',
  destinationSource: 'sealed',
  host: '',
  url: '',
  signingKey: '',
  recipient: '',
}

type CreateOperations = {
  createSink: typeof createNotificationSink
  createSubscription: typeof createNotificationSubscriptions
  deleteSink: typeof deleteNotificationSink
}

const createOperations: CreateOperations = {
  createSink: createNotificationSink,
  createSubscription: createNotificationSubscriptions,
  deleteSink: deleteNotificationSink,
}

export async function createSinkAndSubscription(
  input: NotificationSinkInput,
  eventTypes: readonly string[],
  operations: CreateOperations = createOperations,
  groupIds: readonly string[] = [],
): Promise<void> {
  const sink = await operations.createSink(input)
  try {
    await operations.createSubscription({
      sinkId: sink.id,
      eventTypes,
      groupIds,
    })
  } catch (subscriptionError) {
    await operations.deleteSink(sink.id)
    throw subscriptionError
  }
}

const categoryLabels: Readonly<Record<string, string>> = {
  mdm: 'Device management',
  catalogue: 'Software catalogue',
  operation: 'Operations',
}

/** The category an event belongs to: the first segment of its identifier. */
export function eventCategory(eventType: string): string {
  const segment = eventType.split('.')[0] ?? ''
  const known = categoryLabels[segment]
  if (known) return known
  const words = segment.replace(/[-_]+/g, ' ').trim()
  return words === '' ? 'Other' : words[0]!.toUpperCase() + words.slice(1)
}

/** Events grouped by category, in first-seen order of both. */
export function groupEventsByCategory(
  events: readonly NotificationEvent[],
): readonly {
  readonly category: string
  readonly events: readonly NotificationEvent[]
}[] {
  const groups = new Map<string, NotificationEvent[]>()
  for (const event of events) {
    const category = eventCategory(event.eventType)
    const items = groups.get(category) ?? []
    items.push(event)
    groups.set(category, items)
  }
  return [...groups].map(([category, items]) => ({ category, events: items }))
}

export { sinkIsDegraded }

type NotificationsSnapshot = {
  readonly events: readonly NotificationEvent[]
  readonly sinks: readonly NotificationSink[]
  readonly subscriptions: readonly NotificationSubscription[]
}

/**
 * A failed refresh retains the pre-write rows. Keep them locked until a
 * successful read confirms which destinations and subscriptions still exist.
 */
export function actionsLocked(
  busy: boolean,
  state: QueryState<unknown>,
): boolean {
  return (
    busy ||
    state.status === 'partial' ||
    (state.status === 'ready' && state.refreshing)
  )
}

export function SinkActions({
  sink,
  locked,
  testResult,
  onEdit,
  onTest,
  onResume,
  onDelete,
}: {
  sink: NotificationSink
  locked: boolean
  testResult: string | undefined
  onEdit: () => void
  onTest: () => void
  onResume?: () => void
  onDelete: () => void
}) {
  return (
    <div className="ui-panel__actions">
      {sink.pausedAt !== null && onResume ? (
        <Button
          variant="primary"
          size="sm"
          disabled={locked}
          onClick={onResume}
        >
          Resume deliveries
        </Button>
      ) : null}
      <Button variant="secondary" size="sm" disabled={locked} onClick={onEdit}>
        Edit destination
      </Button>
      <Button variant="secondary" size="sm" disabled={locked} onClick={onTest}>
        Send test delivery
      </Button>
      <Button
        variant="destructive"
        size="sm"
        disabled={locked}
        onClick={onDelete}
      >
        Delete destination
      </Button>
      {testResult === undefined ? null : (
        <p role="status">
          Test delivery to {sink.kind} · {sink.destination}: {testResult}.
        </p>
      )}
    </div>
  )
}

type SinkSortKey = 'destination' | 'status'
const deliveryStatusLabels = {
  all: 'All statuses',
  fail: 'Needs attention',
  ok: 'Ready',
} as const
type SinkStatusFilter = keyof typeof deliveryStatusLabels

type SinkRow = NotificationSink & {
  readonly status: string
  readonly subscriptions: string
  readonly actions: string
}

/**
 * One status per sink. A failure newer than the last success is FAIL and is
 * the state the platform health strip reports; anything else is OK.
 */
export function sinkStatus(sink: NotificationSink): {
  readonly status: 'ok' | 'fail'
  readonly note: string
} {
  if (sink.pausedAt !== null) {
    return {
      status: 'fail',
      note: `Paused after ${sink.consecutiveFailures} failed deliveries; ${sink.droppedWhilePaused} events skipped since`,
    }
  }
  return sinkIsDegraded(sink)
    ? { status: 'fail', note: 'Delivery failing' }
    : { status: 'ok', note: 'Ready' }
}

export function NotificationsPage() {
  const query = useConsoleQuery<NotificationsSnapshot>({
    key: 'notifications',
    load: async () => {
      const [events, sinks, subscriptions] = await Promise.all([
        listNotificationEvents(),
        listNotificationSinks(),
        listNotificationSubscriptions(),
      ])
      return { events, sinks, subscriptions }
    },
    missing: 'The notification configuration',
    count: (data) => data.sinks.length,
  })
  const events =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data.events
      : []
  const [error, setError] = useState('')
  const [sinkQuery, setSinkQuery] = useState('')
  const [eventFilter, setEventFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState<SinkStatusFilter>('all')
  const [sort, setSort] = useState<TableSort<SinkSortKey>>({
    key: 'status',
    direction: 'ascending',
  })
  const [busy, setBusy] = useState(false)
  const [formOpen, setFormOpen] = useState(false)
  const [input, setInput] = useState<NotificationSinkInput>(emptyInput)
  const [groupIds, setGroupIds] = useState<readonly string[]>([])
  const [selectedEvents, setSelectedEvents] = useState<readonly string[]>([])
  const [editing, setEditing] = useState<string | null>(null)
  const [deleting, setDeleting] = useState<NotificationSink | null>(null)
  const [testResults, setTestResults] = useState<Record<string, string>>({})
  const { reload } = query
  const locked = actionsLocked(busy, query.state)

  const eventGroups = groupEventsByCategory(events)
  const eventNames = new Map(
    events.map((event) => [event.eventType, event.displayName]),
  )

  const submit = async () => {
    setBusy(true)
    setError('')
    try {
      if (editing) {
        await updateNotificationSink(editing, input)
        setTestResults((current) => {
          const remaining = { ...current }
          delete remaining[editing]
          return remaining
        })
      } else {
        await createSinkAndSubscription(
          input,
          selectedEvents,
          createOperations,
          groupIds,
        )
      }
      setEditing(null)
      setInput(emptyInput)
      setSelectedEvents([])
      setGroupIds([])
      setFormOpen(false)
      reload()
    } catch {
      setError(
        editing
          ? 'The notification destination could not be updated.'
          : 'The notification subscription could not be saved.',
      )
    } finally {
      setBusy(false)
    }
  }

  const mutate = async (operation: () => Promise<void>, message: string) => {
    setBusy(true)
    setError('')
    try {
      await operation()
      reload()
    } catch {
      setError(message)
    } finally {
      setBusy(false)
    }
  }

  const beginEdit = (sink: NotificationSink) => {
    setEditing(sink.id)
    setError('')
    setInput({
      ...emptyInput,
      kind: sink.kind,
    })
    setSelectedEvents([])
    setGroupIds([])
    setFormOpen(true)
  }

  const beginCreate = () => {
    setEditing(null)
    setError('')
    setInput(emptyInput)
    setSelectedEvents([])
    setGroupIds([])
    setFormOpen(true)
  }

  const subscriptionsBySink = useMemo(() => {
    const result = new Map<string, NotificationSubscription[]>()
    const data =
      query.state.status === 'ready' || query.state.status === 'partial'
        ? query.state.data.subscriptions
        : []
    for (const subscription of data) {
      const items = result.get(subscription.sinkId) ?? []
      items.push(subscription)
      result.set(subscription.sinkId, items)
    }
    return result
  }, [query.state])

  const columns: readonly TableColumn<SinkRow, SinkSortKey>[] = [
    {
      key: 'destination',
      header: 'Destination',
      sortKey: 'destination',
      primary: true,
      render: (sink) => (
        <>
          {sink.kind} ·{' '}
          {sink.destinationSource === 'process-configuration' ? (
            <span>Re-enter destination using Edit to resume delivery.</span>
          ) : (
            <code className="ui-machine-value">{sink.destination}</code>
          )}
        </>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortKey: 'status',
      render: (sink) => <StatusWord {...sinkStatus(sink)} />,
    },
    {
      key: 'lastSuccessAt',
      header: 'Last success',
      render: (sink) =>
        sink.lastSuccessAt ? (
          <Timestamp value={{ kind: 'rfc3339', value: sink.lastSuccessAt }} />
        ) : (
          'No successful delivery recorded'
        ),
    },
    {
      key: 'lastFailureAt',
      header: 'Last failure',
      render: (sink) =>
        sink.lastFailureAt ? (
          <Timestamp value={{ kind: 'rfc3339', value: sink.lastFailureAt }} />
        ) : (
          'No failed delivery recorded'
        ),
    },
    {
      key: 'subscriptions',
      header: 'Subscriptions',
      render: (sink) => {
        const subscribed = subscriptionsBySink.get(sink.id) ?? []
        return subscribed.length === 0 ? (
          'No events subscribed.'
        ) : (
          <ul>
            {subscribed.map((subscription) => (
              <li key={subscription.id}>
                {eventNames.get(subscription.eventType)}{' '}
                <small className="ui-text-muted">
                  <code>{subscription.eventType}</code>
                  {subscription.groupScoped
                    ? subscription.groupIds.length === 0
                      ? ' · No remaining groups'
                      : ' · Device groups: ' + subscription.groupIds.length
                    : null}
                </small>{' '}
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={locked}
                  onClick={() =>
                    void mutate(
                      () => deleteNotificationSubscription(subscription.id),
                      'The subscription could not be deleted.',
                    )
                  }
                >
                  Delete subscription
                </Button>
              </li>
            ))}
          </ul>
        )
      },
    },
    {
      key: 'actions',
      header: 'Actions',
      hideable: false,
      render: (sink) => (
        <SinkActions
          sink={sink}
          locked={locked}
          testResult={testResults[sink.id]}
          onEdit={() => beginEdit(sink)}
          onTest={() => {
            setBusy(true)
            setError('')
            void testNotificationSink(sink.id)
              .then((result) => {
                setTestResults((current) => ({
                  ...current,
                  [sink.id]: `${result.outcome} at ${result.testedAt}`,
                }))
              })
              .catch(() => setError('The test delivery could not be sent.'))
              .finally(() => setBusy(false))
          }}
          onResume={() => {
            setBusy(true)
            setError('')
            void resumeNotificationSink(sink.id)
              .then(() => reload())
              .catch(() => setError('The destination could not be resumed.'))
              .finally(() => setBusy(false))
          }}
          onDelete={() => setDeleting(sink)}
        />
      ),
    },
  ]

  const search = sinkQuery.trim().toLowerCase()
  const sinkMatches = (sink: NotificationSink, needle: string) =>
    needle === '' ||
    [
      sink.kind,
      sink.destination,
      ...(subscriptionsBySink.get(sink.id) ?? []).flatMap((subscription) => [
        eventNames.get(subscription.eventType) ?? '',
        subscription.eventType,
      ]),
    ]
      .join(' ')
      .toLowerCase()
      .includes(needle)

  const deletingSubscriptions =
    deleting === null ? 0 : (subscriptionsBySink.get(deleting.id)?.length ?? 0)

  return (
    <>
      <ListPage
        eyebrow="Settings"
        title="Notifications"
        description="Approved destinations and their event subscriptions."
        about={
          <p>
            Destination values remain write-only; health is aggregated from
            durable delivery receipts.{' '}
            <DocumentationLink href={connectorGuideHrefs.notificationSink}>
              Notification destination setup
            </DocumentationLink>
          </p>
        }
        filters={
          <FilterBar
            label="Notification destination list controls"
            activeFilters={[
              ...(search === ''
                ? []
                : [
                    {
                      key: 'search',
                      label: `Search: ${sinkQuery.trim()}`,
                      onRemove: () => setSinkQuery(''),
                    },
                  ]),
              ...(eventFilter
                ? [
                    {
                      key: 'event',
                      label: `Event: ${eventNames.get(eventFilter) ?? eventFilter}`,
                      onRemove: () => setEventFilter(''),
                    },
                  ]
                : []),
              ...(statusFilter === 'all'
                ? []
                : [
                    {
                      key: 'status',
                      label: deliveryStatusLabels[statusFilter],
                      onRemove: () => setStatusFilter('all'),
                    },
                  ]),
            ]}
            onClear={() => {
              setEventFilter('')
              setSinkQuery('')
              setStatusFilter('all')
            }}
          >
            <Field id="notification-sink-search" label="Search destinations">
              <input
                type="search"
                value={sinkQuery}
                onChange={(event) => setSinkQuery(event.currentTarget.value)}
              />
            </Field>
            <Field id="notification-sink-status" label="Delivery status">
              <NativeSelect
                value={statusFilter}
                onChange={(event) =>
                  setStatusFilter(event.currentTarget.value as SinkStatusFilter)
                }
              >
                <NativeSelectOption value="all">
                  {deliveryStatusLabels.all}
                </NativeSelectOption>
                <NativeSelectOption value="fail">
                  {deliveryStatusLabels.fail}
                </NativeSelectOption>
                <NativeSelectOption value="ok">
                  {deliveryStatusLabels.ok}
                </NativeSelectOption>
              </NativeSelect>
            </Field>
          </FilterBar>
        }
        toolbarActions={
          <Button icon="plus" disabled={locked} onClick={beginCreate}>
            Create subscription
          </Button>
        }
      >
        <NotificationLinkPanel
          eventNames={eventNames}
          onFilter={setEventFilter}
        />
        {error && !formOpen ? <p role="alert">{error}</p> : null}
        <QueryBoundary
          state={query.state}
          subject="notification destinations"
          empty={{
            when: (data) => data.sinks.length === 0,
            view: (
              <EmptyState
                title="No notification destinations are configured"
                description="Create a subscription to add a destination and choose the event it receives."
              />
            ),
          }}
          capability="notifications.manage"
          onRetry={reload}
        >
          {(data) => (
            <Table
              caption="Configured notification destinations"
              columns={columns}
              sort={sort}
              onSortChange={setSort}
              rows={data.sinks
                .filter(
                  (sink) =>
                    (statusFilter === 'all' ||
                      sinkStatus(sink).status === statusFilter) &&
                    (!eventFilter ||
                      subscriptionsBySink
                        .get(sink.id)
                        ?.some(
                          (subscription) =>
                            subscription.eventType === eventFilter,
                        )) &&
                    sinkMatches(sink, search),
                )
                .sort((left, right) => {
                  const bySink =
                    left.kind.localeCompare(right.kind) ||
                    left.destination.localeCompare(right.destination)
                  const direction = sort.direction === 'ascending' ? 1 : -1
                  if (sort.key === 'destination') return direction * bySink
                  const byStatus = sinkStatus(left).status.localeCompare(
                    sinkStatus(right).status,
                  )
                  return direction * byStatus || bySink
                })
                .map((sink) => ({
                  ...sink,
                  status: sink.id,
                  subscriptions: sink.id,
                  actions: sink.id,
                }))}
              empty={
                <EmptyState
                  title="No notification destination matches these filters."
                  description="Clear the filters to see every destination."
                />
              }
              rowKey={(sink) => sink.id}
              density="dense"
            />
          )}
        </QueryBoundary>
      </ListPage>
      <CreateDialog
        open={formOpen}
        targetsChanged={groupIds.length > 0}
        title={editing ? 'Edit destination' : 'Create a subscription'}
        description={
          editing
            ? 'Enter the complete replacement destination. Stored values are never read back.'
            : undefined
        }
        submitLabel={editing ? 'Save replacement' : 'Create subscription'}
        busy={busy}
        submitDisabled={!editing && selectedEvents.length === 0}
        error={error === '' ? undefined : error}
        onClose={() => {
          setFormOpen(false)
          setEditing(null)
          setInput(emptyInput)
          setError('')
        }}
        onSubmit={() => void submit()}
      >
        <Field id="notification-sink-type" label="Destination type">
          <NativeSelect
            value={input.kind}
            onChange={(event) => {
              const kind = event.currentTarget.value as Kind
              setInput({
                ...emptyInput,
                kind,
              })
            }}
          >
            <NativeSelectOption value="webhook">
              Signed webhook
            </NativeSelectOption>
            <NativeSelectOption value="slack">
              Slack incoming webhook
            </NativeSelectOption>
            <NativeSelectOption value="teams">
              Microsoft Teams workflow webhook
            </NativeSelectOption>
            <NativeSelectOption value="email">Email</NativeSelectOption>
          </NativeSelect>
        </Field>
        <DestinationFields input={input} onChange={setInput} />
        {!editing ? (
          <fieldset>
            <legend>Events</legend>
            <TargetPicker
              label="Limit to device groups (leave empty for all devices)"
              kind="group"
              selected={groupIds}
              onChange={setGroupIds}
              active={formOpen}
              disabled={busy}
            />
            {eventGroups.map((group) => (
              <fieldset key={group.category}>
                <legend>{group.category}</legend>
                {group.events.map((item) => (
                  <label key={item.eventType} style={{ display: 'block' }}>
                    <input
                      type="checkbox"
                      checked={selectedEvents.includes(item.eventType)}
                      onChange={(change) => {
                        const on = change.currentTarget.checked
                        setSelectedEvents((current) =>
                          on
                            ? [...current, item.eventType]
                            : current.filter(
                                (value) => value !== item.eventType,
                              ),
                        )
                      }}
                    />{' '}
                    {item.displayName}{' '}
                    <small className="ui-text-muted">
                      <code>{item.eventType}</code>
                    </small>
                  </label>
                ))}
              </fieldset>
            ))}
          </fieldset>
        ) : null}
      </CreateDialog>
      <ConfirmWithBlastRadius
        open={deleting !== null}
        title="Delete notification destination?"
        actionLabel="Delete destination and subscriptions"
        object={{
          kind: 'Notification destination',
          name:
            deleting === null
              ? ''
              : `${deleting.kind} · ${deleting.destination}`,
        }}
        blastRadius={`${deletingSubscriptions} subscription${deletingSubscriptions === 1 ? '' : 's'} and their delivery history`}
        impact={{
          kind: 'irreversible',
          description:
            'The destination and all of its subscriptions and delivery receipts will be deleted.',
          notUndone:
            'Notifications already delivered to this destination remain delivered.',
        }}
        busy={busy}
        onCancel={() => setDeleting(null)}
        onConfirm={() => {
          if (deleting === null) return
          const sink = deleting
          setDeleting(null)
          void mutate(
            () => deleteNotificationSink(sink.id),
            'The notification destination could not be deleted.',
          )
        }}
      />
    </>
  )
}

function DestinationFields({
  input,
  onChange,
}: {
  input: NotificationSinkInput
  onChange: (value: NotificationSinkInput) => void
}) {
  if (input.kind === 'email') {
    return (
      <Field
        id="notification-recipient"
        label="Recipient emails (comma-separated)"
      >
        <input
          type="email"
          multiple
          required
          value={input.recipient}
          onChange={(event) =>
            onChange({ ...input, recipient: event.currentTarget.value })
          }
        />
      </Field>
    )
  }
  return (
    <>
      <Field id="notification-url" label="HTTPS destination">
        <input
          type="url"
          required
          value={input.url}
          onChange={(event) =>
            onChange({ ...input, url: event.currentTarget.value })
          }
        />
      </Field>
      {input.kind === 'webhook' ? (
        <Field id="notification-signing-key" label="HMAC signing key">
          <input
            type="password"
            required
            value={input.signingKey}
            onChange={(event) =>
              onChange({ ...input, signingKey: event.currentTarget.value })
            }
            autoComplete="new-password"
          />
        </Field>
      ) : null}
    </>
  )
}
