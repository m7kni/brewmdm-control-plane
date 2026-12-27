import { Link, useSearchParams } from 'react-router'
import {
  Button,
  FactList,
  IdentifierCopy,
  Panel,
  Timestamp,
  validateUUIDIdentifier,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  readNotificationRecord,
  type NotificationReference,
} from './notifications-api'

const paths = {
  device: '/devices/',
  enrolment: '/devices/enrolments/',
  operation: '/activity/operations/',
  group: '/devices/groups/',
}

function referenceFact(
  label: string,
  ref: NotificationReference,
  eventType: string,
) {
  // For MDM outcomes the wire kind is operation, but the ID is a CommandUUID.
  if (
    ref.kind === 'operation' &&
    (eventType === 'mdm.command.completed' ||
      eventType === 'mdm.command.failed')
  ) {
    return {
      label: 'MDM command',
      value: <IdentifierCopy label="MDM command UUID" value={ref.id} />,
    }
  }
  return {
    label,
    value: (
      <Link to={paths[ref.kind] + ref.id}>
        View {ref.kind} {ref.id}
      </Link>
    ),
  }
}

type PanelOptions = {
  eventNames: ReadonlyMap<string, string>
  onFilter: (eventType: string) => void
}

function LinkedEvent({
  id,
  eventNames,
  onFilter,
}: PanelOptions & { id: string }) {
  const { state } = useConsoleQuery({
    key: `notification-record:${id}`,
    load: (signal) => readNotificationRecord(id, signal),
  })
  if (state.status === 'loading') return <p>Loading notification event…</p>
  if (state.status === 'error')
    return (
      <p role="alert">
        This notification event is unavailable. Check the link or try again
        later.
      </p>
    )
  const { eventType, occurredAt, subject, related } = state.data
  return (
    <>
      <h2>{eventNames.get(eventType) ?? 'Notification event'}</h2>
      <FactList
        items={[
          { label: 'Event type', value: eventType },
          {
            label: 'Occurred',
            value: <Timestamp value={{ kind: 'rfc3339', value: occurredAt }} />,
          },
          {
            label: 'Record ID',
            value: <IdentifierCopy label="record ID" value={id} />,
          },
          ...(subject ? [referenceFact('Subject', subject, eventType)] : []),
          ...(related ? [referenceFact('Related', related, eventType)] : []),
        ]}
      />
      <Button variant="secondary" onClick={() => onFilter(eventType)}>
        Show subscribed destinations
      </Button>
    </>
  )
}

export function NotificationLinkPanel(options: PanelOptions) {
  const [params, setParams] = useSearchParams()
  const recordId = params.get('recordId')
  const testId = params.get('testId')
  if (recordId === null && testId === null) return null
  function dismiss() {
    const next = new URLSearchParams(params)
    next.delete('recordId')
    next.delete('testId')
    setParams(next, { replace: true })
  }
  return (
    <Panel>
      <section
        aria-label={testId !== null ? 'Test delivery' : 'Notification event'}
      >
        {testId !== null ? (
          <>
            <h2>Test delivery</h2>
            {validateUUIDIdentifier(testId) === null ? (
              <>
                <IdentifierCopy label="test ID" value={testId} />
                <p>
                  Test deliveries are not saved as events. Check the destination
                  status below or send another test.
                </p>
              </>
            ) : (
              <p role="alert">The test delivery link is invalid.</p>
            )}
          </>
        ) : recordId !== null ? (
          <LinkedEvent {...options} id={recordId} />
        ) : null}
        <Button variant="secondary" onClick={dismiss}>
          Dismiss
        </Button>
      </section>
    </Panel>
  )
}
