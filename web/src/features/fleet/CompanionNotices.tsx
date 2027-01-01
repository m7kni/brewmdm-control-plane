import { useId, useMemo, useRef, useState } from 'react'
import {
  Button,
  CreateDialog,
  DataEmptyState,
  Field,
  Panel,
  QueryBoundary,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import {
  createIntentKeyHolder,
  submitWithIntentKey,
} from '../../lib/intent-idempotency-key'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createCompanionNoticesAPI,
  type DeviceNotice,
  type NoticeTarget,
} from './companion-notices-api'

const defaultApi = createCompanionNoticesAPI()

export function SendCompanionNotice({
  target,
  targetName,
  onQueued,
  api = defaultApi,
}: {
  readonly target: NoticeTarget
  readonly targetName: string
  readonly onQueued?: () => void
  readonly api?: typeof defaultApi
}) {
  const id = useId()
  const [intent] = useState(() => createIntentKeyHolder())
  const [open, setOpen] = useState(false)
  const [title, setTitle] = useState('')
  const [body, setBody] = useState('')
  const [deadline, setDeadline] = useState('')
  const [busy, setBusy] = useState(false)
  const sending = useRef(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<Awaited<
    ReturnType<typeof api.send>
  > | null>(null)

  const submit = async () => {
    if (sending.current) return
    sending.current = true
    setBusy(true)
    setError(null)
    const input = {
      title: title.trim(),
      body: body.trim(),
      ...(deadline.trim() ? { deadlineText: deadline.trim() } : {}),
    }
    try {
      const queued = await submitWithIntentKey(
        intent,
        JSON.stringify(input),
        (key) => api.send(target, input, key),
      )
      setResult(queued)
      setTitle('')
      setBody('')
      setDeadline('')
      setOpen(false)
      onQueued?.()
    } catch (cause) {
      const failure = toConsoleAPIError(cause)
      const status =
        failure?.cause.kind === 'http-status' ? failure.cause.status : null
      setError(
        status === 409
          ? 'The server could not queue this message. The target may have no eligible devices or exceed the recipient limit.'
          : status === 400
            ? 'The server rejected the message. Check that the title, message and deadline are short plain text.'
            : `${failure ? consoleAPIErrorMessage(failure, 'write') : 'The request did not finish.'} You can retry without changing the message.`,
      )
    } finally {
      sending.current = false
      setBusy(false)
    }
  }

  return (
    <div>
      <Button
        variant="secondary"
        onClick={() => {
          setResult(null)
          setOpen(true)
        }}
      >
        Send companion message
      </Button>
      {result && (
        <p role="status">
          Queued for {result.recipients}{' '}
          {result.recipients === 1 ? 'device' : 'devices'}.
          {result.excludedMembers > 0 &&
            ` Group members excluded: ${result.excludedMembers}.`}{' '}
          No delivery or acknowledgement is implied.
        </p>
      )}
      <CreateDialog
        open={open}
        title="Send companion message"
        description={
          target.kind === 'group'
            ? `This queues a display-only message for the active agent Macs in ${targetName}, and its iPhones and iPads whose management app has signed in, at the time of sending.`
            : `This queues a display-only message for ${targetName}.`
        }
        submitLabel="Queue message"
        busy={busy}
        submitDisabled={!title.trim() || !body.trim()}
        error={error}
        onClose={() => {
          setTitle('')
          setBody('')
          setDeadline('')
          setError(null)
          setOpen(false)
        }}
        onSubmit={() => void submit()}
      >
        <fieldset disabled={busy}>
          <Field id={`${id}-title`} label="Title">
            <input
              value={title}
              onChange={(event) => setTitle(event.target.value)}
              required
            />
          </Field>
          <Field id={`${id}-body`} label="Message">
            <textarea
              value={body}
              onChange={(event) => setBody(event.target.value)}
              required
            />
          </Field>
          <Field
            id={`${id}-deadline`}
            label="Deadline text (optional)"
            hint="Shown as written. It does not schedule work."
          >
            <input
              value={deadline}
              onChange={(event) => setDeadline(event.target.value)}
            />
          </Field>
        </fieldset>
      </CreateDialog>
    </div>
  )
}

const time = (value: string) => <Timestamp value={{ kind: 'rfc3339', value }} />

const columns: readonly TableColumn<DeviceNotice>[] = [
  {
    key: 'title',
    header: 'Message',
    primary: true,
    render: ({ title, body, deadlineText }) => (
      <>
        <strong>{title}</strong>
        <div style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
          {body}
        </div>
        {deadlineText !== null && <div>Deadline: {deadlineText}</div>}
      </>
    ),
  },
  {
    key: 'sentAt',
    header: 'Queued',
    render: ({ sentAt, expiresAt, withdrawnAt }) => (
      <>
        {time(sentAt)}
        {withdrawnAt !== null ? (
          <div>Withdrawn: {time(withdrawnAt)}</div>
        ) : (
          <div>Expiry: {time(expiresAt)}</div>
        )}
      </>
    ),
  },
  {
    key: 'deliveredAt',
    header: 'Server delivery',
    render: ({ deliveredAt }) =>
      deliveredAt === null ? 'Not recorded' : time(deliveredAt),
  },
  {
    key: 'receipts',
    header: 'Local user receipts',
    render: ({ receipts, readAt }) =>
      readAt !== undefined ? (
        <>Read in the management app {time(readAt)}.</>
      ) : receipts.length === 0 ? (
        'None recorded'
      ) : (
        <ul>
          {receipts.map(({ localUid, displayedAt, acknowledgedAt }) => (
            <li key={localUid}>
              Local user {localUid}: displayed {time(displayedAt)}.{' '}
              {acknowledgedAt === null ? (
                'Not acknowledged.'
              ) : (
                <>Acknowledged {time(acknowledgedAt)}.</>
              )}
            </li>
          ))}
        </ul>
      ),
  },
]

export function DeviceNoticePanel({
  deviceId,
  name,
  canSend,
  canRead,
  managementApp = false,
  pairedFetch,
}: {
  readonly deviceId: string
  readonly name: string
  readonly canSend: boolean
  readonly canRead: boolean
  /** The target is an iPhone or iPad whose management app reads messages. */
  readonly managementApp?: boolean
  readonly pairedFetch?: typeof fetch
}) {
  const api = useMemo(
    () =>
      pairedFetch
        ? createCompanionNoticesAPI({ fetch: pairedFetch })
        : defaultApi,
    [pairedFetch],
  )
  // Mount the history query only when the session can read receipts.
  return canRead ? (
    <DeviceNoticeHistory
      deviceId={deviceId}
      name={name}
      canSend={canSend}
      managementApp={managementApp}
      api={api}
    />
  ) : (
    <Panel>
      <h2>Companion messages</h2>
      <SendCompanionNotice
        target={{ kind: 'device', id: deviceId }}
        targetName={name}
        api={api}
      />
    </Panel>
  )
}

function DeviceNoticeHistory({
  deviceId,
  name,
  canSend,
  managementApp,
  api,
}: {
  readonly deviceId: string
  readonly name: string
  readonly canSend: boolean
  readonly managementApp: boolean
  readonly api: typeof defaultApi
}) {
  const { state, reload } = useConsoleQuery({
    key: deviceId,
    load: (signal) => api.listDevice(deviceId, signal),
    missing: 'The latest companion messages and receipts',
  })
  return (
    <Panel>
      <header className="ui-panel__header">
        <div>
          <h2 className="ui-panel__title">Companion messages</h2>
          <p>
            {managementApp
              ? 'Delivery marks a server response prepared for the management app. The app reports reading separately.'
              : 'Delivery marks a server response prepared for the agent. Display and acknowledgement are reported separately.'}
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={reload}>
          Refresh receipts
        </Button>
        {canSend && (
          <SendCompanionNotice
            target={{ kind: 'device', id: deviceId }}
            targetName={name}
            onQueued={reload}
            api={api}
          />
        )}
      </header>
      <QueryBoundary
        state={state}
        subject="companion messages"
        unchanged="Refresh receipts to check delivery. This will not send another message."
        capability="operations.read"
        onRetry={reload}
        empty={{
          when: (rows) => rows.length === 0,
          view: (
            <DataEmptyState
              kind="no-data"
              subject="companion messages"
              description={
                managementApp
                  ? 'No messages have been queued for this device.'
                  : 'No messages have been queued for this Mac.'
              }
            />
          ),
        }}
      >
        {(rows) => (
          <Table
            caption="Recent companion messages"
            columns={columns}
            rows={rows}
            rowKey={(row) => row.id}
          />
        )}
      </QueryBoundary>
    </Panel>
  )
}
