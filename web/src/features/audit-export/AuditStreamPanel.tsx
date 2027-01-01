import { scheduleConsolePoll } from '../../lib/use-console-poll'
import { NativeSelect } from '@m7kni/ui'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Button, Field, Timestamp } from '../../components'
import { createOwnerApiClient, OwnerApiError } from '../../admin-api'
import { stepUpFailureText } from './audit-stream-step-up'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  auditStreamFailureText,
  auditStreamLagText,
  type AuditStream,
  type AuditStreamApiClient,
  type AuditStreamKind,
} from './audit-stream-api'

/**
 * The text for a failed call. The shared owner client reports a refusal as an
 * OwnerApiError; a step-up is the client's own in-place prompt,
 * so the panel shows nothing special for it and keeps the draft to resubmit.
 */
function failureText(cause: unknown, fallback: string): string {
  const stepUp = stepUpFailureText(cause)
  if (stepUp !== null) return stepUp
  if (cause instanceof OwnerApiError && cause.failure !== null)
    return consoleAPIErrorMessage(cause.failure)
  if (cause instanceof ConsoleAPIError) return consoleAPIErrorMessage(cause)
  return fallback
}

/**
 * The continuous log destination: where every audit event is sent as it
 * happens, with the delivery lag, the last delivered event, the last failure
 * and any gap left by an outage longer than the audit retention window.
 */
export function AuditStreamPanel({
  client,
}: {
  client?: AuditStreamApiClient
}) {
  const [api] = useState(() => client ?? createOwnerApiClient().auditStream)
  const [lastRead, setLastRead] = useState<Date | null>(null)
  const [stream, setStream] = useState<AuditStream | null | 'loading'>(
    'loading',
  )
  const [error, setError] = useState<string | null>(null)
  const [changeError, setChangeError] = useState<string | null>(null)
  const change = useRef(0)
  const [busy, setBusy] = useState(false)
  const [kind, setKind] = useState<AuditStreamKind>('https')
  const [endpoint, setEndpoint] = useState('')
  const [secret, setSecret] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    let reading = false
    const refresh = async (background: boolean) => {
      if (document.hidden || reading) return
      const before = change.current
      reading = true
      try {
        const value = await api.read(signal, { background })
        if (signal.aborted || before !== change.current) return
        setLastRead(new Date())
        setStream(value)
        setError(null)
      } catch (cause) {
        if (signal.aborted || before !== change.current) return
        setError(failureText(cause, 'The log destination could not be read.'))
        setStream((current) => (current === 'loading' ? null : current))
      } finally {
        reading = false
      }
    }
    void refresh(false)
    const stop = scheduleConsolePoll(() => void refresh(true))
    return () => {
      controller.abort()
      stop()
    }
  }, [api])

  async function run(action: () => Promise<AuditStream | void>) {
    setBusy(true)
    setChangeError(null)
    setError(null)
    try {
      const result = await action()
      if (result === undefined) setStream(null)
      else setStream(result)
    } catch (cause) {
      setChangeError(failureText(cause, 'The change was not saved.'))
    } finally {
      change.current++
      setBusy(false)
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    await run(async () => {
      const saved = await api.save({ kind, endpoint, secret })
      setSecret('')
      return saved
    })
  }

  const configured = stream !== 'loading' && stream !== null
  const needsSecret = kind === 'https' && !configured
  return (
    <section aria-labelledby="audit-stream-heading">
      <h2 id="audit-stream-heading">Log stream destination</h2>
      {lastRead && (
        <p>
          Last read{' '}
          <Timestamp
            value={{ kind: 'rfc3339', value: lastRead.toISOString() }}
          />
          .
        </p>
      )}
      <p>
        Send every audit event, in order, to your log platform as it happens:
        JSON lines over HTTPS, signed with a shared secret, or syslog over TLS.
        Sensitive values are redacted exactly as in an export. Delivery repeats
        until the destination accepts it, so a receiver may see an event more
        than once and can use its ID to discard repeats.
      </p>
      {error ? <p role="alert">{error}</p> : null}
      {changeError && (
        <>
          <p role="alert">{changeError}</p>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => setChangeError(null)}
          >
            Dismiss notice
          </Button>
        </>
      )}
      {stream === 'loading' ? <p>Loading the log destination.</p> : null}
      {configured ? (
        <>
          <AuditStreamStatus stream={stream} />
          <div>
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() =>
                void run(() =>
                  stream.state === 'active' ? api.pause() : api.resume(),
                )
              }
            >
              {stream.state === 'active' ? 'Pause stream' : 'Resume stream'}
            </Button>{' '}
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => void run(() => api.remove())}
            >
              Remove destination
            </Button>
          </div>
        </>
      ) : null}
      {stream !== 'loading' ? (
        <form onSubmit={(event) => void submit(event)}>
          <h3>{configured ? 'Change the destination' : 'Set a destination'}</h3>
          <Field id="audit-stream-kind" label="Transport">
            <NativeSelect
              value={kind}
              onChange={(event) =>
                setKind(event.currentTarget.value as AuditStreamKind)
              }
            >
              <option value="https">HTTPS (JSON lines)</option>
              <option value="syslog-tls">Syslog over TLS</option>
            </NativeSelect>
          </Field>
          <Field
            id="audit-stream-endpoint"
            label={
              kind === 'https'
                ? configured && stream.hasPath
                  ? 'URL (the stored path is not shown; enter the full URL to change it)'
                  : 'URL'
                : 'Host and port'
            }
          >
            <input
              type="text"
              value={endpoint}
              placeholder={
                kind === 'https'
                  ? 'https://logs.example.com/ingest'
                  : 'logs.example.com:6514'
              }
              onChange={(event) => setEndpoint(event.currentTarget.value)}
            />
          </Field>
          {kind === 'https' ? (
            <Field
              id="audit-stream-secret"
              label={
                configured
                  ? 'Signing secret (leave blank to keep the stored one)'
                  : 'Signing secret'
              }
            >
              <input
                type="password"
                autoComplete="off"
                value={secret}
                onChange={(event) => setSecret(event.currentTarget.value)}
              />
            </Field>
          ) : null}
          <Button
            type="submit"
            disabled={
              busy || endpoint.trim() === '' || (needsSecret && secret === '')
            }
          >
            {configured ? 'Save destination' : 'Start streaming'}
          </Button>
        </form>
      ) : null}
    </section>
  )
}

/** The destination, lag, last delivered event, last failure and any gap. */
export function AuditStreamStatus({ stream }: { stream: AuditStream }) {
  return (
    <>
      <dl aria-label="Log stream status">
        <dt>State</dt>
        <dd>{stream.state === 'active' ? 'Delivering' : 'Paused'}</dd>
        <dt>Destination</dt>
        <dd>
          <code>{stream.host}</code>
          {stream.hasPath ? ' (path set)' : ''} (
          {stream.kind === 'https' ? 'HTTPS' : 'syslog over TLS'})
        </dd>
        <dt>Lag</dt>
        <dd>{auditStreamLagText(stream.lagSeconds, stream.pendingEvents)}</dd>
        <dt>Last delivered event</dt>
        <dd>
          {stream.lastDeliveredEventId === null ||
          stream.lastDeliveredAt === null ? (
            'None yet'
          ) : (
            <>
              <code>{stream.lastDeliveredEventId}</code>{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: stream.lastDeliveredAt }}
              />
            </>
          )}
        </dd>
        <dt>Last failure</dt>
        <dd>
          {stream.lastFailureCode === null || stream.lastFailureAt === null ? (
            'None'
          ) : (
            <>
              {auditStreamFailureText(stream.lastFailureCode)} (
              {stream.consecutiveFailures} in a row, last{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: stream.lastFailureAt }}
              />
              , next try{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: stream.nextAttemptAt }}
              />
              )
            </>
          )}
        </dd>
      </dl>
      {stream.gap !== null ? (
        <p role="alert">
          Events between{' '}
          <Timestamp value={{ kind: 'rfc3339', value: stream.gap.from }} /> and{' '}
          <Timestamp value={{ kind: 'rfc3339', value: stream.gap.to }} /> could
          not be delivered: events were lost: the destination was down for
          longer than audit events are kept, or it refused them.{' '}
          {stream.gap.reported
            ? 'A gap marker was sent to the destination.'
            : 'A gap marker will be sent when it is back.'}
          {stream.gap.skippedEvents.length > 0
            ? ` ${stream.gap.skippedEvents.length} event(s) the destination kept refusing were skipped.`
            : ''}
        </p>
      ) : null}
    </>
  )
}
