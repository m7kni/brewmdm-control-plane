import { useLivePage } from '../../lib/use-live-page'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router'
import {
  OwnerApiError,
  type MDMCommandHistoryItem,
  type MDMCommandHistoryPage,
  type OwnerApiClient,
} from '../../admin-api'
import {
  Button,
  DataLoadingState,
  EmptyState,
  Panel,
  Timestamp,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import { deviceErrorText } from '../../lib/device-error-text'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  MDMCommandCancelDialog,
  type MDMCancellationTarget,
} from './MDMCommandCancelDialog'
import { mdmCommandCancellationAction } from './mdm-command-cancellation-model'

export const commandStateLabels: Record<
  MDMCommandHistoryItem['state'],
  string
> = {
  queued: 'Queued',
  sent: 'Sent',
  acknowledged: 'Acknowledged',
  deferred: 'Deferred (NotNow)',
  failed: 'Failed',
  parked: 'Parked',
  expired: 'Expired',
  cancelled: 'Cancelled',
  'requester-ended': 'Closed because the requester no longer has access',
}

export function MDMCommandReceiptLink({
  enrolmentId,
  commandUuid,
}: {
  readonly enrolmentId: string
  readonly commandUuid: string
}) {
  return (
    <Link
      to={`${deviceRecordHref('enrolment', enrolmentId, 'activity')}&command=${encodeURIComponent(commandUuid)}`}
    >
      View queued command
    </Link>
  )
}

export function MDMCommandHistory({
  enrolmentId,
  api,
}: {
  readonly enrolmentId: string
  readonly api: Pick<
    OwnerApiClient,
    'getMDMCommandHistory' | 'cancelMDMCommands'
  >
}) {
  const location = useLocation()
  const selected = new URLSearchParams(location.search).get('command')
  return (
    <CommandHistory
      key={`${enrolmentId}:${selected ?? ''}`}
      enrolmentId={enrolmentId}
      selected={selected}
      api={api}
    />
  )
}

interface Observation {
  readonly page: MDMCommandHistoryPage
  readonly readAt: string
}

function CommandHistory({
  enrolmentId,
  selected,
  api,
}: {
  readonly enrolmentId: string
  readonly selected: string | null
  readonly api: Pick<
    OwnerApiClient,
    'getMDMCommandHistory' | 'cancelMDMCommands'
  >
}) {
  const location = useLocation()
  const historyParameters = new URLSearchParams(location.search)
  historyParameters.delete('command')
  const [observation, setObservation] = useState<Observation | null>(null)
  const [request, setRequest] = useState<{ cursor?: string }>({})
  const [load, setLoad] = useState<'loading' | 'ready' | 'failed'>('loading')
  const { hasCapability } = useCapabilities()
  const mayCancel = hasCapability('device.commands.cancel')
  const [target, setTarget] = useState<MDMCancellationTarget | null>(null)
  const [notice, setNotice] = useState<{ text: string; error: boolean } | null>(
    null,
  )
  const [busy, setBusy] = useState(false)
  const submitting = useRef(false)
  const canCancel = mayCancel && load === 'ready' && !busy
  const query = useMemo(
    () =>
      selected !== null
        ? { commandUuid: selected }
        : request.cursor !== undefined
          ? { cursor: request.cursor }
          : undefined,
    [request, selected],
  )
  const live = useLivePage(
    !busy && load !== 'loading',
    (options) => api.getMDMCommandHistory(enrolmentId, query, options),
    (page) => {
      setObservation({ page, readAt: new Date().toISOString() })
      setLoad('ready')
    },
    () => {
      setObservation(null)
      setLoad('failed')
    },
    JSON.stringify([enrolmentId, selected, request]),
  )
  useEffect(() => {
    let current = true
    void api.getMDMCommandHistory(enrolmentId, query).then(
      (page) => {
        if (!current) return
        setObservation({ page, readAt: new Date().toISOString() })
        setLoad('ready')
      },
      (error: unknown) => {
        if (!current) return
        if (
          error instanceof OwnerApiError &&
          error.status !== null &&
          [401, 403, 404].includes(error.status)
        )
          setObservation(null)
        setLoad('failed')
      },
    )
    return () => {
      current = false
    }
  }, [api, enrolmentId, query])
  function fetchPage(cursor?: string) {
    live.invalidate()
    setLoad('loading')
    setRequest(cursor === undefined ? {} : { cursor })
  }
  async function cancelCommands(choice: MDMCancellationTarget) {
    if (!canCancel || submitting.current) return
    submitting.current = true
    setBusy(true)
    setNotice(null)
    try {
      const count = await api.cancelMDMCommands(
        enrolmentId,
        choice.kind === 'one' ? choice.commandUuid : undefined,
      )
      setNotice({
        text:
          count === 0
            ? 'No pending commands to cancel.'
            : `${count} ${count === 1 ? 'command' : 'commands'} cancelled.`,
        error: false,
      })
    } catch (error: unknown) {
      setNotice({
        text:
          error instanceof OwnerApiError && error.status === 409
            ? 'Cancellation refused. The command is no longer pending.'
            : 'Cancellation could not be confirmed. Check the refreshed command history.',
        error: true,
      })
    } finally {
      submitting.current = false
      setBusy(false)
      setTarget(null)
      fetchPage(request.cursor)
    }
  }
  const cursor = observation?.page.nextCursor
  return (
    <Panel>
      <h2>MDM commands</h2>
      <p>
        Source: MDM queue and device replies. Sent means offered to the device.
        Acknowledgement does not prove the effect.
      </p>
      <div className="fleet-actions">
        {mayCancel && (
          <Button
            variant="secondary"
            disabled={!canCancel}
            onClick={() => setTarget({ kind: 'all' })}
          >
            Cancel all pending
          </Button>
        )}
        <Button
          variant="secondary"
          disabled={load === 'loading' || busy}
          onClick={() => fetchPage()}
        >
          Refresh commands
        </Button>
        {selected !== null && (
          <Link
            to={{ search: historyParameters.toString(), hash: location.hash }}
            state={location.state}
          >
            All MDM commands
          </Link>
        )}
        {selected === null && cursor != null && (
          <Button
            variant="secondary"
            disabled={load !== 'ready' || busy}
            onClick={() => fetchPage(cursor)}
          >
            Older commands
          </Button>
        )}
      </div>
      {notice !== null && (
        <p role={notice.error ? 'alert' : 'status'}>{notice.text}</p>
      )}
      {live.status && <p>{live.status}</p>}
      <MDMCommandHistoryResults
        observation={observation}
        load={load}
        selected={selected !== null}
        onCancel={
          canCancel
            ? (row) =>
                setTarget({
                  kind: 'one',
                  commandUuid: row.commandUuid,
                  requestType: row.requestType,
                })
            : undefined
        }
      />
      <MDMCommandCancelDialog
        enrolmentId={enrolmentId}
        target={target}
        busy={busy}
        disabled={!canCancel}
        onClose={() => setTarget(null)}
        onConfirm={(choice) => void cancelCommands(choice)}
      />
    </Panel>
  )
}

export function MDMCommandHistoryResults({
  observation,
  load,
  selected,
  onCancel,
}: {
  readonly observation: Observation | null
  readonly load: 'loading' | 'ready' | 'failed'
  readonly selected: boolean
  readonly onCancel?: ((row: MDMCommandHistoryItem) => void) | undefined
}) {
  if (observation === null && load === 'loading')
    return <DataLoadingState label="Loading MDM commands" rows={3} />
  return (
    <>
      {load === 'failed' && (
        <p role="alert">
          {observation === null
            ? 'MDM commands could not be loaded.'
            : 'The latest read failed. Showing the previous result.'}
        </p>
      )}
      {observation !== null && (
        <>
          <p>
            Read{' '}
            <Timestamp value={{ kind: 'rfc3339', value: observation.readAt }} />
          </p>
          {observation.page.commands.length === 0 ? (
            <EmptyState
              title={
                selected
                  ? 'Command not in retained history'
                  : 'No retained commands on this page'
              }
              description={
                selected
                  ? 'The command may no longer be retained. Return to all MDM commands to see the current history.'
                  : 'Refresh to see the latest retained MDM commands for this enrolment.'
              }
            />
          ) : (
            <table className="ui-table" aria-label="MDM command history">
              <thead>
                <tr>
                  <th scope="col">Request type</th>
                  <th scope="col">Queued at</th>
                  <th scope="col">State</th>
                  <th scope="col">Device failure</th>
                  <th scope="col">Cancellation</th>
                </tr>
              </thead>
              <tbody>
                {observation.page.commands.map((row) => {
                  const action = mdmCommandCancellationAction(
                    row.state,
                    onCancel !== undefined,
                    load === 'ready',
                  )
                  return (
                    <tr key={row.commandUuid}>
                      <th scope="row">{row.requestType}</th>
                      <td>
                        <Timestamp
                          value={{ kind: 'rfc3339', value: row.queuedAt }}
                        />
                      </td>
                      <td>{commandStateLabels[row.state]}</td>
                      <td>
                        {row.failure === null ? (
                          'Not applicable'
                        ) : (
                          <>
                            {row.failure.code !== null && (
                              <code>
                                {deviceErrorText(
                                  row.failure.domain,
                                  row.failure.code,
                                )}{' '}
                              </code>
                            )}
                            {row.failure.reason}
                          </>
                        )}
                      </td>
                      <td>
                        {action === 'sent' ? (
                          'Already sent to the device'
                        ) : action === 'cancel' ? (
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => onCancel?.(row)}
                          >
                            Cancel command
                          </Button>
                        ) : (
                          'Not available'
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </>
      )}
    </>
  )
}
