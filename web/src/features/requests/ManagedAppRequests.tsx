import { useLivePage } from '../../lib/use-live-page'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  CreateDialog,
  DataErrorState,
  DataLoadingState,
  Field,
  Panel,
  Table,
  Timestamp,
} from '../../components'
import { AccessMessage } from '../access/access-presentation'
import { correlationAuthorLabel } from '../mdm-package-catalogue/correlation-author'
import type {
  SelfServiceAPI,
  SelfServiceRequest,
  SelfServiceRequestPage,
} from '../mdm-package-catalogue/self-service-api'
import {
  appendSelfServiceRequests,
  selfServiceApproved,
  selfServiceFailure,
  selfServiceReason,
  selfServiceStateText,
} from '../mdm-package-catalogue/self-service-presentation'

type DecisionNotice = {
  readonly decision?: SelfServiceRequest
  readonly text: string
  readonly failed: boolean
}

// Approval is a receipt. Only the delivery status changes as the Mac answers.
function reconcileNotice(
  notice: DecisionNotice | null,
  page: SelfServiceRequestPage,
) {
  if (!notice?.decision) return notice
  const decision = notice.decision
  const row = page.items.find((item) => item.id === decision.id)
  if (!row) return null
  if (row.state === decision.state && row.reason === decision.reason)
    return notice
  if (decision.state !== 'queued' && decision.state !== 'awaiting-confirmation')
    return null
  if (row.state === 'confirmed' || row.state === 'awaiting-confirmation') {
    return {
      decision: row,
      text: 'Approved. ' + selfServiceApproved(row),
      failed: false,
    }
  }
  if (row.state === 'queued' && decision.state === 'queued')
    return { decision: row, text: selfServiceApproved(row), failed: false }
  return null
}

// Requests Macs made for managed packages offered in self-service (issue 1573).
export function ManagedAppRequests({
  api: given,
  refreshRevision,
}: {
  readonly api?: SelfServiceAPI
  readonly refreshRevision: number
}) {
  const { hasCapability } = useCapabilities()
  const mayRead = hasCapability('fleet.read')
  const api = useMemo(
    () => given ?? createOwnerApiClient().selfService,
    [given],
  )
  const [page, setPage] = useState<
    SelfServiceRequestPage | 'loading' | 'failed'
  >('loading')
  const [rejecting, setRejecting] = useState<SelfServiceRequest | null>(null)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [refreshFailed, setRefreshFailed] = useState(false)
  const [moreFailed, setMoreFailed] = useState(false)
  const [message, setMessage] = useState<DecisionNotice | null>(null)
  const active = useRef(true)
  // Every page the reader has opened is read again, so a decision on a later page
  // leaves them where they were. A read begun before the latest one is dropped.
  const opened = useRef(1)
  const generation = useRef(0)
  const {
    status: liveStatus,
    received,
    invalidate,
  } = useLivePage(
    mayRead && !busy && typeof page !== 'string',
    (options) => api.readRequests(undefined, undefined, options),
    (value) => {
      setPage(value)
      setMessage((current) => reconcileNotice(current, value))
      setRefreshFailed(false)
    },
    () => {
      setMessage(null)
      setPage('failed')
    },
  )
  const load = useCallback(async () => {
    invalidate()
    const mine = ++generation.current
    const current = () => active.current && generation.current === mine
    try {
      let value = await api.readRequests()
      for (
        let read = 1;
        read < opened.current && value.nextCursor !== null && current();
        read++
      )
        value = appendSelfServiceRequests(
          value,
          await api.readRequests(value.nextCursor),
        )
      if (!current()) return
      received(opened.current > 1)
      setMessage((current) => reconcileNotice(current, value))
      setPage(value)
      setRefreshFailed(false)
      setMoreFailed(false)
    } catch {
      if (!current()) return
      setPage((previous) =>
        typeof previous === 'string' ? 'failed' : previous,
      )
      setRefreshFailed(true)
      setMoreFailed(false)
    }
  }, [api, received, invalidate])
  const loadMore = async () => {
    if (
      busy ||
      refreshFailed ||
      typeof page === 'string' ||
      page.nextCursor === null
    )
      return
    const mine = generation.current
    invalidate()
    setBusy(true)
    setMoreFailed(false)
    try {
      const next = appendSelfServiceRequests(
        page,
        await api.readRequests(page.nextCursor),
      )
      if (!active.current || generation.current !== mine) return
      opened.current++
      received(true)
      setPage(next)
    } catch {
      if (active.current && generation.current === mine) setMoreFailed(true)
    } finally {
      setBusy(false)
    }
  }
  useEffect(() => {
    active.current = true
    if (mayRead) void Promise.resolve().then(() => load())
    return () => {
      invalidate()
      active.current = false
    }
  }, [load, invalidate, mayRead, refreshRevision])
  if (!mayRead) return null
  const decide = async (
    work: () => Promise<SelfServiceRequest>,
    done: (decided: SelfServiceRequest) => string,
  ) => {
    if (busy || refreshFailed) return
    setMessage(null)
    generation.current++
    invalidate()
    setBusy(true)
    try {
      const decided = await work()
      // The decision returns the complete request. Keep it if the following
      // list read fails, without replacing a row that has already advanced.
      setPage((current) =>
        typeof current === 'string'
          ? current
          : {
              ...current,
              items: current.items.map((item) =>
                item.id === decided.id && item.state === 'awaiting-approval'
                  ? decided
                  : item,
              ),
            },
      )
      setRejecting(null)
      setMessage({ text: done(decided), failed: false, decision: decided })
    } catch (error) {
      setMessage({
        text: selfServiceFailure(
          error,
          rejecting === null ? 'approve' : 'reject',
        ),
        failed: true,
      })
    } finally {
      await load()
      setBusy(false)
    }
  }
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Self-service</p>
          <h2 className="ui-panel__title">Managed app requests</h2>
        </div>
      </header>
      {liveStatus && <p>{liveStatus}</p>}
      <p>
        An offer makes software available to request. The Mac accepting the
        install is not confirmation. Only a later inventory report from that Mac
        listing the expected app and version confirms the install.
      </p>
      {refreshFailed && typeof page !== 'string' ? (
        <DataErrorState
          subject="The latest managed app request states"
          unchanged={
            message?.failed === false
              ? 'The latest decision is shown. Other requests may be out of date.'
              : 'The requests shown are from the last successful read.'
          }
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Reload managed app requests
            </Button>
          }
        />
      ) : null}
      {page === 'loading' ? (
        <DataLoadingState label="Loading managed app requests" rows={2} />
      ) : page === 'failed' ? (
        <DataErrorState
          subject="The managed app requests"
          unchanged="Nothing is shown until they load."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Retry managed app requests
            </Button>
          }
        />
      ) : (
        <Table
          caption="Managed app requests"
          rows={page.items}
          rowKey={(row) => row.id}
          empty="No Mac has asked for a managed app."
          columns={[
            {
              key: 'itemDisplayName',
              header: 'App',
              render: (row: SelfServiceRequest) => (
                <>
                  {row.itemDisplayName} {row.targetVersion}
                  <p>
                    Signed package revision{' '}
                    <span className="ui-machine-value">{row.revisionId}</span>
                  </p>
                  <p>
                    Request <span className="ui-machine-value">{row.id}</span>
                  </p>
                </>
              ),
            },
            {
              key: 'deviceId',
              header: 'Device and user',
              render: (row: SelfServiceRequest) => (
                <>
                  <span className="ui-machine-value">{row.deviceId}</span> (user{' '}
                  {row.localUid})
                </>
              ),
            },
            {
              key: 'enrolmentId',
              header: 'Install enrolment',
              render: (row: SelfServiceRequest) => (
                <>
                  <span className="ui-machine-value">{row.enrolmentId}</span>
                  {row.correlationAuthor === undefined ? null : (
                    <p>
                      Latest manual correlation by{' '}
                      {correlationAuthorLabel(row.correlationAuthor)}
                    </p>
                  )}
                </>
              ),
            },
            {
              key: 'requestedAt',
              header: 'Requested',
              render: (row: SelfServiceRequest) => (
                <Timestamp
                  value={{ kind: 'rfc3339', value: row.requestedAt }}
                />
              ),
            },
            {
              key: 'state',
              header: 'State',
              render: (row: SelfServiceRequest) => (
                <>
                  {selfServiceStateText[row.state]}{' '}
                  <Timestamp value={{ kind: 'rfc3339', value: row.stateAt }} />
                  {row.state === 'confirmed' ? (
                    <p>Installed app inventory</p>
                  ) : null}
                  {selfServiceReason(row) === null ? null : (
                    <p>{selfServiceReason(row)}</p>
                  )}
                </>
              ),
            },
            {
              key: 'id',
              header: 'Decision',
              render: (row: SelfServiceRequest) =>
                row.state === 'awaiting-approval' &&
                hasCapability('operations.create') ? (
                  <>
                    <Button
                      size="sm"
                      disabled={busy || refreshFailed}
                      onClick={() =>
                        void decide(
                          () => api.approve(row.id),
                          selfServiceApproved,
                        )
                      }
                    >
                      Approve
                    </Button>{' '}
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy || refreshFailed}
                      onClick={() => {
                        setReason('')
                        setMessage(null)
                        setRejecting(row)
                      }}
                    >
                      Reject
                    </Button>
                  </>
                ) : row.approval === 'not-required' ? (
                  'Not required'
                ) : (
                  ''
                ),
            },
          ]}
        />
      )}
      {typeof page === 'string' || page.nextCursor === null ? null : (
        <Button
          variant="secondary"
          disabled={busy || refreshFailed}
          onClick={() => void loadMore()}
        >
          Load more managed app requests
        </Button>
      )}
      {!moreFailed ? null : (
        <DataErrorState
          subject="More managed app requests"
          unchanged="The requests already shown are unchanged. Reload them to carry on."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Reload managed app requests
            </Button>
          }
        />
      )}
      {message === null || rejecting !== null ? null : (
        <>
          <AccessMessage failed={message.failed}>{message.text}</AccessMessage>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => setMessage(null)}
          >
            Dismiss notice
          </Button>
        </>
      )}
      {rejecting === null ? null : (
        <CreateDialog
          open
          title={`Reject ${rejecting.itemDisplayName}`}
          submitLabel="Reject request"
          busy={busy}
          submitDisabled={refreshFailed}
          error={message?.failed ? message.text : undefined}
          onClose={() => setRejecting(null)}
          onSubmit={() =>
            void decide(
              () => api.reject(rejecting.id, reason.trim()),
              () => 'Rejected. The person who asked sees your reason.',
            )
          }
        >
          <Field id="managed-app-rejection-reason" label="Reason">
            <input
              required
              value={reason}
              disabled={busy}
              onChange={(event) => setReason(event.target.value)}
            />
          </Field>
        </CreateDialog>
      )}
    </Panel>
  )
}
