import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  createOwnerApiClient,
  type MDMEnrolmentRebindRefusal,
  type MDMEnrolmentRebindRefusalPage,
} from '../../admin-api'
import {
  Button,
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  FactList,
  IdentifierCopy,
  Panel,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { ChannelHoldDescription } from './EnrolmentChannelHold'

const ownerApi = createOwnerApiClient()

function subjectLabel(item: MDMEnrolmentRebindRefusal) {
  // The refusal projection has no device or enrolment name.
  return item.subjectKind === 'enrolment' ? 'Enrolment' : 'Device channel'
}

function RefusalFacts({ item }: { readonly item: MDMEnrolmentRebindRefusal }) {
  return (
    <FactList
      items={[
        { label: 'Subject kind', value: item.subjectKind },
        {
          label: 'Refusal subject ID',
          value: (
            <IdentifierCopy value={item.subjectId} label="refusal subject ID" />
          ),
        },
        {
          label: 'Reason',
          value:
            item.reason === 'approval-required'
              ? 'Approval required'
              : 'Device channel held',
        },
        {
          label: 'Latest recorded refusal',
          value: (
            <Timestamp value={{ kind: 'rfc3339', value: item.lastRefusedAt }} />
          ),
        },
        {
          label: 'Current re-enrolment hold',
          value:
            item.channelHold === null ? (
              'Retired enrolment. No release is available.'
            ) : (
              <ChannelHoldDescription hold={item.channelHold} />
            ),
        },
        {
          label: 'Enrolment',
          value:
            item.enrolmentId === null ? (
              'No enrolment exists yet. Release is unavailable until the first TokenUpdate creates one. The current hold can expire; then install a freshly issued profile.'
            ) : (
              <Link to={`/devices/enrolments/${item.enrolmentId}`}>
                Open enrolment details
              </Link>
            ),
        },
      ]}
    />
  )
}

function ReturnApproval({
  item,
  refresh,
}: {
  readonly item: MDMEnrolmentRebindRefusal
  readonly refresh: () => void
}) {
  const { hasAdministrativeCapability } = useCapabilities()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const { requestId, enrolmentId, expiresAt } = item
  if (!requestId || !enrolmentId || !expiresAt) return null
  const approve = async () => {
    if (busy) return
    setBusy(true)
    setFailed(false)
    try {
      await ownerApi.approveMDMEnrolmentReturn(enrolmentId, requestId)
      refresh()
    } catch {
      setFailed(true)
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <p>
        Request <IdentifierCopy value={requestId} label="request ID" /> expires{' '}
        <Timestamp value={{ kind: 'rfc3339', value: expiresAt }} />.
      </p>
      {item.approvalState === 'approved' ? (
        <p>Approved. Waiting for the device to retry.</p>
      ) : hasAdministrativeCapability('identity.manage') &&
        (item.channelHold === null || item.channelHold.state === 'open') ? (
        <>
          <Button variant="secondary" onClick={() => setOpen(true)}>
            Approve re-enrolment
          </Button>
          <ConfirmWithBlastRadius
            open={open}
            title="Approve this re-enrolment?"
            actionLabel="Approve once"
            object={{ kind: 'MDM enrolment', name: enrolmentId }}
            blastRadius="One enrolment identity can return to this record and receive its assigned profiles."
            impact={{
              kind: 'fleet-change',
              description:
                'The approval ends when the identity expires or returns to this record. It does not release a hold.',
            }}
            busy={busy}
            onCancel={() => setOpen(false)}
            onConfirm={() => void approve()}
          >
            <p>
              Check the request and device with the person enrolling it before
              you approve. You may need to confirm your sign-in.
            </p>
            {failed && (
              <p role="alert">
                Approval was not confirmed. Refresh the list before trying
                again.
              </p>
            )}
          </ConfirmWithBlastRadius>
        </>
      ) : null}
    </>
  )
}

export function RebindRefusalsSection() {
  const [page, setPage] = useState<MDMEnrolmentRebindRefusalPage | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'failed'>('loading')
  const [selected, setSelected] = useState<MDMEnrolmentRebindRefusal | null>(
    null,
  )
  const detailHeading = useRef<HTMLHeadingElement>(null)
  const rowTrigger = useRef<HTMLElement | null>(null)
  useEffect(() => {
    if (selected !== null) detailHeading.current?.focus()
    else if (rowTrigger.current !== null) {
      rowTrigger.current.focus()
      rowTrigger.current = null
    }
  }, [selected])
  const columns: readonly TableColumn<MDMEnrolmentRebindRefusal>[] = [
    {
      key: 'subjectId',
      header: 'Refusal subject',
      primary: true,
      render: (item) => (
        <>
          {subjectLabel(item)} ·{' '}
          <span className="ui-machine-value">{item.subjectId}</span>
          {item.approvalState &&
            (item.approvalState === 'pending'
              ? ' · Approval required'
              : ' · Approved')}
        </>
      ),
    },
    {
      key: 'lastRefusedAt',
      header: 'Latest recorded refusal',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.lastRefusedAt }} />
      ),
    },
    {
      key: 'reason',
      header: 'Details',
      render: (item) => (
        <Button
          variant="secondary"
          aria-label={`View refusal details for ${subjectLabel(item)} ${item.subjectId}`}
          onClick={(event) => {
            rowTrigger.current = event.currentTarget
            setSelected(item)
          }}
        >
          View refusal details
        </Button>
      ),
    },
  ]
  const generation = useRef(0)
  const load = useCallback(async (cursor?: string) => {
    const request = ++generation.current
    setState('loading')
    try {
      const result = await ownerApi.getMDMEnrolmentRebindRefusals(cursor)
      if (request !== generation.current) return
      setPage(result)
      setState('ready')
    } catch {
      if (request === generation.current) setState('failed')
    }
  }, [])
  const invalidateRequests = useCallback(() => {
    generation.current++
  }, [])
  useEffect(() => {
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) void load()
    })
    return () => {
      cancelled = true
      invalidateRequests()
    }
  }, [load, invalidateRequests])
  return (
    <Panel>
      <section aria-label="Refused re-enrolments">
        <h2>Refused re-enrolments</h2>
        <p>
          Re-enrolment can require approval or wait for a device channel hold to
          end. Refusals remain recorded after a hold ends. Release or hold
          expiry never restores a revoked certificate: install a freshly issued
          profile.
        </p>
        {/* Use the existing refusals drawer for both views, not stacked modals. */}
        {selected !== null && (
          <section aria-label="Refusal details">
            <h3 ref={detailHeading} tabIndex={-1}>
              Refusal details
            </h3>
            <Button variant="secondary" onClick={() => setSelected(null)}>
              Back to retained refusals
            </Button>
            <RefusalFacts item={selected} />
            {selected.requestId && (
              <ReturnApproval
                item={selected}
                refresh={() => {
                  setSelected(null)
                  void load()
                }}
              />
            )}
          </section>
        )}
        <div hidden={selected !== null}>
          <Button
            variant="secondary"
            disabled={state === 'loading'}
            onClick={() => void load()}
          >
            Refresh refused re-enrolments
          </Button>
          {state === 'loading' ? (
            <DataLoadingState label="Loading refused re-enrolments" rows={2} />
          ) : state === 'failed' ? (
            <DataErrorState
              subject="refused re-enrolments"
              unchanged="No current refusal result is available."
              action={
                <Button variant="secondary" onClick={() => void load()}>
                  Retry refused re-enrolments
                </Button>
              }
            />
          ) : (
            <>
              {page?.refusals.length === 0 ? (
                <p>No retained refusals in this scan page.</p>
              ) : (
                <Table
                  caption="Retained refusals"
                  columns={columns}
                  rows={page?.refusals ?? []}
                  rowKey={(item) =>
                    item.requestId ?? `${item.subjectKind}:${item.subjectId}`
                  }
                />
              )}
              {page?.nextCursor != null && (
                <Button
                  variant="secondary"
                  onClick={() => void load(page.nextCursor!)}
                >
                  Next refusal scan page
                </Button>
              )}
            </>
          )}
          <p>
            Pages scan a bounded set of device channels, including correlated
            devices. An empty page can have more pages. Continue until no next
            page remains. Times show the latest retained audit, not every retry;
            refresh to check the current hold.
          </p>
        </div>
      </section>
    </Panel>
  )
}
