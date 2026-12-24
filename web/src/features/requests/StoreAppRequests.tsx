import { useLivePage } from '../../lib/use-live-page'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataErrorState,
  DataLoadingState,
  Panel,
  Table,
  Timestamp,
} from '../../components'
import type {
  SelfServiceAPI,
  SelfServiceRequestScope,
  StoreRequest,
  StoreRequestPage,
} from '../mdm-package-catalogue/self-service-api'
import {
  appendStoreRequests,
  storeRequestReason,
  storeRequestStateText,
} from '../mdm-package-catalogue/self-service-presentation'

// Requests Macs made for licensed App Store apps that a group makes optional
// (issue 4321). They need no approval, so there is nothing to decide here. Key it
// by the Mac where it shows one: it reads one Mac for its whole life.
export function StoreAppRequests({
  api: given,
  mac,
  refreshRevision = 0,
}: {
  readonly api?: SelfServiceAPI
  readonly mac?: SelfServiceRequestScope
  readonly refreshRevision?: number
}) {
  const { hasCapability } = useCapabilities()
  const mayRead = hasCapability('fleet.read')
  const api = useMemo(
    () => given ?? createOwnerApiClient().selfService,
    [given],
  )
  const scope = useRef(mac)
  const [page, setPage] = useState<StoreRequestPage | 'loading' | 'failed'>(
    'loading',
  )
  const [busy, setBusy] = useState(false)
  const [moreFailed, setMoreFailed] = useState(false)
  const active = useRef(true)
  // A read begun before the latest one is dropped.
  const generation = useRef(0)
  const {
    status: liveStatus,
    received,
    invalidate,
  } = useLivePage(
    mayRead && !busy && typeof page !== 'string',
    (options) => api.readStoreRequests(undefined, scope.current, options),
    (value) => {
      setPage(value)
    },
    () => setPage('failed'),
  )
  const load = useCallback(async () => {
    invalidate()
    const mine = ++generation.current
    const current = () => active.current && generation.current === mine
    try {
      const value = await api.readStoreRequests(undefined, scope.current)
      if (!current()) return
      received()
      setPage(value)
      setMoreFailed(false)
    } catch {
      if (current()) setPage('failed')
    }
  }, [api, received, invalidate])
  useEffect(() => {
    active.current = true
    if (mayRead) void Promise.resolve().then(() => load())
    return () => {
      invalidate()
      active.current = false
    }
  }, [load, invalidate, mayRead, refreshRevision])
  if (!mayRead) return null
  const loadMore = async (shown: StoreRequestPage) => {
    if (shown.nextCursor === null) return
    const mine = generation.current
    invalidate()
    setBusy(true)
    setMoreFailed(false)
    try {
      const next = await api.readStoreRequests(shown.nextCursor, scope.current)
      if (active.current && generation.current === mine) {
        received(true)
        setPage(appendStoreRequests(shown, next))
      }
    } catch {
      if (active.current && generation.current === mine) setMoreFailed(true)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Self-service</p>
          <h2 className="ui-panel__title">App Store requests</h2>
        </div>
      </header>
      {liveStatus && <p>{liveStatus}</p>}
      {page === 'loading' ? (
        <DataLoadingState label="Loading App Store requests" rows={2} />
      ) : page === 'failed' ? (
        <DataErrorState
          subject="The App Store requests"
          unchanged="Nothing is shown until they load."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Retry App Store requests
            </Button>
          }
        />
      ) : (
        <>
          <Table
            caption="App Store requests"
            rows={page.items}
            rowKey={(row) => row.id}
            empty={
              mac === undefined
                ? 'No Mac has asked for an App Store app.'
                : 'This Mac has not asked for any App Store app.'
            }
            columns={[
              {
                key: 'itemDisplayName',
                header: 'App',
                render: (row: StoreRequest) => (
                  <>
                    {row.itemDisplayName}
                    <p>
                      App Store ID{' '}
                      <span className="ui-machine-value">{row.appStoreId}</span>
                    </p>
                  </>
                ),
              },
              {
                key: 'deviceId',
                header: mac === undefined ? 'Device and user' : 'Local user',
                render: (row: StoreRequest) =>
                  mac === undefined ? (
                    <>
                      <span className="ui-machine-value">{row.deviceId}</span>{' '}
                      (user {row.localUid})
                    </>
                  ) : (
                    `User ${row.localUid}`
                  ),
              },
              {
                key: 'requestedAt',
                header: 'Requested',
                render: (row: StoreRequest) => (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: row.requestedAt }}
                  />
                ),
              },
              {
                key: 'state',
                header: 'State',
                render: (row: StoreRequest) => (
                  <>
                    {storeRequestStateText[row.state]}{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.stateAt }}
                    />
                    {storeRequestReason(row) === null ? null : (
                      <p>{storeRequestReason(row)}</p>
                    )}
                  </>
                ),
              },
            ]}
          />
          {page.nextCursor === null ? null : (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => void loadMore(page)}
            >
              Show more App Store requests
            </Button>
          )}
          {moreFailed ? (
            <p role="alert">
              More App Store requests could not be loaded. Try again.
            </p>
          ) : null}
        </>
      )}
    </Panel>
  )
}
