import { useLivePage } from '../../lib/use-live-page'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router'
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
import { consoleHref } from '../../lib/console-links'
import type {
  SelfServiceAPI,
  SelfServiceRequest,
  SelfServiceRequestPage,
  SelfServiceRequestScope,
} from '../mdm-package-catalogue/self-service-api'
import {
  appendSelfServiceRequests,
  selfServiceReason,
  selfServiceStateText,
} from '../mdm-package-catalogue/self-service-presentation'
import { StoreAppRequests } from './StoreAppRequests'

// One Mac's self-service requests on its device record (issue 1573). Decisions
// stay on Requests. Key it by the Mac: it reads one Mac for its whole life.
export function DeviceManagedAppRequests({
  mac,
  api: given,
}: {
  readonly mac: SelfServiceRequestScope
  readonly api?: SelfServiceAPI
}) {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const mayRead = hasCapability('fleet.read')
  const api = useMemo(
    () => given ?? createOwnerApiClient().selfService,
    [given],
  )
  const scope = useRef(mac)
  const [page, setPage] = useState<
    SelfServiceRequestPage | 'loading' | 'failed'
  >('loading')
  const [moreFailed, setMoreFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const active = useRef(true)
  const {
    status: liveStatus,
    received,
    invalidate,
  } = useLivePage(
    mayRead && !busy && typeof page !== 'string',
    (options) => api.readRequests(undefined, scope.current, options),
    (value) => {
      setPage(value)
    },
    () => setPage('failed'),
  )
  const load = useCallback(async () => {
    invalidate()
    try {
      const value = await api.readRequests(undefined, scope.current)
      if (active.current) {
        received()
        setPage(value)
      }
    } catch {
      if (active.current) setPage('failed')
    }
  }, [api, received, invalidate])
  useEffect(() => {
    active.current = true
    if (mayRead) void Promise.resolve().then(() => load())
    return () => {
      invalidate()
      active.current = false
    }
  }, [load, invalidate, mayRead])
  if (!mayRead) return null
  const loadMore = async (shown: SelfServiceRequestPage) => {
    if (shown.nextCursor === null) return
    invalidate()
    setBusy(true)
    setMoreFailed(false)
    try {
      const next = await api.readRequests(shown.nextCursor, scope.current)
      if (active.current) {
        received(true)
        setPage(appendSelfServiceRequests(shown, next))
      }
    } catch {
      if (active.current) setMoreFailed(true)
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Self-service</p>
            <h2 className="ui-panel__title">Self-service requests</h2>
          </div>
        </header>
        {liveStatus && <p>{liveStatus}</p>}
        {!deviceGroupScoped ? (
          <p>
            <Link to={consoleHref('requests')}>View managed app requests</Link>
          </p>
        ) : null}
        {page === 'loading' ? (
          <DataLoadingState label="Loading self-service requests" rows={2} />
        ) : page === 'failed' ? (
          <DataErrorState
            subject="The self-service requests of this Mac"
            unchanged="Nothing is shown until they load."
            action={
              <Button variant="secondary" onClick={() => void load()}>
                Retry self-service requests
              </Button>
            }
          />
        ) : (
          <>
            <Table
              caption="Self-service requests of this Mac"
              rows={page.items}
              rowKey={(row) => row.id}
              empty="This Mac has not asked for any managed app."
              columns={[
                {
                  key: 'itemDisplayName',
                  header: 'App',
                  render: (row: SelfServiceRequest) =>
                    `${row.itemDisplayName} ${row.targetVersion}`,
                },
                {
                  key: 'localUid',
                  header: 'Local user',
                  render: (row: SelfServiceRequest) => `User ${row.localUid}`,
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
                      <Timestamp
                        value={{ kind: 'rfc3339', value: row.stateAt }}
                      />
                      {selfServiceReason(row) === null ? null : (
                        <p>{selfServiceReason(row)}</p>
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
                Show more requests
              </Button>
            )}
            {moreFailed ? (
              <p role="alert">More requests could not be loaded. Try again.</p>
            ) : null}
          </>
        )}
      </Panel>
      <StoreAppRequests api={given} mac={mac} />
    </>
  )
}
