import { useState, type ReactNode } from 'react'
import { tablePage, TablePageControls } from '../../components/local-table-page'
import { Link } from 'react-router'
import { Table, Timestamp } from '../../components'
import { consoleHref } from '../../lib/console-links'
import { ManagedAppRequests } from './ManagedAppRequests'
import { StoreAppRequests } from './StoreAppRequests'
import type { CatalogueRequest } from './requests-api'
import {
  requesterPresentation,
  requestStateLabel,
} from './requests-presentation'
import type {
  SelfServiceRequest,
  StoreRequest,
} from '../mdm-package-catalogue/self-service-api'
import {
  selfServiceStateText,
  selfServiceReason,
  storeRequestStateText,
  storeRequestReason,
} from '../mdm-package-catalogue/self-service-presentation'

export function QueueViews({
  view,
}: {
  readonly view: 'pending' | 'all' | 'tools'
}) {
  return (
    <nav aria-label="Request views" className="requests-page__actions">
      {(
        [
          ['pending', 'Pending', ''],
          ['all', 'All requests', '?view=all'],
          ['tools', 'Catalogue and filters', '?view=tools'],
        ] as const
      ).map(([key, label, query]) => (
        <Link
          key={key}
          to={consoleHref('requests') + query}
          aria-current={key === view ? 'page' : undefined}
        >
          {label}
        </Link>
      ))}
    </nav>
  )
}

type QueueRow = {
  id: string
  software: string
  type: string
  requested: number
  requester: ReactNode
  state: string
  pending: boolean
  note: string | null
  action: ReactNode
}

function appRow(
  row: SelfServiceRequest | StoreRequest,
  action: ReactNode,
): QueueRow {
  const managed = row.source === 'signed-package'
  return {
    id: row.source + ':' + row.id,
    software: managed
      ? `${row.itemDisplayName} ${row.targetVersion}`
      : row.itemDisplayName,
    type: managed ? 'Managed app' : 'App Store',
    requested: Date.parse(row.requestedAt),
    requester: (
      <>
        <Link to={consoleHref('fleet-device', { deviceId: row.deviceId })}>
          {row.deviceDisplayName ?? row.deviceId}
        </Link>{' '}
        · User {row.localUid}
      </>
    ),
    state: managed
      ? selfServiceStateText[row.state]
      : storeRequestStateText[row.state],
    pending: managed && row.state === 'awaiting-approval',
    note: managed ? selfServiceReason(row) : storeRequestReason(row),
    action,
  }
}

export function RequestQueue({
  all,
  apps,
  refreshRevision,
  requests = [],
  decision,
  incomplete = false,
  more = false,
}: {
  readonly all: boolean
  readonly apps: boolean
  readonly refreshRevision: number
  readonly requests?: readonly CatalogueRequest[]
  readonly decision?: (row: CatalogueRequest) => ReactNode
  readonly incomplete?: boolean
  readonly more?: boolean
}) {
  const [selectedPage, setSelectedPage] = useState('1')
  const catalogue: QueueRow[] = requests.map((row) => ({
    id: 'homebrew:' + row.requestId,
    software: row.identity,
    type: 'Homebrew ' + row.kind,
    requested: row.createdAt * 1000,
    requester: requesterPresentation(row.creator),
    state: requestStateLabel(row.state),
    pending: row.state === 'pending',
    note: row.rejectionReason ?? row.justification,
    action: decision?.(row),
  }))
  function render(
    managed: readonly QueueRow[],
    partial: boolean,
    hasMore: boolean,
  ) {
    function display(
      store: readonly StoreRequest[] = [],
      storePartial = false,
    ) {
      const rows = [
        ...catalogue,
        ...managed,
        ...store.map((row) => appRow(row, 'Not required')),
      ].filter((row) => all || row.pending)
      rows.sort(
        (a, b) =>
          Number(b.pending) - Number(a.pending) ||
          a.requested - b.requested ||
          a.id.localeCompare(b.id),
      )
      const page = tablePage(rows.length, selectedPage)
      const pending = rows.filter((row) => row.pending).length
      const unknown = incomplete || partial || storePartial
      return (
        <>
          {!all && !unknown && (
            <p>
              <strong>
                {pending}
                {more || hasMore ? '+' : ''} awaiting approval
              </strong>
            </p>
          )}
          <Table
            caption="Software requests"
            layout="cards"
            rows={rows.slice(page.start, page.end)}
            rowKey={(row) => row.id}
            empty={
              unknown
                ? 'The request list is incomplete.'
                : all
                  ? 'No requests yet.'
                  : 'No requests awaiting approval.'
            }
            columns={[
              {
                key: 'software',
                header: 'Software',
                primary: true,
                render: (row) => (
                  <>
                    <strong>{row.software}</strong>
                    {row.note && <p>{row.note}</p>}
                  </>
                ),
              },
              { key: 'type', header: 'Type', render: (row) => row.type },
              {
                key: 'requester',
                header: 'Requested by',
                render: (row) => row.requester,
              },
              {
                key: 'requested',
                header: 'Requested',
                render: (row) => (
                  <Timestamp
                    value={{
                      kind: 'unix-seconds',
                      value: Math.floor(row.requested / 1000),
                    }}
                  />
                ),
              },
              { key: 'state', header: 'State', render: (row) => row.state },
              {
                key: 'action',
                header: 'Decision',
                render: (row) => row.action ?? '—',
              },
            ]}
          />
          <TablePageControls
            page={page}
            label="Request pages"
            onChange={(next) => setSelectedPage(String(next))}
          />
        </>
      )
    }
    return apps && all ? (
      <StoreAppRequests
        refreshRevision={refreshRevision}
        renderQueue={display}
      />
    ) : (
      display()
    )
  }
  if (!apps) return render([], false, false)
  return (
    <ManagedAppRequests
      key={all ? 'all' : 'pending'}
      refreshRevision={refreshRevision}
      pendingOnly={!all}
      renderQueue={(page, action, failed) =>
        render(
          page?.items.map((row) => appRow(row, action(row))) ?? [],
          failed || !page,
          page?.nextCursor != null,
        )
      }
    />
  )
}
