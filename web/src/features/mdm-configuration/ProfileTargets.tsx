import { IdentifierMenu } from '../../components/identifier-menu'
import { useEffect, useState } from 'react'
import { NativeSelect } from '@m7kni/ui'
import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import {
  consoleAPIErrorIsPermission,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { Link, useLocation, useNavigate } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, StatusWord, Table, Timestamp } from '../../components'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  readProfileTargets,
  readCurrentProfileTargets,
  type ProfileTargetsPage,
  type ProfileTargetFilter,
  type CurrentProfileTarget,
  type ProfileTarget,
} from '../mdm-profiles/mdm-profiles-api'
import type { LibraryItem } from './builder-client'

type Loaded<Row> = {
  readonly kind: 'loaded'
  readonly rows: readonly Row[]
  readonly nextCursor: string | null
  readonly readAt: string
  readonly more: 'idle' | 'loading' | 'failed'
}

interface ProfileTargetsProps {
  readonly item: LibraryItem
  readonly onHistory: (id: string) => void
}

// Current targets and historical deliveries have independent cursors. Remount
// each list on a scope or filter change so late pages cannot join another read.
function useTargets<Row>(
  item: LibraryItem,
  read: (
    id: string,
    cursor: string | null,
    signal: AbortSignal,
    filter: ProfileTargetFilter,
  ) => Promise<ProfileTargetsPage<Row>>,
  filter: ProfileTargetFilter = 'all',
) {
  const [targets, setTargets] = useState<
    Loaded<Row> | { kind: 'failed' | 'refused' | 'loading' }
  >({ kind: 'loading' })
  const [request, setRequest] = useState<{ previous?: Loaded<Row> }>({})
  useEffect(() => {
    const controller = new AbortController()
    const { previous } = request
    const failed = (error: unknown) => {
      if (controller.signal.aborted) return
      const cause = toConsoleAPIError(error)
      if (cause && consoleAPIErrorIsPermission(cause))
        setTargets({ kind: 'refused' })
      else
        setTargets(
          previous ? { ...previous, more: 'failed' } : { kind: 'failed' },
        )
    }
    void read(
      item.revisionId,
      previous?.nextCursor ?? null,
      controller.signal,
      filter,
    ).then((page) => {
      if (controller.signal.aborted) return
      if (page.profileIdentifier !== item.identifier) {
        failed(null)
        return
      }
      setTargets({
        kind: 'loaded',
        rows: previous ? [...previous.rows, ...page.items] : page.items,
        nextCursor: page.nextCursor,
        readAt: previous?.readAt ?? page.readAt,
        more: 'idle',
      })
    }, failed)
    return () => controller.abort()
  }, [item.revisionId, item.identifier, request, read, filter])
  const loadMore = (previous: Loaded<Row>) => {
    if (previous.nextCursor === null || previous.more === 'loading') return
    setTargets({ ...previous, more: 'loading' })
    setRequest({ previous })
  }
  const refresh = () => {
    setTargets({ kind: 'loading' })
    setRequest({})
  }
  return { targets, loadMore, refresh }
}

const states = {
  pending: { label: 'Pending', status: 'warn' },
  failed: { label: 'Failed', status: 'fail' },
  deployed: { label: 'Deployed', status: 'ok' },
  withdrawing: { label: 'Removal pending', status: 'warn' },
} as const
const filters = ['all', 'pending', 'failed', 'withdrawing', 'deployed'] as const

export function CurrentProfileTargets({
  item,
  onHistory,
}: ProfileTargetsProps) {
  const { pathname, search, hash, state } = useLocation()
  const navigate = useNavigate()
  const { total, ok, warn, fail, withdrawing } = item.targets
  const counts = {
    all: total + withdrawing,
    pending: warn,
    failed: fail,
    deployed: ok,
    withdrawing,
  }
  if (counts.all === 0)
    return (
      <p className="m-0 text-sm">
        The library lists no current targets or pending removals.
      </p>
    )
  const params = new URLSearchParams(search)
  const first =
    counts.all <= adminLimits.pageItems
      ? 'all'
      : fail
        ? 'failed'
        : warn
          ? 'pending'
          : withdrawing
            ? 'withdrawing'
            : 'all'
  const filter =
    filters.find((value) => value === params.get('targetState')) ?? first
  return (
    <section
      className="flex min-w-0 flex-col gap-2"
      aria-label="Current profile targets"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="m-0 text-base font-medium">Current targets</h3>
        <label className="flex flex-wrap items-center gap-2 text-sm">
          Target state
          <NativeSelect
            value={filter}
            onChange={(event) => {
              params.set('targetState', event.currentTarget.value)
              void navigate(
                { pathname, search: params.toString(), hash },
                { replace: true, state, preventScrollReset: true },
              )
            }}
          >
            {filters.map((value) => (
              <option key={value} value={value}>
                {value === 'all' ? 'All states' : states[value].label} (
                {counts[value]})
              </option>
            ))}
          </NativeSelect>
        </label>
      </div>
      <CurrentTargetRows
        key={item.revisionId + filter}
        item={item}
        onHistory={onHistory}
        filter={filter}
        expected={counts[filter]}
      />
    </section>
  )
}

function CurrentTargetRows({
  item,
  onHistory,
  filter,
  expected,
}: ProfileTargetsProps & { filter: ProfileTargetFilter; expected: number }) {
  const { pathname, search, hash } = useLocation()
  const returnTo = pathname + search + (hash || '#delivery-evidence')
  const { targets, loadMore, refresh } = useTargets(
    item,
    readCurrentProfileTargets,
    filter,
  )
  if (targets.kind === 'loading')
    return <p role="status">Loading current targets</p>
  if (targets.kind !== 'loaded')
    return (
      <p role="alert">
        {targets.kind === 'refused'
          ? 'Current targets require fleet and operations read access in the same assignment.'
          : 'Current targets could not be read. Historical deliveries cannot identify current assignments.'}{' '}
        <Button variant="secondary" onClick={refresh}>
          Try again
        </Button>
      </p>
    )
  const { rows, nextCursor, more } = targets
  const { warn, fail, ok, withdrawing } = item.targets
  const mismatch =
    nextCursor === null &&
    (rows.length !== expected ||
      (filter === 'all' &&
        (rows.filter((row) => row.state === 'pending').length !== warn ||
          rows.filter((row) => row.state === 'failed').length !== fail ||
          rows.filter((row) => row.state === 'deployed').length !== ok ||
          rows.filter((row) => row.state === 'withdrawing').length !==
            withdrawing)))
  const priority = { failed: 0, pending: 1, withdrawing: 2, deployed: 3 }

  return (
    <>
      <div className="flex flex-wrap items-center gap-2 text-sm text-ink-muted">
        <span role="status">
          {rows.length} loaded{nextCursor === null ? '' : ', more available'} ·
          First read{' '}
          <Timestamp value={{ kind: 'rfc3339', value: targets.readAt }} />
        </span>
        <Button variant="ghost" onClick={refresh}>
          Refresh targets
        </Button>
      </div>
      {mismatch ? (
        <p role="status">
          <StatusWord status="warn" /> The returned states differ from the
          library counts. Access or delivery may have changed. Refresh the page
          to check both.
        </p>
      ) : null}
      <Table<CurrentProfileTarget>
        caption="Device delivery states"
        layout="cards"
        rows={[...rows].sort((a, b) => priority[a.state] - priority[b.state])}
        rowKey={(row) => row.enrolmentId}
        empty={
          mismatch
            ? 'No matching device was returned by this read.'
            : 'No current targets match this filter.'
        }
        columns={[
          {
            key: 'deviceName',
            header: 'Device',
            primary: true,
            render: (row) => (
              <>
                <Link
                  className="ui-inline-link"
                  to={deviceRecordHref(
                    'enrolment',
                    row.enrolmentId,
                    'configuration',
                    { returnTo },
                  )}
                >
                  {row.deviceName?.trim() ||
                    'MDM enrolment ' + row.enrolmentId.slice(-8)}
                </Link>
                <IdentifierMenu
                  subject="Enrolment"
                  ids={[{ label: 'enrolment ID', value: row.enrolmentId }]}
                />
              </>
            ),
          },
          {
            key: 'state',
            header: 'Delivery',
            render: (row) => <StatusWord {...states[row.state]} />,
          },
          {
            key: 'enrolmentId',
            header: 'History',
            render: (row) => (
              <Button
                variant="secondary"
                onClick={() => onHistory(row.enrolmentId)}
              >
                View receipts
              </Button>
            ),
          },
        ]}
      />
      {more === 'failed' ? (
        <p role="alert">Only part of the target list could be read.</p>
      ) : null}
      {nextCursor === null ? null : (
        <Button
          variant="secondary"
          disabled={more === 'loading'}
          onClick={() => loadMore(targets)}
        >
          Load more targets
        </Button>
      )}
      <p className="m-0 text-sm text-ink-muted">
        {withdrawing > 0
          ? 'The library includes pending removals in its pending count. '
          : ''}
        Delivery follows each device’s assigned version, which may be earlier or
        compiled. Open the device to inspect its configuration.
      </p>
    </>
  )
}

export function ProfileTargets({ item, onHistory }: ProfileTargetsProps) {
  const { hasCapability } = useCapabilities()
  if (!hasCapability('operations.read')) return null
  return (
    <ProfileTargetsRead
      key={item.revisionId}
      item={item}
      onHistory={onHistory}
    />
  )
}

function ProfileTargetsRead({ item, onHistory }: ProfileTargetsProps) {
  const { pathname, search, hash } = useLocation()
  const returnTo = `${pathname}${search}${hash}`
  const { targets, loadMore, refresh } = useTargets(item, readProfileTargets)
  return (
    <section
      className="flex min-w-0 flex-col gap-2"
      aria-label="Devices this profile was delivered to"
    >
      {targets.kind === 'loading' ? (
        <p role="status">Loading devices this profile was delivered to</p>
      ) : null}
      {targets.kind === 'failed' || targets.kind === 'refused' ? (
        <p role="alert">
          <StatusWord status="fail" /> The device list could not be read.{' '}
          <Button variant="secondary" onClick={refresh}>
            Retry device list
          </Button>
        </p>
      ) : null}
      {targets.kind === 'loaded' ? (
        <>
          <p className="m-0 text-sm text-ink-muted">
            Read{' '}
            <Timestamp value={{ kind: 'rfc3339', value: targets.readAt }} />.
            Each row is the latest delivery of any revision of this profile to
            that device, not current assignment or installation.
          </p>
          <Table<ProfileTarget>
            caption="Devices this profile was delivered to"
            empty="This profile has not been delivered to any device."
            rows={targets.rows}
            rowKey={(row) => row.enrolmentId}
            columns={[
              {
                key: 'enrolmentId',
                header: 'Device',
                render: (row) => (
                  <>
                    <Link
                      className="ui-inline-link"
                      to={deviceRecordHref(
                        'enrolment',
                        row.enrolmentId,
                        'configuration',
                        { returnTo },
                      )}
                    >
                      {row.deviceName?.trim() ||
                        (row.modelFamily ?? row.platform ?? 'MDM enrolment')}
                    </Link>
                    <IdentifierMenu
                      subject="Enrolment"
                      ids={[{ label: 'enrolment ID', value: row.enrolmentId }]}
                    />
                  </>
                ),
              },
              {
                key: 'requestedAt',
                header: 'Intended',
                render: (row) => (
                  <>
                    {row.revisionId === item.revisionId
                      ? 'Current library revision'
                      : 'Different revision'}
                    <br />
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.requestedAt }}
                    />
                  </>
                ),
              },
              {
                key: 'sentAt',
                header: 'Sent',
                render: (row) =>
                  row.sentAt === null ? (
                    <span className="text-ink-muted">
                      {row.queueState ?? 'Not dispatched yet'}
                    </span>
                  ) : (
                    <Timestamp value={{ kind: 'rfc3339', value: row.sentAt }} />
                  ),
              },
              {
                key: 'resultStatus',
                header: 'Device-reported command result',
                render: (row) =>
                  row.resultStatus === null ? (
                    'No command result recorded'
                  ) : (
                    <>
                      <code>{row.resultStatus}</code>
                      {row.resultReceivedAt === null ? null : (
                        <>
                          <br />
                          <Timestamp
                            value={{
                              kind: 'rfc3339',
                              value: row.resultReceivedAt,
                            }}
                          />
                        </>
                      )}
                    </>
                  ),
              },
              {
                key: 'deliveryId',
                header: 'History',
                render: (row) => (
                  <Button
                    variant="secondary"
                    onClick={() => onHistory(row.enrolmentId)}
                  >
                    View receipts
                  </Button>
                ),
              },
            ]}
          />
          {targets.more === 'failed' ? (
            <p role="alert">
              <StatusWord status="fail" /> The next page could not be read.
            </p>
          ) : null}
          {targets.nextCursor === null ? null : (
            <Button
              variant="secondary"
              disabled={targets.more === 'loading'}
              onClick={() => loadMore(targets)}
            >
              Load more devices
            </Button>
          )}
        </>
      ) : null}
    </section>
  )
}
