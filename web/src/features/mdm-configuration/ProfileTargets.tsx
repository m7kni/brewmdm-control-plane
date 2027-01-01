import { IdentifierMenu } from '../../components/identifier-menu'
import { useEffect, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, StatusWord, Table, Timestamp } from '../../components'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  readProfileTargets,
  type ProfileTarget,
} from '../mdm-profiles/mdm-profiles-api'
import type { LibraryItem } from './builder-client'

type Targets =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | {
      readonly kind: 'loaded'
      readonly rows: readonly ProfileTarget[]
      readonly nextCursor: string | null
      readonly readAt: string
      readonly more: 'idle' | 'loading' | 'failed'
    }

// Every device this profile has been delivered to, read from the server one
// page at a time. Each row is the latest receipt, not current installation.
interface ProfileTargetsProps {
  readonly item: LibraryItem
  readonly onHistory: (id: string) => void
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
  const [targets, setTargets] = useState<Targets>({ kind: 'loading' })
  const [attempt, setAttempt] = useState(0)
  const live = useRef(true)
  useEffect(() => {
    live.current = true
    const controller = new AbortController()
    void readProfileTargets(item.revisionId, null, controller.signal).then(
      (page) => {
        if (live.current)
          setTargets({
            kind: 'loaded',
            rows: page.items,
            nextCursor: page.nextCursor,
            readAt: page.readAt,
            more: 'idle',
          })
      },
      () => {
        if (live.current) setTargets({ kind: 'failed' })
      },
    )
    return () => {
      live.current = false
      controller.abort()
    }
  }, [item.revisionId, attempt])
  const loadMore = (loaded: Targets & { readonly kind: 'loaded' }) => {
    if (loaded.nextCursor === null) return
    setTargets({ ...loaded, more: 'loading' })
    void readProfileTargets(item.revisionId, loaded.nextCursor).then(
      (page) => {
        if (live.current)
          setTargets({
            kind: 'loaded',
            rows: [...loaded.rows, ...page.items],
            nextCursor: page.nextCursor,
            readAt: loaded.readAt,
            more: 'idle',
          })
      },
      () => {
        if (live.current) setTargets({ ...loaded, more: 'failed' })
      },
    )
  }
  return (
    <section
      className="flex min-w-0 flex-col gap-2"
      aria-label="Devices this profile was delivered to"
    >
      {targets.kind === 'loading' ? (
        <p role="status">Loading devices this profile was delivered to</p>
      ) : null}
      {targets.kind === 'failed' ? (
        <p role="alert">
          <StatusWord status="fail" /> The device list could not be read.{' '}
          <Button variant="secondary" onClick={() => setAttempt((n) => n + 1)}>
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
