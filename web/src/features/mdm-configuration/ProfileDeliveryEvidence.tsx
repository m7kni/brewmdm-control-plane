import { IdentifierMenu } from '../../components/identifier-menu'
import { mdmEnrolmentName } from '../fleet/all-devices-model'
import { useEffect, useId, useRef, useState } from 'react'
import { Input } from '@m7kni/ui'
import { Link, useLocation, useNavigate } from 'react-router'
import { createOwnerApiClient, type MDMFleetEnrolment } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, StatusWord, Table, Timestamp } from '../../components'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { loadMDMOnlyEnrolments } from '../fleet/all-devices-sources'
import {
  listMDMProfileDeliveries,
  listProfileDeliveryIssues,
  type MDMProfileDelivery,
  type ProfileDeliveryIssue,
} from '../mdm-profiles/mdm-profiles-api'
import { ProfileDeliveryIssueControl } from '../mdm-profiles/ProfileDeliveryIssueControl'
import { ProfileDownloadButton } from '../mdm-profiles/ProfileDownloadButton'
import type { LibraryItem } from './builder-client'
import { CurrentProfileTargets, ProfileTargets } from './ProfileTargets'

const ownerApi = createOwnerApiClient()
const enrolmentIdPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u

export function ProfileDeliveryEvidence({
  item,
}: {
  readonly item: LibraryItem
}) {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const [scope, setScope] = useState({ sessionIdentity, key: 0 })
  if (scope.sessionIdentity !== sessionIdentity) {
    setScope({ sessionIdentity, key: scope.key + 1 })
  }
  if (!hasCapability('operations.read')) {
    return (
      <p>
        Current targets and delivery history require Operations read access.
      </p>
    )
  }
  return <ProfileReceiptLookup key={scope.key} item={item} />
}

function ProfileReceiptLookup({ item }: { readonly item: LibraryItem }) {
  const { pathname, search, hash, state } = useLocation()
  const navigate = useNavigate()
  const parameters = new URLSearchParams(search)
  const selected = parameters.get('enrolment') ?? ''
  const [selection, setSelection] = useState({ selected, draft: selected })
  if (selection.selected !== selected) {
    setSelection({ selected, draft: selected })
  }
  const [attempt, setAttempt] = useState(0)
  const [devices, setDevices] = useState<{
    readonly items: readonly MDMFleetEnrolment[]
    readonly more: boolean
  }>({ items: [], more: false })
  const id = useId()
  const suggestions = `${id}-devices`
  const lookup = useRef<HTMLFormElement>(null)
  const wanted = selection.draft.trim()
  useEffect(() => {
    let live = true
    const read = () =>
      void ownerApi.getMDMEnrolments({ state: 'all', search: wanted }).then(
        (page) => {
          if (live)
            setDevices({
              items: page.enrolments,
              more: page.nextCursor !== null,
            })
        },
        // The exact enrolment lookup does not depend on suggestions.
        () => {},
      )
    const timer = window.setTimeout(read, 250)
    return () => {
      live = false
      window.clearTimeout(timer)
    }
  }, [wanted])
  const readHistory = (enrolmentId: string) => {
    setSelection({ selected, draft: enrolmentId })
    if (enrolmentId === selected) setAttempt((value) => value + 1)
    else {
      const next = new URLSearchParams(parameters)
      next.set('enrolment', enrolmentId)
      void navigate(
        { pathname, search: `?${next}`, hash },
        { replace: true, state, preventScrollReset: true },
      )
    }
    lookup.current?.scrollIntoView()
  }
  const draft = selection.draft.trim().toLowerCase()
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <CurrentProfileTargets item={item} onHistory={readHistory} />
      <h3 className="m-0 border-t border-border pt-3 text-base font-medium">
        Delivery history
      </h3>
      <form
        ref={lookup}
        className="flex flex-wrap items-center gap-2"
        onSubmit={(event) => {
          event.preventDefault()
          if (!enrolmentIdPattern.test(draft)) return
          readHistory(draft)
        }}
      >
        <label htmlFor={id}>MDM enrolment ID</label>
        <Input
          id={id}
          className="font-mono"
          list={suggestions}
          value={selection.draft}
          onChange={(event) =>
            setSelection({ selected, draft: event.target.value })
          }
        />
        <datalist id={suggestions}>
          {devices.items.map((device) => (
            <option key={device.enrolmentId} value={device.enrolmentId}>
              {device.modelFamily ?? device.platform ?? 'MDM enrolment'}
            </option>
          ))}
        </datalist>
        <Button
          type="submit"
          variant="secondary"
          disabled={!enrolmentIdPattern.test(draft)}
        >
          Read evidence
        </Button>
      </form>
      {devices.more ? (
        <p className="m-0 text-sm text-ink-muted">
          The first {devices.items.length} enrolments are suggested. There are
          more: type part of the ID or model to search them all.
        </p>
      ) : null}
      {enrolmentIdPattern.test(selected) ? (
        <ProfileReceiptRead
          key={`${item.revisionId}:${selected}:${attempt}`}
          item={item}
          enrolmentId={selected}
          onRetry={() => setAttempt((value) => value + 1)}
        />
      ) : (
        <p className="m-0 text-sm text-ink-muted">
          Choose an enrolment or paste its ID from{' '}
          <Link className="ui-inline-link" to="/devices">
            Devices
          </Link>
          . You can also open receipts from the device list below.
        </p>
      )}
      <ProfileTargets item={item} onHistory={readHistory} />
      <ProfileTargetSweep item={item} onHistory={readHistory} />
      <Link
        className="ui-inline-link self-start"
        to="/library/configuration/import"
      >
        Open device or group profile delivery history
      </Link>
    </div>
  )
}

// This optional cross-check is limited to active enrolments.
const sweepEnrolmentLimit = 60
const sweepConcurrency = 6

interface SweepRow {
  readonly enrolment: MDMFleetEnrolment
  readonly latest: MDMProfileDelivery
  // Distinct table column keys over the same latest receipt.
  readonly intended: MDMProfileDelivery
  readonly sent: MDMProfileDelivery
  readonly reported: MDMProfileDelivery
  readonly history: MDMFleetEnrolment
}

type Sweep =
  | { readonly kind: 'idle' }
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | {
      readonly kind: 'loaded'
      readonly readAt: string
      readonly rows: readonly SweepRow[]
      readonly read: number
      readonly unreadable: number
      readonly truncated: boolean
    }

async function sweepProfileTargets(identifier: string): Promise<Sweep> {
  const listed = await loadMDMOnlyEnrolments(ownerApi, 'active')
  const enrolments = listed.items.slice(0, sweepEnrolmentLimit)
  const rows: SweepRow[] = []
  let unreadable = 0
  let next = 0
  const worker = async () => {
    while (next < enrolments.length) {
      const enrolment = enrolments[next++]!
      try {
        const matching = (
          await listMDMProfileDeliveries(enrolment.enrolmentId)
        ).filter((row) => row.profileIdentifier === identifier)
        const latest = matching.reduce<MDMProfileDelivery | null>(
          (best, row) =>
            best === null || row.requestedAt > best.requestedAt ? row : best,
          null,
        )
        if (latest !== null)
          rows.push({
            enrolment,
            latest,
            intended: latest,
            sent: latest,
            reported: latest,
            history: enrolment,
          })
      } catch {
        unreadable++
      }
    }
  }
  await Promise.all(
    Array.from(
      { length: Math.min(sweepConcurrency, enrolments.length) },
      worker,
    ),
  )
  rows.sort((a, b) => (a.latest.requestedAt < b.latest.requestedAt ? 1 : -1))
  return {
    kind: 'loaded',
    readAt: new Date().toISOString(),
    rows,
    read: enrolments.length - unreadable,
    unreadable,
    truncated: listed.truncated || listed.items.length > sweepEnrolmentLimit,
  }
}

function ProfileTargetSweep({
  item,
  onHistory,
}: {
  readonly item: LibraryItem
  readonly onHistory: (id: string) => void
}) {
  const { pathname, search, hash, state } = useLocation()
  const navigate = useNavigate()
  const parameters = new URLSearchParams(search)
  const requested = parameters.get('profileReceipts') === '1'
  const [read, setRead] = useState<Sweep>({ kind: 'loading' })
  const [attempt, setAttempt] = useState(0)
  const sweep: Sweep = requested ? read : { kind: 'idle' }
  const returnTo = `${pathname}${search}${hash}`
  // Keep this optional read off until requested, and repeat it on return.
  useEffect(() => {
    if (!requested) return
    let live = true
    void sweepProfileTargets(item.identifier).then(
      (result) => {
        if (live) setRead(result)
      },
      () => {
        if (live) setRead({ kind: 'failed' })
      },
    )
    return () => {
      live = false
    }
  }, [requested, item.identifier, attempt])
  const run = () => {
    setRead({ kind: 'loading' })
    if (requested) setAttempt((value) => value + 1)
    else {
      parameters.set('profileReceipts', '1')
      void navigate(
        { pathname, search: `?${parameters}`, hash },
        { replace: true, state, preventScrollReset: true },
      )
    }
  }
  return (
    <section
      className="flex min-w-0 flex-col gap-2"
      aria-label="Devices with receipts for this profile"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="secondary"
          disabled={sweep.kind === 'loading'}
          onClick={run}
        >
          {sweep.kind === 'idle' ? 'List devices with receipts' : 'Read again'}
        </Button>
        <span className="text-sm text-ink-muted">
          Reads each active MDM enrolment's receipts, up to{' '}
          {sweepEnrolmentLimit}.
        </span>
      </div>
      {sweep.kind === 'loading' ? (
        <p role="status">Reading receipts from active enrolments</p>
      ) : null}
      {sweep.kind === 'failed' ? (
        <p role="alert">
          <StatusWord status="fail" /> The enrolment list could not be read.
          Nothing was changed.
        </p>
      ) : null}
      {sweep.kind === 'loaded' ? (
        <>
          <p className="m-0 text-sm text-ink-muted">
            Read {sweep.read} active enrolment{sweep.read === 1 ? '' : 's'},{' '}
            <Timestamp value={{ kind: 'rfc3339', value: sweep.readAt }} />.
            {sweep.unreadable > 0
              ? ` ${sweep.unreadable} could not be read.`
              : ''}
            {sweep.truncated
              ? ' The list stopped at the read limit; other enrolments may also have receipts.'
              : ''}{' '}
            Each row shows the latest receipt, not current assignment or
            installation.
          </p>
          <Table<SweepRow>
            caption="Devices with profile delivery receipts"
            empty="No receipts for this profile on the enrolments read."
            rows={sweep.rows}
            rowKey={(row) => row.enrolment.enrolmentId}
            columns={[
              {
                key: 'enrolment',
                header: 'Device',
                render: ({ enrolment }) => (
                  <>
                    <Link
                      className="ui-inline-link"
                      to={deviceRecordHref(
                        'enrolment',
                        enrolment.enrolmentId,
                        'configuration',
                        { returnTo },
                      )}
                    >
                      {mdmEnrolmentName(
                        enrolment,
                        enrolment.modelFamily ??
                          enrolment.platform ??
                          'MDM enrolment',
                      )}
                    </Link>
                    <IdentifierMenu
                      subject="Enrolment"
                      ids={[
                        { label: 'enrolment ID', value: enrolment.enrolmentId },
                      ]}
                    />
                  </>
                ),
              },
              {
                key: 'intended',
                header: 'Intended',
                render: ({ latest }) => (
                  <>
                    {latest.profileId === item.revisionId
                      ? 'Current library revision'
                      : 'Different revision'}
                    <br />
                    <Timestamp
                      value={{ kind: 'rfc3339', value: latest.requestedAt }}
                    />
                  </>
                ),
              },
              {
                key: 'sent',
                header: 'Sent',
                render: ({ latest }) =>
                  latest.sentAt === undefined ? (
                    <span className="text-ink-muted">
                      Send time unavailable
                    </span>
                  ) : (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: latest.sentAt }}
                    />
                  ),
              },
              {
                key: 'reported',
                header: 'Device-reported command result',
                render: ({ latest }) =>
                  latest.status === undefined ? (
                    'No command result recorded'
                  ) : (
                    <>
                      <code>{latest.status}</code>
                      {latest.resultReceivedAt === undefined ? null : (
                        <>
                          <br />
                          <Timestamp
                            value={{
                              kind: 'rfc3339',
                              value: latest.resultReceivedAt,
                            }}
                          />
                        </>
                      )}
                    </>
                  ),
              },
              {
                key: 'history',
                header: 'History',
                render: ({ enrolment }) => (
                  <Button
                    variant="secondary"
                    onClick={() => onHistory(enrolment.enrolmentId)}
                  >
                    Read full history
                  </Button>
                ),
              },
            ]}
          />
        </>
      ) : null}
    </section>
  )
}

type ReceiptRead =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | {
      readonly kind: 'loaded'
      readonly readAt: string
      readonly rows: readonly MDMProfileDelivery[]
    }

function ProfileReceiptRead({
  item,
  enrolmentId,
  onRetry,
}: {
  readonly item: LibraryItem
  readonly enrolmentId: string
  readonly onRetry: () => void
}) {
  const { hasCapability } = useCapabilities()
  const { pathname, search, hash } = useLocation()
  const returnTo = `${pathname}${search}${hash}`
  const [read, setRead] = useState<ReceiptRead>({ kind: 'loading' })
  const [issues, setIssues] = useState<
    readonly ProfileDeliveryIssue[] | 'failed' | null
  >(null)
  useEffect(() => {
    let live = true
    void listProfileDeliveryIssues(enrolmentId).then(
      (result) => {
        if (live)
          setIssues(
            result.filter(
              (issue) => issue.profileIdentifier === item.identifier,
            ),
          )
      },
      () => {
        if (live) setIssues('failed')
      },
    )
    void listMDMProfileDeliveries(enrolmentId).then(
      (deliveries) => {
        if (live)
          setRead({
            kind: 'loaded',
            readAt: new Date().toISOString(),
            // A profile's library identity spans revisions of one PayloadIdentifier.
            rows: deliveries.filter(
              (row) => row.profileIdentifier === item.identifier,
            ),
          })
      },
      () => {
        if (live) setRead({ kind: 'failed' })
      },
    )
    return () => {
      live = false
    }
  }, [item.identifier, enrolmentId])
  if (read.kind === 'loading')
    return <p role="status">Loading profile delivery evidence</p>
  if (read.kind === 'failed')
    return (
      <div>
        <p role="alert">
          <StatusWord status="fail" /> Profile delivery evidence could not be
          loaded. Nothing was changed.
        </p>
        <Button variant="secondary" onClick={onRetry}>
          Retry evidence read
        </Button>
      </div>
    )
  return (
    <>
      {issues === 'failed' ? (
        <p role="alert">Current delivery actions could not be loaded.</p>
      ) : null}
      {issues === null ? (
        <p role="status">Loading current delivery actions</p>
      ) : null}
      {Array.isArray(issues) && issues.length > 0 ? (
        <Table<ProfileDeliveryIssue>
          caption="Current profile delivery actions"
          rows={issues}
          rowKey={(issue) => issue.actionId}
          columns={[
            {
              key: 'state',
              header: 'Delivery state and last device response',
              render: (issue) => (
                <ProfileDeliveryIssueControl
                  key={`${issue.failedCommandUuid}:${issue.state}`}
                  enrolmentId={enrolmentId}
                  issue={issue}
                  mayRetry={hasCapability('operations.create')}
                />
              ),
            },
          ]}
        />
      ) : null}
      <p className="m-0 text-sm text-ink-muted">
        Profile delivery history for <code>{enrolmentId}</code>, read{' '}
        <Timestamp value={{ kind: 'rfc3339', value: read.readAt }} />. A receipt
        records a request, not current assignment or installation. A command
        result is not current device inventory.
      </p>
      <Table
        caption="Profile delivery receipts"
        empty="No receipts for this profile on this enrolment."
        rows={read.rows}
        rowKey={(row) => row.id ?? `${row.profileId}:${row.requestedAt}`}
        columns={[
          {
            key: 'profileId',
            header: 'Profile revision',
            render: (row) => (
              <>
                {row.profileId === item.revisionId
                  ? 'Current library revision'
                  : 'Different revision'}
                {row.profileId === null ? null : (
                  <div>
                    <code>{row.profileId}</code>
                  </div>
                )}
              </>
            ),
          },
          {
            key: 'requestedAt',
            header: 'Intended',
            render: (row) => (
              <>
                Delivery requested
                <br />
                <Timestamp
                  value={{ kind: 'rfc3339', value: row.requestedAt }}
                />
              </>
            ),
          },
          {
            key: 'state',
            header: 'Sent',
            render: (row) => (
              <>
                {row.state === undefined ? (
                  'No command queue state recorded'
                ) : (
                  <div>
                    Command queue: <code>{row.state}</code>
                    {row.commandUuid === null ? null : (
                      <Link
                        className="ui-inline-link block"
                        to={`${deviceRecordHref('enrolment', enrolmentId, 'activity', { returnTo })}&command=${encodeURIComponent(row.commandUuid)}`}
                      >
                        View command evidence
                      </Link>
                    )}
                  </div>
                )}
                {row.sentAt === undefined ? (
                  <span className="block text-ink-muted">
                    Send time unavailable
                  </span>
                ) : (
                  <div>
                    Last dispatch{' '}
                    <Timestamp value={{ kind: 'rfc3339', value: row.sentAt }} />
                  </div>
                )}
              </>
            ),
          },
          {
            key: 'downloadAvailable',
            header: 'Dispatched file',
            render: (row) =>
              row.downloadAvailable && row.id ? (
                <ProfileDownloadButton
                  enrolmentId={enrolmentId}
                  deliveryId={row.id}
                />
              ) : (
                <span className="text-ink-muted">Download unavailable</span>
              ),
          },
          {
            key: 'status',
            header: 'Device-reported command result',
            render: (row) =>
              row.status === undefined ? (
                'No command result recorded'
              ) : (
                <>
                  <code>{row.status}</code>
                  <br />
                  {row.resultReceivedAt === undefined ? (
                    <span className="text-ink-muted">
                      Result time unavailable
                    </span>
                  ) : (
                    <>
                      Received by server{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: row.resultReceivedAt }}
                      />
                    </>
                  )}
                </>
              ),
          },
        ]}
      />
    </>
  )
}
