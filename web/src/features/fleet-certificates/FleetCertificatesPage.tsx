import { NativeSelect, Input } from '@m7kni/ui'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Badge, Button, ListPage, Table, Timestamp } from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/session-elevation'
import { reportUnauthenticated } from '../../lib/session-signal'
import { settingHref } from '../runtime-settings/runtime-settings-model'
import type { DeviceNames } from '../../admin-api'
import { mdmEnrolmentName, secondaryName } from '../fleet/all-devices-model'
import './fleet-certificates.css'

const states = {
  valid: { label: 'Valid', tone: 'success' },
  expiring: { label: 'Expiring', tone: 'warn' },
  expired: { label: 'Expired', tone: 'danger' },
} as const

type Row = DeviceNames & {
  serialNumber?: string | null
  enrolmentId: string
  subjectCommonName?: string
  issuerCommonName?: string
  fingerprint: string
  issuer: string | null
  profile: string | null
  expiresAt: string
  observedAt: string
  state: keyof typeof states
}

type CertificatePage = {
  thresholdDays: number
  items: Row[]
  nextCursor: string | null
}

const reference = /^[0-9a-f]{64}$/u
const enrolmentID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u

function isReference(value: unknown): value is string {
  return typeof value === 'string' && reference.test(value)
}

function isRow(value: unknown): value is Row {
  if (typeof value !== 'object' || value === null) return false
  const row = value as Record<string, unknown>
  return (
    typeof row.enrolmentId === 'string' &&
    enrolmentID.test(row.enrolmentId) &&
    [row.deviceName, row.logicalName, row.modelName, row.serialNumber].every(
      (value) => value == null || typeof value === 'string',
    ) &&
    [row.subjectCommonName, row.issuerCommonName].every(
      (value) => value === undefined || typeof value === 'string',
    ) &&
    isReference(row.fingerprint) &&
    (row.issuer === null || isReference(row.issuer)) &&
    (row.profile === null || isReference(row.profile)) &&
    typeof row.expiresAt === 'string' &&
    typeof row.observedAt === 'string' &&
    (row.state === 'valid' ||
      row.state === 'expiring' ||
      row.state === 'expired')
  )
}

async function loadPage(
  query: string,
  signal: AbortSignal,
): Promise<CertificatePage> {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await fetch(
    `/api/v1/mdm/fleet-certificates${query ? `?${query}` : ''}`,
    {
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers: { Accept: 'application/json', 'X-CSRF-Token': csrf },
      signal,
    },
  )
  if (response.status === 401) reportUnauthenticated()
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const data = (await response.json()) as CertificatePage | null
  if (
    !data ||
    !Number.isSafeInteger(data.thresholdDays) ||
    !Array.isArray(data.items) ||
    !data.items.every(isRow) ||
    (data.nextCursor !== null &&
      (typeof data.nextCursor !== 'string' || !data.nextCursor))
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return data
}

function shortReference(value: string): string {
  return `${value.slice(0, 8)}…${value.slice(-4)}`
}

function CertificateReferences({ row }: { readonly row: Row }) {
  return (
    <details className="fleet-certificate-references">
      <summary title="Show full certificate references">
        <span className="sr-only">Show full references for </span>
        <code>{shortReference(row.fingerprint)}</code>
      </summary>
      <dl>
        <dt>Fingerprint</dt>
        <dd>
          <code>{row.fingerprint}</code>
        </dd>
        <dt>Enrolment</dt>
        <dd>
          <code>{row.enrolmentId}</code>
        </dd>
        <dt>Issuer</dt>
        <dd>
          {row.issuer === null ? 'Not reported' : <code>{row.issuer}</code>}
        </dd>
        <dt>Certificate profile</dt>
        <dd>
          {row.profile === null ? 'Not reported' : <code>{row.profile}</code>}
        </dd>
      </dl>
      <span>
        Select an issuer or certificate profile in the table to filter the list.
      </span>
    </details>
  )
}

function ReferenceFilter({
  value,
  name,
  onClick,
}: {
  readonly value: string | null
  readonly name?: string
  readonly onClick: (value: string) => void
}) {
  if (value === null) return 'Not reported'
  return (
    <Button size="sm" variant="secondary" onClick={() => onClick(value)}>
      {name ? (
        <span title={value}>{name}</span>
      ) : (
        <>
          <code aria-hidden="true">{shortReference(value)}</code>
          <span className="sr-only">{value}</span>
        </>
      )}
    </Button>
  )
}

export function FleetCertificatesPage() {
  const session = useCapabilities()
  const { hasCapability } = session
  const [params] = useSearchParams()
  const query = params.toString()
  return hasCapability('fleet.read') ? (
    <CertificateResults
      key={query}
      query={query}
      mayReadWarningSetting={consoleLinkVisible('runtime-settings', session)}
      mayOpenEnrolments={consoleLinkVisible('mdm-enrolment-detail', session)}
      mayOpenInventory={consoleLinkVisible('fleet', session)}
      sessionIdentity={session.sessionIdentity}
    />
  ) : (
    <ListPage title="Certificates">
      <p>You do not have permission to view fleet certificates.</p>
    </ListPage>
  )
}

function CertificateResults({
  query,
  mayReadWarningSetting,
  mayOpenEnrolments,
  mayOpenInventory,
  sessionIdentity,
}: {
  readonly query: string
  readonly mayReadWarningSetting: boolean
  readonly mayOpenEnrolments: boolean
  readonly mayOpenInventory: boolean
  readonly sessionIdentity: object
}) {
  const [params, setParams] = useSearchParams()
  const [read, setRead] = useState<{
    readonly session: object
    readonly result: CertificatePage | 'failed'
  } | null>(null)
  const [attempt, setAttempt] = useState(0)
  const page = read?.session === sessionIdentity ? read.result : null
  useEffect(() => {
    const controller = new AbortController()
    void loadPage(query, controller.signal).then(
      (result) => {
        if (!controller.signal.aborted)
          setRead({ session: sessionIdentity, result })
      },
      () => {
        if (!controller.signal.aborted)
          setRead({ session: sessionIdentity, result: 'failed' })
      },
    )
    return () => controller.abort()
  }, [query, sessionIdentity, attempt])

  function showPage(cursor: string | null) {
    const next = new URLSearchParams(params)
    if (cursor === null) next.delete('cursor')
    else next.set('cursor', cursor)
    setParams(next)
  }

  function filterByReference(field: 'issuer' | 'profile', value: string) {
    const next = new URLSearchParams(params)
    next.delete('cursor')
    next.set(field, value)
    setParams(next)
  }

  const thresholdDays = page === 'failed' ? undefined : page?.thresholdDays

  return (
    <ListPage
      title="Certificates"
      description="Reported certificates, soonest expiry first."
      toolbarActions={
        ['state', 'issuer', 'profile'].some((key) => params.has(key)) ? (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => setParams(new URLSearchParams())}
          >
            Clear filters
          </Button>
        ) : undefined
      }
      filters={
        <form
          className="fleet-certificate-filters"
          aria-label="Certificate filters"
          onSubmit={(event) => {
            event.preventDefault()
            const data = new FormData(event.currentTarget)
            const filters = new URLSearchParams()
            for (const key of ['state', 'issuer', 'profile']) {
              const value = data.get(key)
              if (typeof value === 'string' && value.trim())
                filters.set(key, value.trim())
            }
            setParams(filters)
          }}
        >
          <label>
            Expiry state
            <NativeSelect name="state" defaultValue={params.get('state') ?? ''}>
              <option value="">All states</option>
              {Object.entries(states).map(([value, state]) => (
                <option key={value} value={value}>
                  {state.label}
                </option>
              ))}
            </NativeSelect>
          </label>
          <label>
            Issuer
            <Input name="issuer" defaultValue={params.get('issuer') ?? ''} />
          </label>
          <label>
            Certificate profile
            <Input name="profile" defaultValue={params.get('profile') ?? ''} />
          </label>
          <Button variant="secondary" size="sm" type="submit">
            Apply filters
          </Button>
          {thresholdDays !== undefined || mayReadWarningSetting ? (
            <div className="fleet-certificate-warning">
              {thresholdDays === undefined ? null : (
                <span>Expiry warning: {thresholdDays} days.</span>
              )}
              {mayReadWarningSetting ? (
                <Link
                  to={settingHref(
                    'mdm.inventory.certificateExpiryThresholdDays',
                  )}
                >
                  Expiry warning setting
                </Link>
              ) : null}
            </div>
          ) : null}
        </form>
      }
    >
      {page === null ? (
        <p role="status">Loading certificates…</p>
      ) : page === 'failed' ? (
        <div>
          <p role="alert">Could not load certificates.</p>
          <Button
            variant="secondary"
            onClick={() => {
              setRead(null)
              setAttempt((current) => current + 1)
            }}
          >
            Retry certificates
          </Button>
        </div>
      ) : (
        <>
          <FleetCertificateTable
            items={page.items}
            filtered={['state', 'issuer', 'profile'].some((key) =>
              params.has(key),
            )}
            onFilter={filterByReference}
            mayOpenEnrolments={mayOpenEnrolments}
            mayOpenInventory={mayOpenInventory}
          />
          {params.has('cursor') ? (
            <Button variant="secondary" onClick={() => showPage(null)}>
              First page
            </Button>
          ) : null}
          {page.nextCursor === null ? null : (
            <Button
              variant="secondary"
              onClick={() => showPage(page.nextCursor)}
            >
              Next page
            </Button>
          )}
        </>
      )}
    </ListPage>
  )
}

export function FleetCertificateTable({
  items,
  filtered = false,
  mayOpenEnrolments = true,
  mayOpenInventory = true,
  onFilter,
}: {
  readonly items: readonly Row[]
  readonly filtered?: boolean
  readonly mayOpenEnrolments?: boolean
  readonly mayOpenInventory?: boolean
  readonly onFilter: (field: 'issuer' | 'profile', value: string) => void
}) {
  return (
    <Table
      caption="Fleet certificates"
      density="dense"
      rows={items}
      rowKey={(row) => `${row.enrolmentId}:${row.fingerprint}`}
      empty={
        filtered ? (
          'No matching certificates.'
        ) : (
          <>
            No device has reported a certificate yet. Check that a device has
            enrolled and reported its inventory.{' '}
            {mayOpenInventory ? (
              <Link to={consoleHref('fleet')}>Review devices</Link>
            ) : null}
          </>
        )
      }
      columns={[
        {
          key: 'enrolmentId',
          header: 'Enrolment',
          primary: true,
          render: (row) => {
            const name = mdmEnrolmentName(row)
            const logical = secondaryName(name, row)
            const label = (
              <>
                {name}
                {logical ? (
                  <>
                    <br />
                    <small>Logical name: {logical}</small>
                  </>
                ) : null}
              </>
            )
            return mayOpenEnrolments ? (
              <Link
                to={`/devices/enrolments/${encodeURIComponent(row.enrolmentId)}`}
                title={row.enrolmentId}
              >
                {label}
              </Link>
            ) : (
              label
            )
          },
        },
        {
          key: 'subjectCommonName',
          header: 'Subject',
          render: (row) => row.subjectCommonName || 'Common name unavailable',
        },
        {
          key: 'expiresAt',
          header: 'Expires',
          render: (row) => (
            <Timestamp value={{ kind: 'rfc3339', value: row.expiresAt }} />
          ),
        },
        {
          key: 'state',
          header: 'State',
          render: (row) => (
            <Badge tone={states[row.state].tone}>
              {states[row.state].label}
            </Badge>
          ),
        },
        {
          key: 'observedAt',
          header: 'Last reported',
          render: (row) => (
            <Timestamp value={{ kind: 'rfc3339', value: row.observedAt }} />
          ),
        },
        {
          key: 'fingerprint',
          header: 'Fingerprint',
          render: (row) => <CertificateReferences row={row} />,
        },
        {
          key: 'issuer',
          header: 'Issuer',
          render: ({ issuer, issuerCommonName }) => (
            <ReferenceFilter
              value={issuer}
              name={issuerCommonName || 'Common name unavailable'}
              onClick={(value) => onFilter('issuer', value)}
            />
          ),
        },
        {
          key: 'profile',
          header: 'Certificate profile',
          render: ({ profile }) => (
            <ReferenceFilter
              value={profile}
              onClick={(value) => onFilter('profile', value)}
            />
          ),
        },
      ]}
    />
  )
}
