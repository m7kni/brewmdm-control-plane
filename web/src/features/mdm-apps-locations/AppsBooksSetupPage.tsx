import { NativeSelect } from '@m7kni/ui'
import { useEffect, useState, type FormEvent } from 'react'
import { Link, useSearchParams, type NavigateOptions } from 'react-router'
import { createOwnerApiClient, OwnerApiError } from '../../admin-api'
import { useCapability } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  ErrorState,
  FactList,
  Field,
  FilterBar,
  ListPage,
  RefreshButton,
  Table,
  Timestamp,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { DocumentationLink } from '../../components/documentation-link'
import { accessLost } from '../../lib/use-live-page'
import { useConsoleQuery, type QueryState } from '../../lib/use-console-query'
import type { AppsCatalogueRead } from '../mdm-apps-catalogue/apps-catalogue-api'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import {
  inCatalogue,
  registrationFailure,
  tokenFileTooLarge,
  type AppsLocation,
  type AppsLocationPreview,
  type AppsLocationReceipt,
  type AppsLocationsAPI,
  type AppsLocationsRead,
  type AppsLocationState,
} from './apps-locations-api'
import { RenewLocationForm } from './RenewLocationForm'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'

const stateLabels: Readonly<Record<AppsLocationState, string>> = {
  registered: 'Registered',
  expired: 'Token expired',
  incomplete: 'Incomplete',
  quarantined: 'Withdrawn',
}
const stateTones = {
  registered: 'success',
  expired: 'danger',
  incomplete: 'warn',
  quarantined: 'danger',
} as const satisfies Record<AppsLocationState, string>
const stateDetails: Readonly<Record<AppsLocationState, string>> = {
  registered: 'The token is stored and the catalogue refreshes from Apple.',
  expired:
    'The stored token has expired. Renew it to resume catalogue refresh.',
  incomplete:
    'Apple may already hold this claim, but no token is active here. Finish with the same token, or a replacement if that one expired or was revoked.',
  quarantined:
    'The stored token was withdrawn from use, so the catalogue does not refresh.',
}

function locationName(location: AppsLocation): string {
  // The locations API uses the UID when no display name was recorded.
  const name = location.displayName.trim()
  return name && name !== location.libraryUid
    ? name
    : 'Unnamed Apps and Books location'
}

const catalogue = createOwnerApiClient().appsCatalogue

function CatalogueEvidence({
  state,
  unitId,
}: {
  readonly state?: QueryState<AppsCatalogueRead | null>
  readonly unitId: string
}) {
  if (state === undefined) return 'Unavailable for this account'
  if (state.status === 'loading') return 'Reading catalogue status…'
  if (
    state.status === 'error' ||
    (state.status === 'partial' && accessLost(state.failure))
  )
    return 'Catalogue status unavailable'
  const asset = state.data?.libraries.find(
    (library) => library.unitId === unitId,
  )?.asset
  if (!asset?.snapshot)
    return asset?.latestAttempt ? 'No successful read recorded' : 'Not recorded'
  return (
    <>
      <Timestamp
        value={{ kind: 'rfc3339', value: asset.snapshot.recordedAt }}
      />
      {state.status === 'partial' || asset.latestAttempt?.outcome !== 'recorded'
        ? ' (last known)'
        : ''}
    </>
  )
}

export function AppsLocationsTable({
  locations,
  canRegister,
  catalogueState,
  onInspect,
  onFinish,
  onRenew,
}: {
  readonly locations: readonly AppsLocation[]
  readonly canRegister: boolean
  readonly catalogueState?: QueryState<AppsCatalogueRead | null>
  readonly onInspect?: () => void
  readonly onFinish: (libraryUid: string) => void
  readonly onRenew: (location: AppsLocation) => void
}) {
  type LocationSort = 'displayName' | 'state'
  const [sort, setSort] = useState<TableSort<LocationSort>>({
    key: 'displayName',
    direction: 'ascending',
  })
  const visible = [...locations].sort((first, second) => {
    const order =
      sort.key === 'displayName'
        ? locationName(first).localeCompare(locationName(second))
        : stateLabels[first.state].localeCompare(stateLabels[second.state])
    return sort.direction === 'ascending' ? order : -order
  })
  return (
    <Table<AppsLocation, LocationSort>
      caption="Apps and Books locations"
      rowKey={(row) => row.unitId}
      rows={visible}
      empty="No locations match these filters."
      sort={sort}
      onSortChange={setSort}
      density="dense"
      stickyHeader
      layout="cards"
      columns={[
        {
          key: 'displayName',
          header: 'Location',
          sortKey: 'displayName',
          primary: true,
          render: (row) => (
            <div className="flex min-w-0 flex-col gap-1">
              <strong>{locationName(row)}</strong>
              <details
                onToggle={(event) => {
                  if (event.currentTarget.open) onInspect?.()
                }}
              >
                <summary>Connection details</summary>
                <FactList
                  items={[
                    {
                      label: 'Location reference',
                      value: <code>{row.libraryUid}</code>,
                    },
                    {
                      label: 'Affected service',
                      value: 'App and book catalogue and licences',
                    },
                    {
                      label: 'Last successful catalogue read',
                      value: (
                        <CatalogueEvidence
                          state={catalogueState}
                          unitId={row.unitId}
                        />
                      ),
                    },
                  ]}
                />
              </details>
              <span className="text-ink-soft">{stateDetails[row.state]}</span>
            </div>
          ),
        },
        {
          key: 'state',
          header: 'Status',
          sortKey: 'state',
          render: (row) => (
            <span data-location-state={row.state}>
              <Badge tone={stateTones[row.state]}>
                {stateLabels[row.state]}
              </Badge>
            </span>
          ),
        },
        {
          key: 'expiresAt',
          header: 'Token expiry',
          render: (row) =>
            row.expiresAt === null ? (
              <span className="text-ink-muted">None recorded</span>
            ) : (
              <Timestamp value={{ kind: 'rfc3339', value: row.expiresAt }} />
            ),
        },
        {
          key: 'unitId',
          header: 'Action',
          render: (row) =>
            inCatalogue(row) ? (
              <div className="flex flex-wrap items-center gap-2">
                {canRegister && row.state !== 'quarantined' ? (
                  <Button variant="secondary" onClick={() => onRenew(row)}>
                    Renew token
                  </Button>
                ) : null}
                <Link to="/library/apps">Open Apps catalogue</Link>
              </div>
            ) : canRegister ? (
              <Button
                variant="secondary"
                onClick={() => onFinish(row.libraryUid)}
              >
                Finish registration
              </Button>
            ) : (
              <span className="text-ink-muted">No action</span>
            ),
        },
      ]}
    />
  )
}

/** Mounted only while its drawer is open, so closing it drops the token. */
export function RegisterLocationForm({
  api,
  locations,
  initialLibrary,
  onRegistered,
  onFailed,
}: {
  readonly api: AppsLocationsAPI
  readonly locations: readonly AppsLocation[]
  readonly initialLibrary: string
  readonly onRegistered: (receipt: AppsLocationReceipt) => void
  readonly onFailed: () => void
}) {
  const [token, setToken] = useState('')
  const [preview, setPreview] = useState<AppsLocationPreview | null>(null)
  const [displayName, setDisplayName] = useState('')
  const [exclusive, setExclusive] = useState(false)
  const [replacement, setReplacement] = useState(false)
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState<string | ConsoleAPIError | null>('')
  useUnsavedChanges(token !== '')
  const known = locations.find(
    ({ libraryUid }) => libraryUid === (preview?.libraryUid ?? initialLibrary),
  )
  const incomplete = known?.state === 'incomplete'
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (busy || token === '' || (preview !== null && !exclusive)) return
    setBusy(true)
    setError('')
    try {
      if (preview === null) {
        const location = await api.preview(token)
        if (initialLibrary !== '' && location.libraryUid !== initialLibrary) {
          setError(
            'This content token is for a different location. Use the token for the location you selected.',
          )
          return
        }
        setPreview(location)
        setDisplayName(location.locationName)
        return
      }
      const receipt = await api.register({
        expectedLibraryUid: preview.libraryUid,
        displayName: displayName.trim(),
        contentToken: token,
        recoverIncomplete: incomplete && replacement,
      })
      setToken('')
      onRegistered(receipt)
    } catch (caught) {
      setError(toConsoleAPIError(caught))
      if (preview !== null) onFailed()
    } finally {
      setBusy(false)
    }
  }
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => void submit(event)}
    >
      {preview === null ? null : (
        <>
          <dl>
            <dt>Apple location</dt>
            <dd>{preview.locationName}</dd>
            <dt>Token expiry reported by Apple (local time)</dt>
            <dd>
              <time dateTime={preview.expiresAt}>
                {new Date(preview.expiresAt).toLocaleString(undefined, {
                  dateStyle: 'medium',
                  timeStyle: 'short',
                })}
              </time>
            </dd>
          </dl>
          <Field
            id="apps-location-display-name"
            label="Display name"
            hint="The name shown in BrewMDM. Leave it blank to use Apple's location name."
          >
            <input
              value={displayName}
              onChange={(event) => setDisplayName(event.currentTarget.value)}
              disabled={busy}
            />
          </Field>
        </>
      )}
      {known === undefined ? null : (
        <p role="status">
          {incomplete
            ? 'This location has an incomplete registration.'
            : 'This location is already registered. To replace its token, use Renew token on the location row.'}
        </p>
      )}
      {incomplete ? (
        <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
          <legend className="mb-1 text-sm font-medium text-ink">Token</legend>
          <label className="flex items-center gap-2">
            <input
              type="radio"
              name="apps-location-recovery"
              checked={!replacement}
              disabled={busy}
              onChange={() => setReplacement(false)}
            />
            The same token as before
          </label>
          <label className="flex items-center gap-2">
            <input
              type="radio"
              name="apps-location-recovery"
              checked={replacement}
              disabled={busy}
              onChange={() => setReplacement(true)}
            />
            A replacement token, because the first one expired or was revoked
          </label>
        </fieldset>
      ) : null}
      {preview === null ? (
        <>
          <Field
            id="apps-location-token-file"
            label="Content token file"
            hint="The content token downloaded from Apple Business Manager or Apple School Manager, or paste it below."
          >
            <input
              type="file"
              disabled={busy}
              onChange={(event) => {
                const file = event.currentTarget.files?.[0]
                if (file === undefined) return
                setToken('')
                if (tokenFileTooLarge(file.size)) {
                  setError('That file is larger than a content token can be.')
                  return
                }
                setError('')
                setBusy(true)
                void file
                  .text()
                  .then(
                    (value) => setToken(value.trim()),
                    () => setError('The token file could not be read.'),
                  )
                  .finally(() => setBusy(false))
              }}
            />
          </Field>
          <Field
            id="apps-location-token"
            label="Content token"
            hint="BrewMDM checks it with Apple before you confirm. It is sealed only when you register."
          >
            <input
              type="password"
              value={token}
              onChange={(event) => setToken(event.currentTarget.value.trim())}
              disabled={busy}
              required
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
        </>
      ) : (
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={exclusive}
            disabled={busy}
            required
            onChange={(event) => setExclusive(event.currentTarget.checked)}
          />
          Only this BrewMDM server uses this location. No other management
          service does.
        </label>
      )}
      <div className="flex gap-2">
        <Button
          type="submit"
          disabled={busy || token === '' || (preview !== null && !exclusive)}
        >
          {preview === null ? 'Check token with Apple' : 'Register location'}
        </Button>
        {preview === null ? null : (
          <Button
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={() => {
              setPreview(null)
              setToken('')
              setExclusive(false)
              setReplacement(false)
              setError('')
            }}
          >
            Change token
          </Button>
        )}
      </div>
      {error === '' ? null : (
        <ErrorState
          message={
            typeof error === 'string'
              ? error
              : registrationFailure(error, preview === null)
          }
          action={
            typeof error !== 'string' &&
            error?.cause.kind === 'http-status' &&
            (error.cause.status === 404 || error.cause.status === 405) ? (
              <DocumentationLink href={connectorGuideHrefs.appleMdmDeployment}>
                Apple MDM deployment instructions
              </DocumentationLink>
            ) : undefined
          }
        />
      )}
    </form>
  )
}

type Result = {
  readonly revision: number
  readonly value?: AppsLocationsRead | null
  readonly error?: unknown
}

/** Settings > Setup > Apps and Books: the recorded locations and registration. */
export function AppsBooksSetupPage({
  api,
}: {
  readonly api: AppsLocationsAPI
}) {
  // device.approve is reserved to the immutable Owner preset, the authority the
  // registration route requires; the server decides every request again.
  const canRegister = useCapability('device.approve')
  const [result, setResult] = useState<Result | null>(null)
  const [revision, setRevision] = useState(0)
  const [drawer, setDrawer] = useState<string | null>(null)
  const [renewal, setRenewal] = useState<{
    location: AppsLocation
    asOf?: string
  } | null>(null)
  const mayReadCatalogue = useCapability('fleet.read')
  const [inspecting, setInspecting] = useState(false)
  const catalogueQuery = useConsoleQuery<AppsCatalogueRead | null>({
    key: `apps-location-catalogue-${inspecting && mayReadCatalogue}`,
    load: () =>
      inspecting && mayReadCatalogue ? catalogue.read() : Promise.resolve(null),
    missing: 'Apps and Books catalogue observation',
  })
  const [receipt, setReceipt] = useState<
    (AppsLocationReceipt & { renewed: boolean }) | null
  >(null)
  const [params, setParams] = useSearchParams()
  const search = params.get('search') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(search)
  const status = params.get('status') ?? ''
  const locationStatus = Object.hasOwn(stateLabels, status) ? status : ''
  const setFilter = (key: string, value: string, options?: NavigateOptions) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        if (value === '') next.delete(key)
        else next.set(key, value)
        return next
      },
      { replace: true, preventScrollReset: true, ...options },
    )
  useEffect(() => {
    let current = true
    void api.read().then(
      (value) => {
        if (current) setResult({ revision, value })
      },
      (error: unknown) => {
        // A failed re-read keeps the last status, so an open form and its
        // failure stay on screen.
        if (!current) return
        if (accessLost(error)) setRenewal(null)
        setResult((last) => ({
          revision,
          value: accessLost(error) ? undefined : last?.value,
          error,
        }))
      },
    )
    return () => {
      current = false
    }
  }, [api, revision])
  const readPending = result?.revision !== revision
  const refresh = () => {
    if (!readPending)
      setRevision((current) => (current === revision ? current + 1 : current))
  }
  // A token write needs a new read even if an older snapshot is in flight.
  const readAfterWrite = () => setRevision((current) => current + 1)
  const open = (libraryUid: string) => {
    setReceipt(null)
    setRenewal(null)
    setDrawer(libraryUid)
  }
  const openRenewal = (location: AppsLocation) => {
    setReceipt(null)
    setDrawer(null)
    setRenewal({ location, asOf: result?.value?.asOf })
  }
  // Without previously recorded rows a failed refresh must not look empty.
  const lastRead = result?.value
  const read =
    result?.error !== undefined && (lastRead?.locations.length ?? 0) === 0
      ? undefined
      : lastRead
  let body
  if (result === null)
    body = <DataLoadingState label="Loading Apps and Books locations" />
  else if (read === undefined) {
    const owner = result.error instanceof OwnerApiError ? result.error : null
    body = (
      <DataErrorState
        subject="Apps and Books locations"
        statusCode={owner?.status ?? undefined}
        failure={
          owner?.failure ??
          (result.error instanceof ConsoleAPIError ? result.error : undefined)
        }
        unchanged="No conclusion about registration can be drawn from this failure."
        action={
          <Button
            disabled={readPending}
            onClick={() => {
              setResult(null)
              refresh()
            }}
          >
            Try again
          </Button>
        }
      />
    )
  } else if (read === null)
    body = (
      <DataEmptyState
        kind="no-data"
        subject="Apps and Books registration"
        description="This server does not offer Apps and Books registration. It needs Apple device management, which is set up when the server starts."
        action={
          <DocumentationLink href={connectorGuideHrefs.appleMdmDeployment}>
            Apple MDM deployment instructions
          </DocumentationLink>
        }
      />
    )
  else if (read.locations.length === 0)
    body = (
      <DataEmptyState
        kind="no-data"
        subject="Apps and Books location"
        description="No Apps and Books location is registered."
      />
    )
  else {
    const needle = search.trim().toLowerCase()
    body = (
      <>
        <AppsLocationsTable
          locations={read.locations.filter(
            (row) =>
              (locationStatus === '' || row.state === locationStatus) &&
              (row.displayName.toLowerCase().includes(needle) ||
                row.libraryUid.toLowerCase().includes(needle)),
          )}
          canRegister={canRegister}
          catalogueState={mayReadCatalogue ? catalogueQuery.state : undefined}
          onInspect={() => {
            if (inspecting && catalogueQuery.state.status === 'error')
              catalogueQuery.reload()
            else setInspecting(true)
          }}
          onFinish={open}
          onRenew={openRenewal}
        />
        <p>
          Location status read{' '}
          <Timestamp value={{ kind: 'rfc3339', value: read.asOf }} />
        </p>
      </>
    )
  }
  const receiptLocation = read?.locations.find(
    ({ libraryUid }) => libraryUid === receipt?.libraryUid,
  )
  return (
    <ListPage
      eyebrow="Settings"
      title="Apps and Books"
      description="Apps and Books locations this server manages, with each token's status."
      about={
        <p>
          Registering claims the location at Apple for this server alone. The
          token is sealed and cannot be read back.{' '}
          <DocumentationLink href={connectorGuideHrefs.appsAndBooks}>
            Apps and Books setup guide
          </DocumentationLink>
        </p>
      }
      filters={
        <FilterBar label="Apps and Books location controls">
          <Field id="apps-location-search" label="Search locations">
            <input
              type="search"
              value={searchDraft}
              onChange={(event) => {
                const next = event.currentTarget.value
                setFilter('search', next, writeSearch(next))
              }}
            />
          </Field>
          <Field id="apps-location-state" label="Location status">
            <NativeSelect
              value={locationStatus}
              onChange={(event) =>
                setFilter('status', event.currentTarget.value)
              }
            >
              <option value="">All statuses</option>
              {Object.entries(stateLabels).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </NativeSelect>
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <RefreshButton disabled={readPending} onClick={refresh} />
          {canRegister && read !== undefined && read !== null ? (
            <Button icon="plus" onClick={() => open('')}>
              Register a location
            </Button>
          ) : null}
        </>
      }
    >
      {receipt === null ? null : (
        <p role="status">
          <span title={receipt.libraryUid}>
            {receipt.renewed
              ? receiptLocation
                ? `Token renewed for ${locationName(receiptLocation)}.`
                : 'Location token renewed.'
              : receiptLocation
                ? `${locationName(receiptLocation)} is registered.`
                : 'Location registered.'}
          </span>{' '}
          {receipt.assetRefresh === 'recorded'
            ? 'Its catalogue was read from Apple.'
            : 'Catalogue refresh is pending. The server will try again.'}{' '}
          <Link to="/library/apps">Open Apps catalogue</Link>
        </p>
      )}
      {read !== undefined && result?.error !== undefined ? (
        <p role="alert">
          The latest status could not be read, so this is the last one known.{' '}
          <Button variant="secondary" disabled={readPending} onClick={refresh}>
            Try again
          </Button>
        </p>
      ) : null}
      {body}
      {drawer === null || lastRead === undefined || lastRead === null ? null : (
        <CreateDrawer
          open
          title="Register a location"
          onClose={() => setDrawer(null)}
          discardsOnClose
        >
          <RegisterLocationForm
            key={drawer}
            api={api}
            locations={lastRead.locations}
            initialLibrary={drawer}
            onRegistered={(value) => {
              setReceipt({ ...value, renewed: false })
              setDrawer(null)
              readAfterWrite()
            }}
            onFailed={readAfterWrite}
          />
        </CreateDrawer>
      )}
      {renewal === null || !canRegister ? null : (
        <CreateDrawer
          open
          title="Renew Apps and Books token"
          onClose={() => setRenewal(null)}
          discardsOnClose
        >
          <RenewLocationForm
            key={renewal.location.unitId}
            api={api}
            location={renewal.location}
            readAt={renewal.asOf}
            onRenewed={(value) => {
              setReceipt({ ...value, renewed: true })
              setRenewal(null)
              readAfterWrite()
            }}
            onFailed={readAfterWrite}
          />
        </CreateDrawer>
      )}
    </ListPage>
  )
}
