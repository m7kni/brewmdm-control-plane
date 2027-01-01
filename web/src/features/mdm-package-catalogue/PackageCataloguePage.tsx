import { localWarningMessages } from '../system/nodes-api'
import { NativeSelect } from '@m7kni/ui'
import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { CataloguePresentationSection } from './CataloguePresentationSection'
export { CataloguePresentationPreview } from './CataloguePresentationSection'
import {
  Link,
  useLocation,
  useNavigate,
  useSearchParams,
  type NavigateOptions,
} from 'react-router'
import { SoftwareSourceLinks } from '../packages/SoftwareSourceLinks'
import { OwnerApiError } from '../../admin-api'
import type { ConsoleCapability } from '../../auth-client'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  Field,
  FactList,
  FilterBar,
  IdentifierCopy,
  ListControls,
  ListPage,
  RefreshButton,
  Table,
  Timestamp,
  type TableSortDirection,
} from '../../components'
import { AccessMessage } from '../access/access-presentation'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { capabilityLabels } from '../../lib/capability-labels'
import { downloadBlob } from '../../lib/download'
import { CatalogueAssignmentsSection } from './CatalogueAssignmentsSection'
import {
  CatalogueScriptsSection,
  type ScriptLibrary,
} from './CatalogueScriptsSection'
import { MacRequestsSection } from './MacRequestsSection'
import { PackageIntakeDialog } from './PackageIntakeDialog'
import { ReleaseSourceSection } from './ReleaseSourceSection'
import { ReviewedTitleFacts } from './ReviewedTitleFacts'
import { CuratedImportPolicySection } from './CuratedImportPolicySection'
import {
  httpsURL,
  matchesCuratedTitle,
  deliveryRoutes,
  validPatcherLabel,
} from './package-catalogue-api'
import {
  deliveryRouteHelp,
  catalogueRefusal,
  deliveryRouteText,
} from './delivery-route-presentation'
import { SelfServiceOffersSection } from './SelfServiceOffersSection'
import type {
  Catalogue,
  CatalogueItem,
  CatalogueItemDetail,
  CatalogueRevision,
  CuratedTitle,
  DeliveryRoute,
  PackageCatalogueAPI,
  RefusalReason,
  ReleaseCheck,
  VersionField,
} from './package-catalogue-api'

// The managed signed package catalogue (issue 1132). Reads need fleet.read; adding
// items, uploading, approving and promoting need software.manage, and the rest
// of the catalogue's changes need operations.create. The
// server verifies every upload and is the only judge of a package.

export const refusalText: Record<RefusalReason, string> = {
  format:
    'it is not a readable flat installer package. Select the signed .pkg file itself',
  integrity:
    'its contents do not match its signed table of contents. Download a fresh copy from the publisher',
  signature:
    'its signature is missing or does not verify. Get a fresh signed copy from the publisher',
  trust: 'its signer is not a Developer ID Installer this server trusts',
  publisher: "it is not signed by this item's publisher team",
  identity:
    "its installer identifier is not this item's, or it holds more than one component package",
  target: "it does not carry this item's app bundle with a version",
  size: 'it is larger than this server accepts. Choose a smaller signed package',
  'declared-digest': 'the bytes received do not match the declared digest',
}

function CatalogueRenameAction({
  displayName,
  save,
}: {
  readonly displayName: string
  readonly save: (name: string) => Promise<void>
}) {
  const nameId = useId()
  const [draft, setDraft] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async () => {
    if (busy || draft === null) return
    setBusy(true)
    setError(null)
    try {
      await save(draft)
      setDraft(null)
    } catch (cause) {
      setError(mutationFailure(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <Button
        variant="secondary"
        onClick={() => {
          setError(null)
          setDraft(displayName)
        }}
      >
        Rename item
      </Button>
      <CreateDialog
        open={draft !== null}
        title="Rename catalogue item"
        submitLabel="Save name"
        submitDisabled={draft === '' || draft === displayName}
        busy={busy}
        error={error}
        onClose={() => setDraft(null)}
        onSubmit={() => void submit()}
      >
        <Field id={nameId} label="Name">
          <input
            value={draft ?? ''}
            disabled={busy}
            onChange={(event) => setDraft(event.target.value)}
          />
        </Field>
      </CreateDialog>
    </>
  )
}

function CatalogueDeliveryRouteAction({
  route,
  save,
}: {
  readonly route: DeliveryRoute
  readonly save: (route: DeliveryRoute) => Promise<void>
}) {
  const routeId = useId()
  const [draft, setDraft] = useState<DeliveryRoute | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async () => {
    if (busy || draft === null) return
    setBusy(true)
    setError(null)
    try {
      await save(draft)
      setDraft(null)
    } catch (cause) {
      setError(mutationFailure(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <Button
        variant="secondary"
        onClick={() => {
          setError(null)
          setDraft(route)
        }}
      >
        Change delivery route
      </Button>
      <CreateDialog
        open={draft !== null}
        title="Change delivery route"
        submitLabel="Save route"
        submitDisabled={draft === route}
        busy={busy}
        error={error}
        onClose={() => setDraft(null)}
        onSubmit={() => void submit()}
      >
        <Field id={routeId} label="Delivery route">
          <NativeSelect
            value={draft ?? route}
            disabled={busy}
            onChange={(event) =>
              setDraft(
                deliveryRoutes.find((value) => value === event.target.value) ??
                  route,
              )
            }
          >
            {deliveryRoutes.map((value) => (
              <option key={value} value={value}>
                {deliveryRouteText[value]}
              </option>
            ))}
          </NativeSelect>
        </Field>
        <p>{deliveryRouteHelp[draft ?? route]}</p>
        <p>
          Only this route acts on the item. Withdraw its assignments and
          self-service offers before you change it. Withdrawal uninstalls
          nothing.
        </p>
      </CreateDialog>
    </>
  )
}

function CataloguePatcherLabelAction({
  label,
  route,
  save,
}: {
  readonly label: string | null
  readonly route: DeliveryRoute
  readonly save: (label: string | null) => Promise<void>
}) {
  const labelId = useId()
  const [draft, setDraft] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const next = draft === '' ? null : draft
  const invalid =
    draft === null ||
    next === label ||
    (next !== null && (route !== 'patcher' || !validPatcherLabel(next)))
  const submit = async () => {
    if (busy || invalid) return
    setBusy(true)
    setError(null)
    try {
      await save(next)
      setDraft(null)
    } catch (cause) {
      if (cause instanceof OwnerApiError && cause.status === 409) {
        const refusal = cause.failure?.cause
        if (
          refusal?.kind === 'http-status' &&
          refusal.code === 'delivery-route-held'
        ) {
          setError(
            'This item has a reserved, active or stopping App Auto-Patch claim. Wait for withdrawal to finish before changing its label.',
          )
        } else {
          setError(
            catalogueRefusal(cause) ??
              'Another item uses this App Auto-Patch label or this item was retired. Refresh the catalogue and try again.',
          )
        }
      } else {
        setError(mutationFailure(cause))
      }
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <Button
        variant="secondary"
        onClick={() => {
          setError(null)
          setDraft(label ?? '')
        }}
      >
        Edit App Auto-Patch label
      </Button>
      <CreateDialog
        open={draft !== null}
        title="Edit App Auto-Patch label"
        description={
          route === 'patcher'
            ? 'Use the title label from the reviewed App Auto-Patch profile. Saving a label leaves device assignments unchanged. Leave it blank to clear the label.'
            : 'This delivery route allows clearing the existing label. Leave the field blank to clear it.'
        }
        submitLabel="Save label"
        submitDisabled={invalid}
        busy={busy}
        error={error}
        onClose={() => setDraft(null)}
        onSubmit={() => void submit()}
      >
        <Field id={labelId} label="App Auto-Patch label">
          <input
            value={draft ?? ''}
            disabled={busy}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => setDraft(event.target.value)}
          />
        </Field>
        {route === 'patcher' && (
          <p>
            Start with a lower-case letter or digit. Use lower-case letters,
            digits, dots, hyphens and underscores.
          </p>
        )}
      </CreateDialog>
    </>
  )
}

const noCuratedTitles: readonly CuratedTitle[] = []

export function mutationFailure(
  error: unknown,
  capability: ConsoleCapability = 'operations.create',
): string {
  const refusal = catalogueRefusal(error)
  if (refusal !== null) return refusal
  const status = error instanceof OwnerApiError ? error.status : null
  switch (status) {
    case 400:
      return 'The catalogue details were invalid. Check the item name, package and selected revision before submitting again. Nothing changed.'
    case 401:
      return 'Your session ended. Sign in again. Nothing changed.'
    case 403:
      return `This needs the ${capability} capability. Ask an Owner or Admin to check your permission to ${capabilityLabels[capability]}. Nothing changed.`
    case 404:
      return 'The catalogue entry is no longer available. Refresh the catalogue and select an existing item. Nothing changed.'
    case 413:
      return 'The upload is too large. Choose a smaller signed package or ask an administrator to check the upload limit. Nothing was stored.'
    case 409:
      return 'This conflicts with the catalogue: another item already manages that installer or app, the revision changed, or it is not approved. Refresh the catalogue and check the current item and revision before trying again. Nothing changed.'
    case 429:
      return 'The server is already importing as many vendor packages as it allows at once. Try again shortly. Nothing changed.'
    case 503: {
      const cause = error instanceof OwnerApiError ? error.failure?.cause : null
      if (
        cause?.kind === 'http-status' &&
        (cause.code === 'package-store-full' ||
          cause.code === 'package-store-unwritable')
      )
        return localWarningMessages[cause.code]
      return 'Package admission is not available on this server. Nothing changed.'
    }
    default:
      return 'The outcome is unknown. Refresh the catalogue to see the current state.'
  }
}

const versionFieldText: Record<VersionField, string> = {
  CFBundleShortVersionString: 'Short version (CFBundleShortVersionString)',
  CFBundleVersion: 'Build version (CFBundleVersion)',
}

/** The matching items in catalogue order, unless title sorting is requested. */
export function matchingCatalogueItems(
  items: readonly CatalogueItem[],
  search: string,
  direction?: TableSortDirection,
): readonly CatalogueItem[] {
  const needle = search.trim().toLocaleLowerCase()
  const kept =
    needle === ''
      ? items
      : items.filter((item) =>
          [
            item.displayName,
            item.installerIdentifier,
            item.publisherTeamId,
            item.targetBundleIdentifier,
          ].some((value) => value.toLocaleLowerCase().includes(needle)),
        )
  if (direction === undefined) return kept
  return [...kept].sort((left, right) => {
    const byTitle = left.displayName.localeCompare(right.displayName)
    return (
      (direction === 'ascending' ? byTitle : -byTitle) ||
      left.id.localeCompare(right.id)
    )
  })
}

function shortDigest(value: string) {
  return value.slice(0, 12)
}

type Load<T> =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'ready'; readonly value: T }

type ReleaseCheckResult = ReleaseCheck | 'checking' | 'unavailable'

export function PackageCataloguePage({
  api,
  scriptLibrary,
}: {
  readonly api: PackageCatalogueAPI
  readonly scriptLibrary?: ScriptLibrary
}) {
  const {
    hasCapability,
    administrativeAuthority,
    hasFleetCapability,
    sessionIdentity,
  } = useCapabilities()
  const canRead = hasCapability('fleet.read')
  const deviceGroupScoped = !hasFleetCapability('fleet.read')
  // Catalogue edits, new assignments, new offers and fleet reconciliation stay
  // fleet-wide. Scoped Operators keep per-Mac retries and offered installs.
  const canAssign = hasFleetCapability('operations.create')
  const canRetry = hasCapability('operations.create')
  // Fleet-wide software.manage adds, approves or promotes catalogue packages.
  const canManage = hasFleetCapability('software.manage')
  const formId = useId()
  const [catalogue, setCatalogue] = useState<Load<Catalogue>>({
    kind: 'loading',
  })
  const { pathname, hash } = useLocation()
  const navigate = useNavigate()
  // An item address opens a record independently of the filtered catalogue.
  const [parameters, setParameters] = useSearchParams()
  const selected = parameters.get('item')
  const search = parameters.get('search') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(search)
  const direction = parameters.get('direction')
  const sort =
    direction === 'asc' || direction === 'desc'
      ? {
          key: 'displayName' as const,
          direction:
            direction === 'asc'
              ? ('ascending' as const)
              : ('descending' as const),
        }
      : null
  const itemHref = (id: string | null) => {
    const target = new URLSearchParams(parameters)
    if (id === null) target.delete('item')
    else target.set('item', id)
    const search = target.toString()
    const fragment =
      id === null && hash.startsWith('#signed-package-') ? '' : hash
    return `${pathname}${search === '' ? '' : `?${search}`}${fragment}`
  }
  const setParameter = (
    key: string,
    value: string,
    options?: NavigateOptions,
  ) =>
    setParameters((current) => {
      const next = new URLSearchParams(current)
      if (value === '') next.delete(key)
      else next.set(key, value)
      return next
    }, options)
  const setSelected = (id: string) => void navigate(itemHref(id))
  const [refreshes, setRefreshes] = useState(0)
  const [createdItem, setCreatedItem] = useState<
    readonly [id: string, name: string] | null
  >(null)
  const releaseScope = useMemo(
    () =>
      canRead && canAssign && selected !== null
        ? { api, itemId: selected, sessionIdentity }
        : null,
    [api, selected, sessionIdentity, canRead, canAssign],
  )
  const [scopedCheck, setScopedCheck] = useState<{
    readonly scope: NonNullable<typeof releaseScope>
    readonly result: ReleaseCheckResult
  } | null>(null)
  // Clear before rendering under another scope, including a withdrawn grant.
  if (scopedCheck !== null && scopedCheck.scope !== releaseScope)
    setScopedCheck(null)
  const releaseCheck =
    scopedCheck !== null && scopedCheck.scope === releaseScope
      ? scopedCheck.result
      : null
  const currentReleaseScope = useRef<typeof releaseScope>(null)
  useLayoutEffect(() => {
    currentReleaseScope.current = releaseScope
    return () => {
      currentReleaseScope.current = null
    }
  }, [releaseScope])
  const acceptCatalogueFailure = useCallback(
    (scope: typeof releaseScope, error: unknown) => {
      // A 403 from staging or a catalogue refresh is decisive. Package
      // refusal (422) and unavailable admission (503) say nothing about access.
      if (!(error instanceof OwnerApiError) || error.status !== 403) return true
      if (currentReleaseScope.current !== scope) return false
      if (scope !== null)
        setScopedCheck((current) =>
          current?.scope === scope ? { scope, result: 'unavailable' } : current,
        )
      return true
    },
    [],
  )
  const acceptItemFailure = useCallback(
    (error: unknown) => acceptCatalogueFailure(releaseScope, error),
    [releaseScope, acceptCatalogueFailure],
  )
  const checkRelease = async () => {
    if (releaseScope === null || currentReleaseScope.current !== releaseScope)
      return
    const pending = { scope: releaseScope, result: 'checking' as const }
    setScopedCheck(pending)
    let result: ReleaseCheck | 'unavailable'
    try {
      result = await releaseScope.api.checkCuratedRelease(releaseScope.itemId)
    } catch {
      result = 'unavailable'
    }
    // A refusal may retire this attempt even before the scope changes.
    if (currentReleaseScope.current === releaseScope)
      setScopedCheck((current) =>
        current === pending ? { scope: releaseScope, result } : current,
      )
  }
  const active = useRef(true)
  const latestRead = useRef(0)
  const load = useCallback(async () => {
    if (!active.current) return
    const scope = currentReleaseScope.current
    if (scope !== null && scope.api !== api) return
    const read = ++latestRead.current
    try {
      const value = await api.read()
      if (read === latestRead.current) setCatalogue({ kind: 'ready', value })
    } catch (error) {
      if (acceptCatalogueFailure(scope, error) && read === latestRead.current)
        setCatalogue({ kind: 'failed' })
    }
  }, [api, acceptCatalogueFailure])
  useEffect(() => {
    active.current = true
    void Promise.resolve().then(() => load())
    return () => {
      active.current = false
      latestRead.current += 1
    }
  }, [load])
  if (!canRead) return null
  const shown =
    catalogue.kind === 'ready'
      ? matchingCatalogueItems(catalogue.value.items, search, sort?.direction)
      : []
  const available =
    catalogue.kind === 'ready' &&
    catalogue.value.admission.state === 'available'
  const canChange = canManage && available
  const curatedTitles =
    catalogue.kind === 'ready' ? catalogue.value.curatedTitles : noCuratedTitles
  const addDialog = ({
    open,
    close,
  }: {
    readonly open: boolean
    readonly close: () => void
  }) =>
    open && catalogue.kind === 'ready' ? (
      <PackageIntakeDialog
        api={api}
        titles={curatedTitles}
        teams={catalogue.value.admission.publisherTeams}
        close={close}
        failure={(error) => mutationFailure(error, 'software.manage')}
        refusal={refusalText}
        created={(item) => {
          close()
          setSelected(item.id)
          setCreatedItem([item.id, item.displayName])
          void load()
        }}
      />
    ) : null
  const refresh = () => {
    void load()
    setRefreshes((value) => value + 1)
  }
  if (selected !== null)
    return (
      <CatalogueItemPanel
        key={selected}
        api={api}
        itemId={selected}
        actions={
          <>
            <Link to={itemHref(null)}>Back to signed packages</Link>
            <RefreshButton onClick={refresh} />
          </>
        }
        search={search}
        catalogueRetry={
          catalogue.kind === 'failed' ? () => void load() : undefined
        }
        curatedTitles={curatedTitles}
        catalogueItems={catalogue.kind === 'ready' ? catalogue.value.items : []}
        catalogueItemsComplete={
          catalogue.kind === 'ready' && !catalogue.value.truncated
        }
        canChange={canChange}
        canManage={canManage}
        canManageScripts={hasFleetCapability(
          'software.manage',
          'scripts.manage',
          'scripts.run',
          'fleet.read',
        )}
        canReadScriptOutput={hasCapability('scripts.run')}
        scriptLibrary={scriptLibrary}
        canPresent={canAssign && available}
        canAssign={canAssign}
        canRetry={canRetry}
        scoped={deviceGroupScoped}
        canSetCuratedPolicy={canAssign && administrativeAuthority}
        notice={
          createdItem?.[0] === selected
            ? { text: `${createdItem[1]} is in the catalogue.`, failed: false }
            : null
        }
        refreshes={refreshes}
        releaseCheck={releaseCheck}
        sessionIdentity={sessionIdentity}
        onCheckRelease={checkRelease}
        acceptCatalogueFailure={acceptItemFailure}
        onChanged={() => void load()}
      />
    )
  return (
    <ListPage
      title="Signed packages"
      eyebrow="Software"
      description="Review signed Mac packages, self-service offers and delivery results for assigned Macs."
      about={
        <p>
          Each upload is verified on this server before it becomes a revision:
          its signature, its Developer ID Installer chain to a trusted root and
          publisher team, and every file digest inside it. Revisions never
          change. An approved revision becomes active on promotion. An Owner can
          allow automatic promotion on verified reviewed imports for an item.
        </p>
      }
      filters={
        <FilterBar
          label="Catalogue filters"
          activeFilters={
            search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search}`,
                    onRemove: () => setParameter('search', ''),
                  },
                ]
          }
        >
          <div className="min-w-0 md:whitespace-nowrap">
            <Field id={`${formId}-search`} label="Search catalogue items">
              <input
                type="search"
                value={searchDraft}
                onChange={(event) => {
                  const next = event.currentTarget.value
                  setParameter('search', next, {
                    replace: true,
                    ...writeSearch(next),
                  })
                }}
              />
            </Field>
          </div>
        </FilterBar>
      }
      toolbarActions={
        <ListControls>
          <RefreshButton onClick={refresh} />
        </ListControls>
      }
      create={
        canChange && catalogue.kind === 'ready'
          ? { label: 'Add a catalogue item', dialog: addDialog }
          : undefined
      }
    >
      {catalogue.kind === 'loading' ? (
        <DataLoadingState label="Loading the package catalogue" rows={3} />
      ) : catalogue.kind === 'failed' ? (
        <DataErrorState
          subject="package catalogue"
          unchanged="Nothing is shown until it loads."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Retry the package catalogue
            </Button>
          }
        />
      ) : (
        <>
          {catalogue.value.admission.state === 'unavailable' ? (
            <AccessMessage failed={false}>
              Package admission is not enabled on this server: it was started
              without package storage or a trust policy. The catalogue can be
              read, but nothing can be added.
            </AccessMessage>
          ) : null}
          {catalogue.value.items.length === 0 ? (
            <DataEmptyState
              kind="no-data"
              subject="catalogue items"
              description={
                deviceGroupScoped
                  ? 'No approved signed packages are assigned or offered to your permitted Macs.'
                  : 'Add an item to host its signed package.'
              }
            />
          ) : shown.length === 0 ? (
            <DataEmptyState
              kind="no-matches"
              subject="catalogue items"
              description="The catalogue holds other items. Clear the search to see them."
              clearFiltersAction={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setParameter('search', '')}
                >
                  Show every catalogue item
                </Button>
              }
            />
          ) : (
            <Table
              caption="Catalogue items"
              rows={shown.map((row) => ({ ...row, platform: 'macOS' }))}
              rowKey={(row) => row.id}
              sort={sort}
              onSortChange={(value) =>
                setParameter(
                  'direction',
                  value.direction === 'ascending' ? 'asc' : 'desc',
                )
              }
              rowHref={(row) => itemHref(row.id)}
              empty="No catalogue items."
              layout="cards"
              columns={[
                {
                  key: 'displayName',
                  header: 'Item',
                  sortKey: 'displayName',
                  primary: true,
                  render: (row: CatalogueItem) => row.displayName,
                },
                {
                  key: 'platform',
                  header: 'Platform',
                  render: (row) => row.platform,
                },
                {
                  key: 'deliveryRoute',
                  header: 'Delivery route',
                  render: (row: CatalogueItem) =>
                    deliveryRouteText[row.deliveryRoute],
                },
                {
                  key: 'activeRevision',
                  header: 'Active revision',
                  render: (row: CatalogueItem) =>
                    row.retiredAt !== null ? (
                      <Badge tone="neutral">Retired</Badge>
                    ) : row.activeRevision === null ? (
                      'None promoted'
                    ) : (
                      `Revision ${row.activeRevision.number}, version ${row.activeRevision.targetVersion}`
                    ),
                },
              ]}
            />
          )}
          {catalogue.value.truncated ? (
            <p>Only the first catalogue items are shown.</p>
          ) : null}
        </>
      )}
      <SoftwareSourceLinks source="mdm-package-catalogue" search={search} />
    </ListPage>
  )
}

function packageMacOSMinimum({
  minimumMacOS,
  minimumMacOSSource,
}: Pick<CatalogueRevision, 'minimumMacOS' | 'minimumMacOSSource'>) {
  return minimumMacOS !== null && minimumMacOSSource === 'signed-distribution'
    ? `${minimumMacOS} (signed Distribution)`
    : 'Unknown'
}

function CatalogueItemPanel({
  api,
  itemId,
  actions,
  search,
  catalogueRetry,
  curatedTitles,
  catalogueItems,
  catalogueItemsComplete,
  canChange,
  canManage,
  canManageScripts,
  canReadScriptOutput,
  scriptLibrary,
  canPresent,
  canAssign,
  canRetry,
  scoped,
  canSetCuratedPolicy,
  notice,
  refreshes,
  releaseCheck,
  sessionIdentity,
  onCheckRelease,
  acceptCatalogueFailure,
  onChanged,
}: {
  readonly api: PackageCatalogueAPI
  readonly itemId: string
  readonly actions: ReactNode
  readonly search: string
  readonly catalogueRetry?: (() => void) | undefined
  readonly curatedTitles: readonly CuratedTitle[]
  readonly catalogueItems: readonly CatalogueItem[]
  readonly catalogueItemsComplete: boolean
  /** May add, approve and promote, and the server can admit packages. */
  readonly canChange: boolean
  readonly canManage: boolean
  readonly canManageScripts: boolean
  readonly canReadScriptOutput: boolean
  readonly scriptLibrary?: ScriptLibrary
  readonly canPresent: boolean
  readonly canAssign: boolean
  readonly canRetry: boolean
  readonly scoped: boolean
  readonly canSetCuratedPolicy: boolean
  readonly notice: { readonly text: string; readonly failed: boolean } | null
  /** Rises each time the operator refreshes the page. */
  readonly refreshes: number
  readonly releaseCheck: ReleaseCheckResult | null
  readonly sessionIdentity: object
  readonly onCheckRelease: () => Promise<void>
  readonly acceptCatalogueFailure: (error: unknown) => boolean
  readonly onChanged: () => void
}) {
  const headingId = useId()
  const { hash } = useLocation()
  const fileId = useId()
  const sourceUrlId = useId()
  const sourceDigestId = useId()
  const [detail, setDetail] = useState<Load<CatalogueItemDetail>>({
    kind: 'loading',
  })
  const [file, setFile] = useState<File | null>(null)
  const [sourceUrl, setSourceUrl] = useState('')
  const [sourceDigest, setSourceDigest] = useState('')
  const [actionBusy, setActionBusy] = useState(false)
  const [message, setMessage] = useState(notice)
  const busy = actionBusy || releaseCheck === 'checking'
  const [promoting, setPromoting] = useState<CatalogueRevision | null>(null)
  const [retirement, setRetirement] = useState<{
    readonly api: PackageCatalogueAPI
    readonly sessionIdentity: object
    readonly revision: CatalogueRevision | null
  } | null>(null)
  if (
    retirement !== null &&
    (!canAssign ||
      retirement.api !== api ||
      retirement.sessionIdentity !== sessionIdentity)
  )
    setRetirement(null)
  const retirementInFlight = useRef(false)
  const [historyRefreshes, setHistoryRefreshes] = useState(0)
  const [releaseRefreshes, setReleaseRefreshes] = useState(0)
  const active = useRef(true)
  const latestRead = useRef(0)
  const load = useCallback(async () => {
    if (!active.current) return
    const read = ++latestRead.current
    try {
      const value = await api.readItem(itemId)
      if (read === latestRead.current) setDetail({ kind: 'ready', value })
    } catch (error) {
      if (acceptCatalogueFailure(error) && read === latestRead.current)
        setDetail({ kind: 'failed' })
    }
  }, [api, itemId, acceptCatalogueFailure])
  useEffect(() => {
    active.current = true
    void Promise.resolve().then(() => load())
    return () => {
      active.current = false
      latestRead.current += 1
    }
  }, [load, refreshes])
  useEffect(() => {
    if (detail.kind !== 'ready' || !hash.startsWith('#signed-package-')) return
    document.getElementById(hash.slice(1))?.scrollIntoView()
  }, [detail.kind, hash])
  const showOlder = async (before: number) => {
    if (busy) return
    const read = latestRead.current
    setActionBusy(true)
    try {
      const page = await api.readItem(itemId, before)
      if (read === latestRead.current)
        setDetail((current) =>
          current === detail &&
          current.kind === 'ready' &&
          current.value.nextRevisionsBefore === before
            ? {
                kind: 'ready',
                value: {
                  ...current.value,
                  revisions: [...current.value.revisions, ...page.revisions],
                  nextRevisionsBefore: page.nextRevisionsBefore,
                },
              }
            : current,
        )
    } catch {
      if (read === latestRead.current)
        setMessage({
          text: 'The older revisions could not be loaded. The revisions shown are unchanged.',
          failed: true,
        })
    } finally {
      setActionBusy(false)
    }
  }
  const act = async (work: () => Promise<string>) => {
    if (busy) return
    setActionBusy(true)
    try {
      setMessage({ text: await work(), failed: false })
    } catch (error) {
      setMessage({
        text: mutationFailure(error, 'software.manage'),
        failed: true,
      })
    } finally {
      setActionBusy(false)
      void load()
      onChanged()
    }
  }
  const uploadAndReport = async () => {
    if (busy || file === null) return
    setActionBusy(true)
    try {
      const outcome = await api.upload(itemId, file)
      if (outcome.kind === 'refused') {
        setMessage({
          text: `The server refused this package: ${refusalText[outcome.reason]}. Nothing was stored.`,
          failed: true,
        })
      } else if (outcome.kind === 'admitted') {
        setFile(null)
        setMessage({
          text:
            outcome.revision.retiredAt !== null
              ? `These bytes match retired revision ${outcome.revision.number}. It remains retired.`
              : `Revision ${outcome.revision.number} verified: version ${outcome.revision.targetVersion}, SHA-256 ${outcome.revision.packageSha256}. Approve it before it can be promoted.`,
          failed: false,
        })
      }
    } catch (error) {
      if (acceptCatalogueFailure(error))
        setMessage({
          text: mutationFailure(error, 'software.manage'),
          failed: true,
        })
    } finally {
      setActionBusy(false)
      void load()
      onChanged()
    }
  }
  // undefined means a one-off URL; null means the item's saved source.
  const importAndReport = async (curatedTitleId?: string | null) => {
    const url = sourceUrl.trim()
    const declared = sourceDigest.trim().toLowerCase()
    const curated = typeof curatedTitleId === 'string'
    const previousActive =
      detail.kind === 'ready' ? detail.value.item.activeRevision?.id : undefined
    if (busy || (curatedTitleId === undefined && !httpsURL(url))) return
    if (
      curatedTitleId === undefined &&
      declared !== '' &&
      !/^[0-9a-f]{64}$/.test(declared)
    ) {
      setMessage({
        text: 'The SHA-256 must be 64 hexadecimal characters. Nothing changed.',
        failed: true,
      })
      return
    }
    setActionBusy(true)
    try {
      const outcome =
        curatedTitleId === undefined
          ? await api.importFromURL(
              itemId,
              url,
              declared === '' ? undefined : declared,
            )
          : curatedTitleId === null
            ? await api.importSavedRelease(itemId)
            : await api.importCuratedRelease(itemId, curatedTitleId)
      if (outcome.kind === 'source-unavailable') {
        setMessage({
          text:
            curatedTitleId === undefined
              ? 'The vendor URL did not return a package over HTTPS from a public address. Nothing was stored.'
              : curatedTitleId === null
                ? 'No package could be staged from the saved release source. The active revision is unchanged.'
                : 'No package could be imported from the reviewed release source. The active revision is unchanged.',
          failed: true,
        })
      } else if (outcome.kind === 'refused') {
        const reason =
          curated && outcome.reason === 'target'
            ? "it does not carry this item's app bundle at the upstream version"
            : refusalText[outcome.reason]
        setMessage({
          text: `The server refused this package: ${reason}. Nothing was stored.`,
          failed: true,
        })
      } else {
        if (curatedTitleId === undefined) {
          setSourceUrl('')
          setSourceDigest('')
        }
        const { revision } = outcome
        const { number, targetVersion, packageSha256 } = revision
        const approval = revision.active
          ? `The revision is approved and is ${previousActive === revision.id ? 'already' : 'now'} active. Promotion does not confirm installation on any Mac.`
          : revision.approval === null
            ? 'Approve it before it can be promoted.'
            : 'This revision is approved but not active.'
        setMessage({
          text:
            revision.retiredAt !== null
              ? `These bytes match retired revision ${number}. It remains retired.`
              : `Revision ${number} verified: version ${targetVersion}, SHA-256 ${packageSha256}. ${approval} ` +
                (revision.sourceUrl === null
                  ? 'BrewMDM hosts the verified copy for delivery.'
                  : 'For delivery, Macs fetch the vendor URL and check this SHA-256.'),
          failed: false,
        })
      }
    } catch (error) {
      if (acceptCatalogueFailure(error))
        setMessage({
          text:
            curated && error instanceof OwnerApiError && error.status === 409
              ? 'The import did not advance. The release may not be strictly newer, or the item or its policy may have changed. Review the item before trying again.'
              : curated &&
                  error instanceof OwnerApiError &&
                  error.status === 403
                ? 'The import was not authorised. A reviewed import needs software.manage, with fresh confirmation in this session when it can advance the item.'
                : mutationFailure(error, 'software.manage'),
          failed: true,
        })
    } finally {
      setActionBusy(false)
      if (curatedTitleId !== undefined) setReleaseRefreshes((n) => n + 1)
      if (curated) setHistoryRefreshes((n) => n + 1)
      void load()
      onChanged()
    }
  }
  const download = async (revision: CatalogueRevision) => {
    try {
      const blob = await api.download(itemId, revision.id)
      downloadBlob(blob, `revision-${revision.number}.pkg`)
    } catch (error) {
      setMessage({ text: mutationFailure(error), failed: true })
    }
  }
  if (detail.kind === 'loading')
    return (
      <DetailPage title="Signed package" actions={actions}>
        <SoftwareSourceLinks source="mdm-package-catalogue" search={search} />
        <DataLoadingState label="Loading the catalogue item" rows={3} />
      </DetailPage>
    )
  if (detail.kind === 'failed')
    return (
      <DetailPage title="Signed package" actions={actions}>
        <DataErrorState
          subject="catalogue item"
          unchanged="Nothing is shown until it loads."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Retry the catalogue item
            </Button>
          }
        />
      </DetailPage>
    )
  const { item, revisions, promotions } = detail.value
  const itemRetired = item.retiredAt !== null
  const canAdmit = canChange && !itemRetired
  const retire = (revision: CatalogueRevision | null) =>
    setRetirement({ api, sessionIdentity, revision })
  const retireSelected = async () => {
    if (
      !canAssign ||
      itemRetired ||
      busy ||
      retirement === null ||
      retirementInFlight.current
    )
      return
    const { revision } = retirement
    if (
      revision !== null &&
      !revisions.some(
        (row) =>
          row.id === revision.id &&
          row.packageSha256 === revision.packageSha256 &&
          row.retiredAt === null,
      )
    )
      return
    retirementInFlight.current = true
    setActionBusy(true)
    try {
      if (revision === null) await api.retireItem(itemId)
      else await api.retireRevision(itemId, revision)
      setMessage({
        text:
          revision === null
            ? `${item.displayName} was retired.`
            : `Revision ${revision.number} of ${item.displayName} was retired.`,
        failed: false,
      })
    } catch (error) {
      setMessage({ text: mutationFailure(error), failed: true })
    } finally {
      // A missing or invalid response is not proof that nothing changed.
      // Read the server state rather than choosing a replacement revision.
      await load()
      onChanged()
      setHistoryRefreshes((previous) => previous + 1)
      retirementInFlight.current = false
      setActionBusy(false)
      setRetirement(null)
    }
  }
  const retirementRevision = retirement?.revision
  const reviewedTitle = curatedTitles.find((title) =>
    matchesCuratedTitle(item, title),
  )
  const curatedTitle = reviewedTitle?.releaseSource ? reviewedTitle : undefined
  const number = new Map(revisions.map((r) => [r.id, r.number]))
  const activeRevision = revisions.find(
    (revision) => revision.id === item.activeRevision?.id,
  )
  return (
    <DetailPage
      eyebrow="Signed packages"
      title={<span id={headingId}>{item.displayName}</span>}
      actions={actions}
      tabs={
        <nav
          className="flex flex-wrap gap-3"
          aria-label="Signed package record"
        >
          <a href="#signed-package-revisions">Revisions</a>
          {scoped ? null : (
            <a href="#signed-package-assignments">Assignments</a>
          )}
          <a href="#signed-package-results">Delivery results</a>
          {scoped ? null : (
            <a href="#signed-package-self-service">Self-service</a>
          )}
        </nav>
      }
      facts={
        <>
          <FactList
            label="Package status"
            items={[
              { label: 'Platform', value: 'macOS' },
              {
                label: 'Delivery route',
                value: deliveryRouteText[item.deliveryRoute],
              },
              ...(activeRevision === undefined
                ? []
                : [
                    {
                      label: 'Package source',
                      value:
                        activeRevision.sourceUrl === null
                          ? 'Hosted by BrewMDM'
                          : 'Vendor HTTPS URL',
                    },
                    {
                      label: 'Active package verified',
                      value: (
                        <Timestamp
                          value={{
                            kind: 'rfc3339',
                            value: activeRevision.verification.verifiedAt,
                          }}
                        />
                      ),
                    },
                  ]),
            ]}
          />
          <p>
            Active catalogue version:{' '}
            {item.activeRevision === null
              ? 'none promoted'
              : `${item.activeRevision.targetVersion} (revision ${item.activeRevision.number})`}
          </p>
        </>
      }
    >
      <section aria-labelledby={headingId}>
        {catalogueRetry ? (
          <p role="status">
            The catalogue list could not be refreshed. This record has its own
            read.{' '}
            <Button variant="secondary" onClick={catalogueRetry}>
              Retry the package catalogue
            </Button>
          </p>
        ) : null}
        {canAssign && (
          <CatalogueRenameAction
            displayName={item.displayName}
            save={async (name) => {
              await api.renameItem(itemId, name)
              await load()
              onChanged()
            }}
          />
        )}
        {canAssign && !itemRetired && (
          <CatalogueDeliveryRouteAction
            route={item.deliveryRoute}
            save={async (route) => {
              await api.setDeliveryRoute(itemId, route)
              await load()
              onChanged()
            }}
          />
        )}
        {canAssign && !itemRetired && (
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => retire(null)}
          >
            Retire item
          </Button>
        )}
        <details>
          <summary>Package identifiers</summary>
          <FactList
            label="Package identifiers"
            items={[
              {
                label: 'Catalogue item',
                value: (
                  <IdentifierCopy value={itemId} label="catalogue item ID" />
                ),
              },
              {
                label: 'Installer identifier',
                value: (
                  <IdentifierCopy
                    value={item.installerIdentifier}
                    label="installer identifier"
                  />
                ),
              },
              { label: 'Publisher team', value: item.publisherTeamId },
              {
                label: 'Inventory target',
                value: (
                  <>
                    {item.targetBundleIdentifier} (
                    {versionFieldText[item.targetVersionField]})
                  </>
                ),
              },
            ]}
          />
        </details>
        {item.retiredAt !== null && (
          <p>
            <Badge tone="neutral">Retired</Badge>{' '}
            <Timestamp value={{ kind: 'rfc3339', value: item.retiredAt }} />
          </p>
        )}
        <p>{deliveryRouteHelp[item.deliveryRoute]}</p>
        {(item.deliveryRoute === 'patcher' || item.patcherLabel !== null) && (
          <>
            <p>
              App Auto-Patch label:{' '}
              {item.patcherLabel === null ? (
                'None'
              ) : (
                <span className="ui-machine-value">{item.patcherLabel}</span>
              )}
            </p>
            {canAssign && !itemRetired && (
              <CataloguePatcherLabelAction
                label={item.patcherLabel}
                route={item.deliveryRoute}
                save={async (label) => {
                  await api.setPatcherLabel(itemId, label)
                  await load()
                  onChanged()
                }}
              />
            )}
          </>
        )}
        {item.activeRevision !== null && (
          <p>
            Active revision macOS minimum:{' '}
            {packageMacOSMinimum(item.activeRevision)}
          </p>
        )}
        <p>
          <a href="#signed-package-results">View delivery results</a> to compare
          the intended and observed versions per assigned Mac. An active
          revision or self-service offer is not evidence of installation.
        </p>
        {(item.activeRevision !== null || revisions.length > 0) && (
          <p>
            Unknown means no verified minimum was recorded. The package minimum
            does not guarantee compatibility. Assignments do not send the
            package to a Mac below it.
          </p>
        )}
        <h3 id="signed-package-revisions">Package revisions</h3>
        <Table
          caption={`Revisions of ${item.displayName}`}
          rows={revisions}
          rowKey={(row) => row.id}
          empty="No revisions yet. Upload a signed package."
          columns={[
            {
              key: 'number',
              header: 'Revision',
              render: (row: CatalogueRevision) => {
                const retiredAt = row.retiredAt ?? item.retiredAt
                return (
                  <>
                    {row.number}{' '}
                    {row.active ? <Badge tone="success">Active</Badge> : null}
                    {retiredAt !== null && (
                      <>
                        <Badge tone="neutral">Retired</Badge>{' '}
                        <Timestamp
                          value={{ kind: 'rfc3339', value: retiredAt }}
                        />
                      </>
                    )}
                  </>
                )
              },
            },
            {
              key: 'targetVersion',
              header: 'App version',
              render: (row: CatalogueRevision) =>
                `${row.targetVersion} (installer ${row.installerVersion})`,
            },
            {
              key: 'minimumMacOS',
              header: 'Package macOS minimum',
              render: packageMacOSMinimum,
            },
            {
              key: 'packageSha256',
              header: 'SHA-256',
              render: (row: CatalogueRevision) => (
                <span className="ui-machine-value" title={row.packageSha256}>
                  {shortDigest(row.packageSha256)}
                </span>
              ),
            },
            {
              key: 'packageSize',
              header: 'Size',
              render: (row: CatalogueRevision) => `${row.packageSize} bytes`,
            },
            {
              key: 'signer',
              header: 'Verified signer',
              render: (row: CatalogueRevision) => (
                <>
                  {row.signer.teamId}, verified{' '}
                  <Timestamp
                    value={{
                      kind: 'rfc3339',
                      value: row.verification.verifiedAt,
                    }}
                  />
                </>
              ),
            },
            {
              key: 'sourceUrl',
              header: 'Delivery',
              render: (row: CatalogueRevision) =>
                row.sourceUrl === null ? (
                  <Badge tone="neutral">Hosted by BrewMDM</Badge>
                ) : (
                  <>
                    From the vendor URL{' '}
                    <span className="ui-machine-value" title={row.sourceUrl}>
                      {row.sourceUrl}
                    </span>
                  </>
                ),
            },
            {
              key: 'approval',
              header: 'Approval',
              render: (row: CatalogueRevision) =>
                row.approval === null ? (
                  'Not approved'
                ) : (
                  <>
                    Approved{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.approval.at }}
                    />
                  </>
                ),
            },
            {
              key: 'id',
              header: 'Actions',
              render: (row: CatalogueRevision) => (
                <>
                  {!scoped && (
                    <Button
                      variant="secondary"
                      onClick={() => void download(row)}
                    >
                      Download revision {row.number}
                    </Button>
                  )}
                  {canAssign && !itemRetired && row.retiredAt === null && (
                    <Button
                      variant="secondary"
                      disabled={busy}
                      onClick={() => retire(row)}
                    >
                      Retire revision {row.number}
                    </Button>
                  )}
                  {canAdmit &&
                  row.retiredAt === null &&
                  row.approval === null ? (
                    <Button
                      variant="secondary"
                      disabled={busy}
                      onClick={() =>
                        void act(async () => {
                          await api.approve(itemId, row)
                          return `Revision ${row.number} approved. It is not active until you promote it.`
                        })
                      }
                    >
                      Approve revision {row.number}
                    </Button>
                  ) : null}
                  {canAdmit &&
                  row.retiredAt === null &&
                  row.approval !== null &&
                  !row.active ? (
                    <Button
                      variant="secondary"
                      disabled={busy}
                      onClick={() => setPromoting(row)}
                    >
                      Promote revision {row.number}
                    </Button>
                  ) : null}
                </>
              ),
            },
          ]}
        />
        {detail.value.nextRevisionsBefore !== null ? (
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => {
              if (detail.value.nextRevisionsBefore !== null)
                void showOlder(detail.value.nextRevisionsBefore)
            }}
          >
            Load more revisions
          </Button>
        ) : null}
        {message === null ? null : (
          <AccessMessage failed={message.failed}>{message.text}</AccessMessage>
        )}
        {canAdmit ? (
          <form
            aria-label="Upload a package revision"
            onSubmit={(event) => {
              event.preventDefault()
              void uploadAndReport()
            }}
          >
            <h3>Upload a package revision</h3>
            <Field
              id={fileId}
              label="Signed flat package (.pkg)"
              hint="The server verifies it before storing it. The same file again changes nothing."
            >
              <input
                type="file"
                accept=".pkg,application/octet-stream"
                onChange={(event) => setFile(event.target.files?.[0] ?? null)}
              />
            </Field>
            <Button type="submit" disabled={busy || file === null}>
              Upload and verify
            </Button>
          </form>
        ) : null}
        {canAdmit ? (
          <form
            aria-label="Import a package revision from the vendor"
            onSubmit={(event) => {
              event.preventDefault()
              void importAndReport()
            }}
          >
            <h3>Import from the vendor</h3>
            <Field
              id={sourceUrlId}
              label="Vendor package URL (HTTPS)"
              hint="Use a signed PKG or a ZIP containing exactly one signed PKG. ZIP imports always use hosted delivery for the inner package."
            >
              <input
                type="url"
                inputMode="url"
                value={sourceUrl}
                onChange={(event) => setSourceUrl(event.target.value)}
              />
            </Field>
            <Field
              id={sourceDigestId}
              label="Expected SHA-256 (optional)"
              hint="Enter the digest of the signed PKG, not its ZIP. A package with a different digest is refused."
            >
              <input
                value={sourceDigest}
                onChange={(event) => setSourceDigest(event.target.value)}
              />
            </Field>
            <Button
              variant="secondary"
              type="submit"
              disabled={busy || !httpsURL(sourceUrl.trim())}
            >
              Import and verify
            </Button>
          </form>
        ) : null}
        {reviewedTitle !== undefined ? (
          <section>
            <h3>
              {curatedTitle === undefined
                ? 'Reviewed intake'
                : 'Reviewed release source'}
            </h3>
            <ReviewedTitleFacts title={reviewedTitle} />
            {curatedTitle !== undefined && canAssign ? (
              <p role="status">
                {releaseCheck === null ? (
                  'Not checked in this view.'
                ) : releaseCheck === 'checking' ? (
                  'Checking upstream metadata…'
                ) : releaseCheck === 'unavailable' ? (
                  'Release check result unavailable. Try again.'
                ) : releaseCheck.status === 'unsupported' ? (
                  'No reviewed source matches this item.'
                ) : (
                  <>
                    {releaseCheck.status === 'observed'
                      ? `Upstream reports ${releaseCheck.version}. The package has not been verified by this check.`
                      : 'The reviewed source did not return a usable release.'}{' '}
                    Checked{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: releaseCheck.checkedAt }}
                    />
                    .
                  </>
                )}
              </p>
            ) : null}
            {curatedTitle !== undefined && canAssign ? (
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => {
                  if (!busy) void onCheckRelease()
                }}
              >
                Check upstream version
              </Button>
            ) : null}
          </section>
        ) : null}
        {!itemRetired && !scoped && (
          <CuratedImportPolicySection
            api={api}
            itemId={itemId}
            title={curatedTitle}
            hasBaseline={item.activeRevision !== null}
            canEdit={canSetCuratedPolicy}
            canImport={canAdmit}
            busy={busy}
            refreshToken={refreshes + releaseRefreshes}
            sessionIdentity={sessionIdentity}
            onImport={(titleId) => void importAndReport(titleId)}
            onRefresh={() => {
              void load()
              onChanged()
            }}
          />
        )}
        {!scoped && (
          <ReleaseSourceSection
            api={api}
            itemId={itemId}
            reviewed={curatedTitle !== undefined}
            canChange={canManage && !itemRetired}
            canStage={canAdmit}
            busy={busy}
            refreshToken={refreshes + releaseRefreshes}
            checkToken={releaseCheck}
            sessionIdentity={sessionIdentity}
            onStage={() => void importAndReport(null)}
            onSave={act}
            acceptFailure={acceptCatalogueFailure}
          />
        )}
        <CatalogueScriptsSection
          scripts={detail.value.scripts}
          route={item.deliveryRoute}
          canChange={canManageScripts && !itemRetired}
          failure={(cause) => mutationFailure(cause, 'scripts.manage')}
          library={scriptLibrary}
          save={async (choices) => {
            await api.setScripts(itemId, choices)
            setHistoryRefreshes((n) => n + 1)
            await load()
          }}
        />
        <h3>Promotion history</h3>
        {promotions.length === 0 ? (
          <p>No revision has been promoted.</p>
        ) : (
          <ul>
            {promotions.map((p) => (
              <li key={`${p.revisionId}-${p.promotedAt}`}>
                <Timestamp value={{ kind: 'rfc3339', value: p.promotedAt }} />:
                revision {number.get(p.revisionId) ?? p.revisionId} became
                active
                {p.previousRevisionId === null
                  ? ''
                  : `, replacing revision ${number.get(p.previousRevisionId) ?? p.previousRevisionId}`}
              </li>
            ))}
          </ul>
        )}
        <CatalogueAssignmentsSection
          api={api}
          itemId={itemId}
          itemName={item.displayName}
          targetBundleIdentifier={item.targetBundleIdentifier}
          curatedTitles={curatedTitles}
          revisions={revisions}
          catalogueItems={catalogueItems}
          catalogueItemsComplete={catalogueItemsComplete}
          canAssign={canAssign}
          canRetry={canRetry}
          scoped={scoped}
          canReadScriptOutput={canReadScriptOutput}
          itemRetired={itemRetired}
          waitingForPromotion={item.activeRevision === null}
          refreshes={refreshes + historyRefreshes}
        />
        {detail.value.scripts === undefined ? null : (
          <MacRequestsSection
            api={api}
            itemId={itemId}
            itemName={item.displayName}
            canReadScriptOutput={canReadScriptOutput}
          />
        )}
        <CataloguePresentationSection
          failure={mutationFailure}
          presentation={detail.value.presentation}
          canChange={canPresent}
          save={async (value) => {
            await api.setPresentation(itemId, value)
            await load()
          }}
        />
        {!scoped && (
          <SelfServiceOffersSection
            itemId={itemId}
            itemName={item.displayName}
            revisions={revisions}
            canOffer={canAssign}
            itemRetired={itemRetired}
            waitingForPromotion={item.activeRevision === null}
            refreshes={refreshes + historyRefreshes}
          />
        )}
        {retirement !== null && canAssign && !itemRetired && (
          <ConfirmWithBlastRadius
            open
            title={
              retirementRevision
                ? `Retire revision ${retirementRevision.number}?`
                : 'Retire item?'
            }
            actionLabel={retirementRevision ? 'Retire revision' : 'Retire item'}
            object={
              retirementRevision
                ? {
                    kind: 'Catalogue revision',
                    name: `${item.displayName} ${retirementRevision.targetVersion} (revision ${retirementRevision.number})`,
                  }
                : { kind: 'Catalogue item', name: item.displayName }
            }
            blastRadius={
              retirementRevision
                ? 'This revision only. Other eligible revisions stay available.'
                : 'This item and all revisions, including revisions fixed in assignments or offers.'
            }
            impact={{
              kind: 'irreversible',
              description:
                'Retirement stops new deliveries for this selection and cancels only pending deliveries. The catalogue history and original downloads are kept.',
              notUndone:
                'Deliveries already sent are not recalled and can still finish. Installed software is left alone.',
            }}
            busy={busy}
            confirmDisabled={
              retirementRevision != null &&
              !revisions.some(
                (row) =>
                  row.id === retirementRevision.id && row.retiredAt === null,
              )
            }
            onCancel={() => setRetirement(null)}
            onConfirm={() => void retireSelected()}
          >
            {retirementRevision &&
              item.activeRevision?.id === retirementRevision.id && (
                <p>
                  Assignments and offers following the promoted revision will
                  wait for an explicit promotion. No revision is substituted.
                </p>
              )}
          </ConfirmWithBlastRadius>
        )}
        {promoting === null || itemRetired ? null : (
          <ConfirmWithBlastRadius
            open
            title={`Promote revision ${promoting.number}?`}
            actionLabel="Promote"
            object={{
              kind: 'Catalogue revision',
              name: `${item.displayName} ${promoting.targetVersion} (revision ${promoting.number})`,
            }}
            blastRadius="Macs covered by assignments that follow the active revision or by self-service offers that follow the active revision."
            impact={{
              kind: 'fleet-change',
              description:
                'This makes the selected revision active for this item. Promotion does not queue delivery. Reconciliation separately evaluates assignment delivery without downgrading newer versions. Assignments and offers fixed to a revision do not change.',
            }}
            busy={busy}
            confirmDisabled={
              !revisions.some(
                (row) => row.id === promoting.id && row.retiredAt === null,
              )
            }
            onCancel={() => setPromoting(null)}
            onConfirm={() =>
              void act(async () => {
                await api.promote(itemId, promoting)
                return `Revision ${promoting.number} is now the active revision.`
              }).then(() => setPromoting(null))
            }
          />
        )}
      </section>
    </DetailPage>
  )
}
