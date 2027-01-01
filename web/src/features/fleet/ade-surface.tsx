import {
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useState,
} from 'react'
import { Link, useLocation, useParams, useSearchParams } from 'react-router'
import {
  Button as DisclosureButton,
  NativeSelect,
  NativeSelectOption,
} from '@m7kni/ui'
import { createOwnerApiClient, OwnerApiError } from '../../admin-api'
import { CapabilityContext } from '../../auth/CapabilityContext'
import { ConsoleAPIError } from '../../lib/console-api-error'
import type { ReactNode } from 'react'
import { useConsoleQuery } from '../../lib/use-console-query'
import { consoleHref } from '../../lib/console-links'
import {
  adeTokenRenewalRunbookHref,
  connectorGuideHrefs,
} from '../../lib/runbook-links'
import {
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  EmptyState,
  FactList,
  Field,
  FilterBar,
  ListPage,
  Panel,
  QueryBoundary,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { DocumentationLink } from '../../components/documentation-link'
import type { ADEProfilesAPI } from '../ade-profiles/ade-profiles-api'
import { ADETokenOnboarding } from './ade-token-onboarding'
import { ADEAssignmentDrawer } from './ade-device-assignment'
import { DeviceRecordFrame } from '../device-record/DeviceRecordFrame'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  createDeviceRecordModel,
  type DeviceRecordFact,
} from '../device-record/device-record-model'
import type { DeviceRecordTabId } from '../device-record/device-record-tabs'
import { DeviceAppInstallsPanel } from '../mdm-apps-catalogue/DeviceAppInstalls'
import {
  ApplicationInventorySources,
  InstalledApplications,
} from '../mdm-enrolments/installed-applications'
import type {
  ADEAPI,
  ADEDetail,
  ADEDevice,
  ADEFilteredPage,
  ADEFilters,
  ADEMinimumOSRefusal,
  ADEMinimumOSRefusals,
  ADEPage,
} from './ade-api'
import { adePlatform } from './all-devices-model'
import { AddToWaveDialog } from '../migration-waves/AddToWaveDialog'
import { DeviceManagedAppRequests } from '../requests/DeviceManagedAppRequests'
import { DeviceBetaPolicy, type BetaPolicyAPI } from './device-beta-policy'
import { AppleBusinessDeviceLookup } from './apple-business-activity-action'
import './ade-filters.css'

function Time({ value }: { readonly value: string | null }) {
  return value === null ? (
    <>Not observed</>
  ) : (
    <Timestamp value={{ kind: 'rfc3339', value }} />
  )
}
function ADESyncNote({ page }: { readonly page: ADEPage }) {
  return (
    <>
      <p>
        Snapshot as of <Time value={page.asOf} />. Local sync:{' '}
        {page.sync.status}.
      </p>
      <p>
        Sync started: <Time value={page.sync.startedAt} /> · Completed:{' '}
        <Time value={page.sync.completedAt} />. Local observation recency is not
        real-time Apple truth or credential usability.
      </p>
    </>
  )
}
export function ADEObservation({ page }: { readonly page: ADEPage }) {
  return (
    <>
      <ADESyncNote page={page} />
      {page.status === 'no-token' ? (
        <DataEmptyState
          kind="no-data"
          subject="ADE token registered"
          description="No ADE credential is registered in this snapshot. This says nothing about historical enrolments."
          action={
            <DocumentationLink href={connectorGuideHrefs.adeSetup}>
              ADE token setup instructions
            </DocumentationLink>
          }
        />
      ) : page.devices.length === 0 ? (
        <DataEmptyState
          kind="no-data"
          subject="ADE records"
          description="No ADE records were returned in this local snapshot."
        />
      ) : (
        page.devices.map((device) => (
          <ADERecord key={device.id} device={device} />
        ))
      )}
    </>
  )
}
type ADESortKey = 'serial' | 'model' | 'assignedDate'
type ADEDeviceRow = ADEDevice & { readonly select: boolean }

function adeSortValue(device: ADEDevice, key: ADESortKey): string {
  if (key === 'serial') return device.serial
  if (key === 'model') return device.model ?? ''
  return device.assignedDate ?? ''
}

const assignmentLabels = {
  assigned: 'Assigned',
  'no-longer-assigned': 'No longer assigned',
  unknown: 'Unknown',
} as const

const enrolmentStateLabels = {
  unknown: 'ADE enrolment unknown',
  pending: 'Pending',
  active: 'Active',
  history: 'History',
  conflict: 'Conflict',
  stale: 'Stale',
  unproven: 'Unproven',
} as const

const emptyFilters = {
  serial: '',
  assignment: '',
  profile: '',
  enrolment: '',
  model: '',
}

type ADEListReturn = {
  readonly cursor: string | undefined
  readonly filters: ADEFilters
  readonly selectedIds: readonly string[]
}

function isADEFilters(value: unknown): value is ADEFilters {
  return (
    value !== null &&
    typeof value === 'object' &&
    Object.keys(emptyFilters).every(
      (key) => typeof Reflect.get(value, key) === 'string',
    )
  )
}

function adeListReturn(state: unknown): ADEListReturn | undefined {
  if (!state || typeof state !== 'object' || !('adeListReturn' in state)) return
  const context = state.adeListReturn
  if (
    !context ||
    typeof context !== 'object' ||
    !('cursor' in context) ||
    (context.cursor !== undefined && typeof context.cursor !== 'string') ||
    !('filters' in context) ||
    !isADEFilters(context.filters) ||
    !('selectedIds' in context) ||
    !Array.isArray(context.selectedIds) ||
    !context.selectedIds.every((id: unknown) => typeof id === 'string')
  )
    return
  return {
    cursor: context.cursor,
    filters: context.filters,
    selectedIds: context.selectedIds,
  }
}

type FilterOption = { value: string; label: string }
function distinctOptions(values: readonly string[]): FilterOption[] {
  return [...new Set(values)]
    .sort((a, b) => a.localeCompare(b))
    .map((value) => ({ value, label: value }))
}

function DeviceFilter({
  label,
  all,
  value,
  options,
  onChange,
}: {
  readonly label: string
  readonly all: string
  readonly value: string
  readonly options: readonly FilterOption[]
  readonly onChange: (value: string) => void
}) {
  return (
    <Field
      id={`ade-filter-${label.toLowerCase().replaceAll(' ', '-')}`}
      label={label}
    >
      <NativeSelect
        value={value}
        onChange={(event) => onChange(event.currentTarget.value)}
      >
        <NativeSelectOption value="">{all}</NativeSelectOption>
        {value && !options.some((entry) => entry.value === value) ? (
          <NativeSelectOption value={value}>
            {value} (not on this page)
          </NativeSelectOption>
        ) : null}
        {options.map((entry) => (
          <NativeSelectOption key={entry.value} value={entry.value}>
            {entry.label}
          </NativeSelectOption>
        ))}
      </NativeSelect>
    </Field>
  )
}

function observedProfile(device: ADEDevice) {
  if (device.profileStatus === 'empty' || device.profileStatus === 'removed')
    return null
  return device.profileUuid || null
}

function ADEFilterControls({
  page,
  draft,
  filters,
  onDraft,
  onApply,
}: {
  readonly page: ADEFilteredPage | null
  readonly draft: ADEFilters
  readonly filters: ADEFilters
  readonly onDraft: (filters: ADEFilters) => void
  readonly onApply: (filters: ADEFilters) => void
}) {
  const additionalId = useId()
  const [additional, setAdditional] = useState(false)
  const update = (key: keyof ADEFilters, value: string) =>
    onDraft({ ...draft, [key]: value })
  const rows = page?.devices ?? []
  const profileNames = new Map<string, string>()
  for (const device of rows) {
    const uuid = observedProfile(device)
    if (uuid !== null && (!profileNames.has(uuid) || device.profileName))
      profileNames.set(uuid, device.profileName ?? 'Name unavailable')
  }
  const models = distinctOptions(rows.flatMap((device) => device.model ?? []))
  const count = page?.fleetNoProfileCount
  const assignmentOptions = Object.entries(assignmentLabels).map(
    ([value, label]) => ({ value, label }),
  )
  const enrolmentOptions = [
    { value: 'enrolled', label: 'Enrolled' },
    { value: 'awaiting', label: 'Awaiting enrolment' },
  ]
  const active = [
    ['Serial number', filters.serial.trim()],
    [
      'Assignment state',
      assignmentOptions.find(({ value }) => value === filters.assignment)
        ?.label ?? filters.assignment,
    ],
    [
      'ADE enrolment',
      enrolmentOptions.find(({ value }) => value === filters.enrolment)
        ?.label ?? filters.enrolment,
    ],
    [
      'Profile',
      filters.profile === 'none'
        ? 'No profile'
        : filters.profile.replace(/^profile:/u, ''),
    ],
    ['Model', filters.model],
  ].filter(([, value]) => value !== '')
  return (
    <form
      className="ade-filters"
      onSubmit={(event) => {
        event.preventDefault()
        setAdditional(false)
        onApply(draft)
      }}
    >
      <FilterBar label="Automated device filters">
        <Field id="ade-filter-serial" label="Search by serial number">
          <input
            type="search"
            value={draft.serial}
            onChange={(event) => update('serial', event.currentTarget.value)}
          />
        </Field>
        <DisclosureButton
          type="button"
          variant="outline"
          className="ade-filters__toggle"
          aria-expanded={additional}
          aria-controls={additionalId}
          onClick={() => setAdditional((open) => !open)}
        >
          Additional filters
        </DisclosureButton>
        <div
          id={additionalId}
          className="ade-filters__additional"
          data-expanded={additional}
        >
          <DeviceFilter
            label="Assignment state"
            all="All assignment states"
            value={draft.assignment}
            options={assignmentOptions}
            onChange={(value) => update('assignment', value)}
          />
          <DeviceFilter
            label="ADE enrolment"
            all="All enrolment states"
            value={draft.enrolment}
            options={enrolmentOptions}
            onChange={(value) => update('enrolment', value)}
          />
          <Field
            id="ade-filter-profile"
            label="Profile UUID"
            hint="Exact match"
          >
            <input
              list="ade-profile-suggestions"
              disabled={draft.profile === 'none'}
              value={
                draft.profile.startsWith('profile:')
                  ? draft.profile.slice('profile:'.length)
                  : ''
              }
              onChange={(event) =>
                update(
                  'profile',
                  event.currentTarget.value
                    ? `profile:${event.currentTarget.value}`
                    : '',
                )
              }
            />
          </Field>
          <datalist id="ade-profile-suggestions">
            {[...profileNames].map(([uuid, name]) => (
              <option key={uuid} value={uuid} label={name} />
            ))}
          </datalist>
          <Field id="ade-filter-model" label="Model" hint="Exact match">
            <input
              list="ade-model-suggestions"
              value={draft.model}
              onChange={(event) => update('model', event.currentTarget.value)}
            />
          </Field>
          <datalist id="ade-model-suggestions">
            {models.map(({ value }) => (
              <option key={value} value={value} />
            ))}
          </datalist>
        </div>
        <label>
          <input
            type="checkbox"
            checked={draft.profile === 'none'}
            onChange={(event) =>
              update('profile', event.currentTarget.checked ? 'none' : '')
            }
          />{' '}
          {count == null ? 'No profile' : `No profile (${count})`}
        </label>
        <Button type="submit" variant="secondary">
          Apply filters
        </Button>
        <Button
          type="button"
          variant="secondary"
          onClick={() => {
            onDraft(emptyFilters)
            setAdditional(false)
            onApply(emptyFilters)
          }}
        >
          Clear filters
        </Button>
      </FilterBar>
      {active.length === 0 ? null : (
        <ul className="ade-filters__applied" aria-label="Applied ADE filters">
          {active.map(([label, value]) => (
            <li key={label}>
              {label}: {value}
            </li>
          ))}
        </ul>
      )}
    </form>
  )
}

function ADEDevicesTable({
  page,
  canSelect,
  listReturn,
  onSelect,
}: {
  readonly page: ADEPage
  readonly canSelect: boolean
  readonly listReturn: ADEListReturn
  readonly onSelect: (id: string, checked: boolean) => void
}) {
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const selectedDevice = page.devices.find((device) => device.id === selectedId)
  const [sort, setSort] = useState<TableSort<ADESortKey>>({
    key: 'serial',
    direction: 'ascending',
  })
  const rows = useMemo(
    () =>
      [...page.devices].sort((left, right) => {
        const compared = adeSortValue(left, sort.key).localeCompare(
          adeSortValue(right, sort.key),
        )
        return sort.direction === 'ascending' ? compared : -compared
      }),
    [page.devices, sort],
  )
  const selectionColumn: TableColumn<ADEDeviceRow, ADESortKey> = {
    key: 'select',
    header: 'Select',
    hideable: false,
    render: (d) =>
      d.assignmentState === 'assigned' ? (
        <input
          type="checkbox"
          aria-label={`Select ${d.serial}`}
          checked={d.select}
          onChange={(event) => onSelect(d.id, event.currentTarget.checked)}
        />
      ) : null,
  }
  const columns: readonly TableColumn<ADEDeviceRow, ADESortKey>[] = [
    ...(canSelect ? [selectionColumn] : []),
    {
      key: 'serial',
      header: 'Serial',
      sortKey: 'serial',
      primary: true,
      render: (d) => (
        <Link
          to={`/devices/automated/${encodeURIComponent(d.id)}`}
          state={{ adeListReturn: listReturn }}
        >
          {d.serial}
        </Link>
      ),
    },
    {
      key: 'model',
      header: 'Model',
      sortKey: 'model',
      render: (d) => d.model ?? 'Not observed',
    },
    {
      key: 'assignmentState',
      header: 'Assignment',
      render: (d) => assignmentLabels[d.assignmentState],
    },
    {
      key: 'enrollment',
      header: 'ADE enrolment',
      render: (d) => enrolmentText(d),
    },
    {
      key: 'lastRefusal',
      header: 'Last ADE refusal',
      render: (d) =>
        d.lastRefusal ? <Refusal value={d.lastRefusal} /> : 'None recorded',
    },
    { key: 'profileStatus', header: 'Profile', render: (d) => profileText(d) },
    {
      key: 'assignedDate',
      header: 'Assigned at',
      sortKey: 'assignedDate',
      render: (d) => <Time value={d.assignedDate} />,
    },
    {
      key: 'migrationDeadline',
      header: 'Migration deadline',
      render: (d) =>
        d.migrationDeadline === null ? (
          'None reported'
        ) : (
          <MigrationDeadline value={d.migrationDeadline} />
        ),
    },
    {
      key: 'lastSyncOp',
      header: 'Last sync operation',
      render: (d) => lastSyncOperation(d),
    },
    {
      key: 'id',
      header: 'Details',
      render: (d) => (
        <Button variant="secondary" onClick={() => setSelectedId(d.id)}>
          View<span className="sr-only"> enrolment details for {d.serial}</span>
        </Button>
      ),
    },
  ]
  return (
    <>
      <Table
        caption="ADE device records"
        columns={columns}
        rows={rows.map((device) => ({
          ...device,
          select: listReturn.selectedIds.includes(device.id),
        }))}
        rowKey={(d) => d.id}
        sort={sort}
        onSortChange={setSort}
        layout="cards"
        empty="No ADE records match the filters."
      />
      {selectedDevice ? (
        <CreateDrawer
          open
          title={`Enrolment details for ${selectedDevice.serial}`}
          onClose={() => setSelectedId(null)}
        >
          <p>ADE enrolment: {enrolmentText(selectedDevice)}</p>
          <ADEEnrolmentSections device={selectedDevice} />
        </CreateDrawer>
      ) : null}
    </>
  )
}
function MigrationDeadline({ value }: { readonly value: string }) {
  return <Timestamp preserveWireTime value={{ kind: 'rfc3339', value }} />
}
function profileText(d: ADEDevice) {
  const profile = observedProfile(d)
  return (
    <>
      {d.profileStatus ?? 'Not observed'} ·{' '}
      {profile === null ? (
        'No active profile observed'
      ) : (
        <span title={profile}>
          {d.profileName ?? 'Profile name unavailable'}
        </span>
      )}
      {d.assignedByDefault ? ' · Default assignment accepted' : ''}
    </>
  )
}
function lastSyncOperation(d: ADEDevice) {
  return (
    <>
      {d.lastSyncOp?.type ?? 'Not observed'}{' '}
      {d.lastSyncOp ? <Time value={d.lastSyncOp.date} /> : null}
    </>
  )
}
function Refusal({
  value,
}: {
  readonly value: NonNullable<ADEDevice['lastRefusal']>
}) {
  const stages = {
    enroll: 'Enrolment',
    scep: 'SCEP',
    authenticate: 'Authenticate',
    activate: 'Activation',
  }
  return (
    <>
      {stages[value.stage]} · {value.cause} · <Time value={value.refusedAt} />
    </>
  )
}
function enrolmentText(d: ADEDevice) {
  return enrolmentStateLabels[d.enrollment.state]
}
function ADERecord({ device: d }: { readonly device: ADEDevice }) {
  return (
    <Panel>
      <h2>
        <Link to={`/devices/automated/${encodeURIComponent(d.id)}`}>
          {d.serial}
        </Link>
      </h2>
      <dl>
        <dt>Model</dt>
        <dd>{d.model ?? 'Not observed'}</dd>
        <dt>Assignment</dt>
        <dd>{assignmentLabels[d.assignmentState]}</dd>
        <dt>Profile</dt>
        <dd>{profileText(d)}</dd>
        {d.signIn ? (
          <>
            <dt>Setup Assistant sign-in</dt>
            <dd>
              {[
                d.signIn.state,
                d.signIn.reason,
                d.signIn.user,
                d.signIn.signedInAt ?? d.signIn.startedAt,
              ]
                .filter(Boolean)
                .join(' · ')}
            </dd>
          </>
        ) : null}
        <dt>Assigned at</dt>
        <dd>
          <Time value={d.assignedDate} />
        </dd>
        {d.migrationDeadline !== null ? (
          <>
            <dt>Migration deadline</dt>
            <dd>
              <MigrationDeadline value={d.migrationDeadline} />
            </dd>
          </>
        ) : null}
        <dt>Last sync operation</dt>
        <dd>{lastSyncOperation(d)}</dd>
        <dt>ADE enrolment</dt>
        <dd>{enrolmentText(d)}</dd>
      </dl>
      <ADEEnrolmentSections device={d} />
    </Panel>
  )
}
// The enrolment sections shared by the list record and the device record
// Overview, so the two never disagree about what is active or pending.
function ADEEnrolmentSections({
  device: d,
  blockClassName,
}: {
  readonly device: ADEDevice
  /** Set where each block stands alone and needs its own panel. */
  readonly blockClassName?: string
}) {
  const [params] = useSearchParams()
  const context = { returnTo: params.get('returnTo') ?? '' }
  const e = d.enrollment
  return (
    <>
      {d.lastRefusal ? (
        <>
          <p>
            Last ADE refusal: <Refusal value={d.lastRefusal} />
          </p>
          {d.lastRefusal.cause === 'bridge-expired' ? (
            <p>
              BrewMDM treated the enrolment reservation as expired. Check the
              current enrolment state for newer activity.
            </p>
          ) : null}
          {d.lastRefusal.cause === 'assignment-platform-mismatch' ? (
            <p>
              BrewMDM could not match the assigned profile to the device
              platform. Check that the selected ADE profile is for this
              platform.
            </p>
          ) : null}
        </>
      ) : null}
      {e.active ? (
        <section className={blockClassName} aria-label="Active ADE enrolment">
          <h3>Active ADE enrolment</h3>
          <Link
            to={deviceRecordHref(
              'enrolment',
              e.active.enrolmentId,
              undefined,
              context,
            )}
          >
            View active enrolment
          </Link>
          <p>
            Activated: <Time value={e.active.activatedAt} />
          </p>
          <p>
            Agent correlation: {e.active.agent.status}. Signed-claim issuance
            lineage, not hardware verification.
          </p>
          {e.active.agent.deviceId ? (
            <Link
              to={deviceRecordHref(
                'agent',
                e.active.agent.deviceId,
                undefined,
                context,
              )}
            >
              View correlated device
            </Link>
          ) : null}
        </section>
      ) : null}
      {e.pending ? (
        <section className={blockClassName} aria-label="Enrolment pending">
          <h3>
            {!e.active && d.assignmentState === 'assigned'
              ? 'Assigned · enrolment pending'
              : 'Enrolment pending'}
          </h3>
          {!e.active ? (
            <p>
              No completed ADE enrolment for this pending attempt. Other MDM
              enrolment is not assessed here.
            </p>
          ) : (
            <p>
              A same-origin pending attempt coexists with the active ADE
              enrolment.
            </p>
          )}
          <p>
            {e.pending.state} · Reserved: <Time value={e.pending.reservedAt} />{' '}
            · Deadline: <Time value={e.pending.deadline} />
          </p>
        </section>
      ) : null}
      {e.state === 'conflict' ? (
        <p>Conflicting origins; no active or pending enrolment is selected.</p>
      ) : null}
      {e.state === 'stale' || e.state === 'unproven' ? (
        <p>Current ADE enrolment attribution is not proven by this snapshot.</p>
      ) : null}
      {e.history.length ? (
        <section
          className={blockClassName}
          aria-label="Historical ADE enrolments"
        >
          <h3>History — not current active attribution</h3>
          <ul>
            {e.history.map((h, index) => (
              <li key={index}>
                {h.state} · <Time value={h.at} /> ·{' '}
                {h.enrolmentId ?? 'No enrolment identifier'}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </>
  )
}

type Result<T> = {
  key: string
  load: () => Promise<T>
  value?: T
  error?: unknown
}
// The read state shared by every ADE surface: the page once it has loaded,
// otherwise the loading or retryable error state to show in its place.
function useADERead<T extends ADEPage>(
  requestKey: string,
  load: () => Promise<T>,
): { readonly page: T | null; readonly fallback: ReactNode } {
  const [result, setResult] = useState<Result<T> | null>(null)
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    let current = true
    void load().then(
      (value) => {
        if (current) setResult({ key: requestKey, load, value })
      },
      (error) => {
        if (current) setResult({ key: requestKey, load, error })
      },
    )
    return () => {
      current = false
    }
  }, [requestKey, load, revision])
  const ready =
    result?.key === requestKey && result.load === load ? result : null
  if (!ready)
    return {
      page: null,
      fallback: <DataLoadingState label="Loading ADE observations" />,
    }
  if (ready.error || !ready.value) {
    const owner = ready.error instanceof OwnerApiError ? ready.error : null
    const failure =
      owner?.failure ??
      (ready.error instanceof ConsoleAPIError ? ready.error : undefined)
    return {
      page: null,
      fallback: (
        <DataErrorState
          subject="ADE observations"
          statusCode={owner?.status ?? undefined}
          failure={failure}
          unchanged="No enrolment or assignment conclusion can be drawn from this failure."
          action={
            <Button
              onClick={() => {
                setResult(null)
                setRevision((v) => v + 1)
              }}
            >
              Try again
            </Button>
          }
        />
      ),
    }
  }
  return { page: ready.value, fallback: null }
}
function ADERead({
  requestKey,
  load,
}: {
  readonly requestKey: string
  readonly load: () => Promise<ADEPage>
}) {
  const { page, fallback } = useADERead(requestKey, load)
  return page ? <ADEObservation page={page} /> : fallback
}
// The Automated body of Enrolment. Each record opens its
// pre-enrolment state. Token setup does not require an existing record.
export function ADEDevicesBody({
  api,
  profiles,
  eyebrow,
  canManageAppleBusiness = false,
}: {
  readonly api: ADEAPI
  readonly profiles?: ADEProfilesAPI
  readonly eyebrow?: ReactNode
  readonly canManageAppleBusiness?: boolean
}) {
  const [params, setParams] = useSearchParams()
  const { state: entryState, key: entryKey } = useLocation()
  const cursor = params.get('cursor') ?? undefined
  const [returnContext] = useState(() => {
    const context = adeListReturn(entryState)
    return context && context.cursor === cursor
      ? { ...context, entryKey }
      : undefined
  })
  const { adeListReturn: _return, ...pagingState } = entryState ?? {}
  const [filters, setFilters] = useState(returnContext?.filters ?? emptyFilters)
  const [draft, setDraft] = useState(filters)
  const load = useCallback(
    () => api.filteredList(cursor, filters),
    [api, cursor, filters],
  )
  const [revision, setRevision] = useState(0)
  const [sync, setSync] = useState<
    'running' | 'complete' | 'failed' | 'cooldown' | null
  >(null)
  const manualSync = api.manualSync
  const session = useContext(CapabilityContext)
  const [refusedSession, setRefusedSession] = useState<object | null>(null)
  const manageRefused =
    refusedSession !== null && refusedSession === session?.sessionIdentity
  // This capability is Owner-reserved. The routes still check the live session.
  const canManage = session?.hasCapability('mdm.ade.manage') === true
  const canAssign = canManage && !manageRefused && profiles !== undefined
  const canPlanMoves = session?.hasCapability('device-groups.manage') === true
  const canSelect = canAssign || canPlanMoves
  const { page, fallback } = useADERead(
    `list:${cursor ?? ''}:${revision}`,
    load,
  )
  // Selection belongs to the loaded page, not to the toolbar or the lookup.
  const [selection, setSelection] = useState<{
    page: ADEFilteredPage | null
    ids: readonly string[]
    action: 'assign' | 'add-to-wave' | null
  } | null>(() =>
    returnContext?.selectedIds.length
      ? { page: null, ids: returnContext.selectedIds, action: null }
      : null,
  )
  const selectablePage = canSelect && page?.status === 'observed' ? page : null
  // A return carries candidate IDs, not a previous snapshot or its authority.
  // Bind them once to eligible rows in the fresh response for this entry.
  if (
    selection?.page === null &&
    (page || entryKey !== returnContext?.entryKey)
  ) {
    setSelection(
      selectablePage && entryKey === returnContext?.entryKey
        ? {
            page: selectablePage,
            ids: selectablePage.devices
              .filter(
                (device) =>
                  device.assignmentState === 'assigned' &&
                  selection.ids.includes(device.id),
              )
              .map((device) => device.id),
            action: null,
          }
        : null,
    )
  }
  const currentSelection =
    selectablePage && selectablePage === selection?.page ? selection : null
  const selected = currentSelection?.ids ?? []
  const selectedDevices =
    selectablePage?.devices.filter(
      (device) =>
        device.assignmentState === 'assigned' && selected.includes(device.id),
    ) ?? []
  const act = (action: 'assign' | 'add-to-wave') =>
    setSelection({ page: selectablePage, ids: selected, action })
  const refresh = () => {
    setSelection(null)
    setRevision((value) => value + 1)
  }
  const resetCursor = () => {
    if (cursor !== undefined)
      setParams({}, { replace: true, state: pagingState })
  }
  const apply = (next: ADEFilters) => {
    setFilters(next)
    resetCursor()
    refresh()
  }
  async function syncDevices() {
    if (!canManage || !manualSync || sync === 'running') return
    setSync('running')
    try {
      await manualSync()
      resetCursor()
      refresh()
      setSync('complete')
    } catch (error) {
      const failure = error instanceof OwnerApiError ? error.failure : error
      const cooldown =
        failure instanceof ConsoleAPIError &&
        failure.cause.kind === 'http-status' &&
        failure.cause.status === 429 &&
        failure.cause.code === 'rate-limited'
      // A failed attempt can make the last completed snapshot stale even
      // though its timestamps did not change. Re-read the server verdict.
      if (!cooldown) refresh()
      setSync(cooldown ? 'cooldown' : 'failed')
    }
  }
  const hasAssignableDevices = selectablePage?.devices.some(
    (device) => device.assignmentState === 'assigned',
  )
  return (
    <ListPage
      eyebrow={eyebrow}
      title="Automated"
      actions={
        hasAssignableDevices ? (
          <>
            {canPlanMoves ? (
              <Button
                variant="secondary"
                size="sm"
                disabled={selectedDevices.length === 0}
                onClick={() => act('add-to-wave')}
              >
                Add to migration wave
              </Button>
            ) : null}
            <span role="status">
              {selectedDevices.length} selected on this page
            </span>
          </>
        ) : null
      }
      description="Devices from the last local ADE sync."
      about={
        <>
          <p>Each record opens the pre-enrolment state of its device.</p>
          {page?.fleetNoProfileCount == null ? null : (
            <p>
              No profile count covers all local ADE records for this server.
            </p>
          )}
          <p>
            Choose Manage ADE token to connect a service or renew its token.
            Host import remains available for operators.
          </p>
        </>
      }
      filters={
        page?.status === 'no-token' ? undefined : (
          <ADEFilterControls
            page={page}
            draft={draft}
            filters={filters}
            onDraft={setDraft}
            onApply={apply}
          />
        )
      }
      toolbarActions={
        <>
          <a
            href={adeTokenRenewalRunbookHref}
            target="_blank"
            rel="noopener noreferrer"
          >
            ADE token renewal runbook
          </a>
          <Button variant="secondary" href={consoleHref('ade-profiles')}>
            Automated enrolment profiles
          </Button>
          {page?.status === 'observed' && canManage && manualSync ? (
            <Button
              variant="secondary"
              disabled={sync === 'running'}
              onClick={() => void syncDevices()}
            >
              {sync === 'running' ? 'Syncing ADE devices…' : 'Sync ADE devices'}
            </Button>
          ) : null}
          {hasAssignableDevices && canAssign ? (
            <Button
              variant="secondary"
              disabled={selectedDevices.length === 0}
              onClick={() => act('assign')}
            >
              Assign profile
            </Button>
          ) : null}
          {canManageAppleBusiness ? <AppleBusinessDeviceLookup /> : null}
        </>
      }
    >
      {manageRefused ? (
        <p role="alert">
          Your session was refused permission to assign profiles. Nothing was
          recorded by the refused request.
        </p>
      ) : null}
      {!page ? (
        fallback
      ) : page.status === 'no-token' ||
        (page.devices.length === 0 && !Object.values(filters).some(Boolean)) ? (
        <ADEObservation page={page} />
      ) : (
        <>
          {page.sync.status !== 'current' ? <ADESyncNote page={page} /> : null}
          <ADEDevicesTable
            key={`${cursor ?? ''}:${canSelect}`}
            page={page}
            canSelect={canSelect}
            listReturn={{ cursor, filters, selectedIds: selected }}
            onSelect={(id, checked) => {
              if (!selectablePage) return
              setSelection({
                page: selectablePage,
                ids: checked
                  ? [...selected, id]
                  : selected.filter((entry) => entry !== id),
                action: null,
              })
            }}
          />
        </>
      )}
      {page?.status === 'observed' &&
      page.sync.status === 'current' &&
      (page.devices.length > 0 || Object.values(filters).some(Boolean)) ? (
        <ADESyncNote page={page} />
      ) : null}
      {canManage && api.onboarding ? (
        <ADETokenOnboarding
          api={api.onboarding}
          onChanged={refresh}
          sync={page?.sync}
        />
      ) : null}
      {page && (cursor !== undefined || page.nextCursor !== null) ? (
        <div className="flex flex-wrap gap-3">
          {cursor !== undefined ? (
            <Link to="?" state={pagingState}>
              First ADE records
            </Link>
          ) : null}
          {page.nextCursor !== null ? (
            <Link
              to={`?cursor=${encodeURIComponent(page.nextCursor)}`}
              state={pagingState}
            >
              Next ADE records
            </Link>
          ) : null}
        </div>
      ) : null}
      {sync === 'complete' ? (
        <p role="status">ADE device sync completed.</p>
      ) : null}
      {sync === 'cooldown' ? (
        <p role="alert">
          A manual sync was requested recently. Wait before trying again.
        </p>
      ) : null}
      {sync === 'failed' ? (
        <p role="alert">
          ADE device sync could not be confirmed. Check the latest sync before
          trying again.
        </p>
      ) : null}
      {currentSelection?.action === 'add-to-wave' ? (
        <AddToWaveDialog
          serialNumbers={selectedDevices.map((device) => device.serial)}
          onClose={(added) =>
            setSelection(added ? null : { ...currentSelection, action: null })
          }
        />
      ) : null}
      {currentSelection?.action === 'assign' && profiles ? (
        <ADEAssignmentDrawer
          api={profiles}
          devices={selectedDevices}
          onRefused={() => {
            setRefusedSession(session?.sessionIdentity ?? null)
            setSelection(null)
          }}
          onClose={(recorded) => {
            if (recorded) refresh()
            else setSelection({ ...currentSelection, action: null })
          }}
        />
      ) : null}
      <ADEMinimumOSRefusalsPanel api={api} />
    </ListPage>
  )
}
const refusalLabels: Record<ADEMinimumOSRefusal['reason'], string> = {
  'os-version-unavailable': 'macOS version unavailable',
  'update-not-supported': 'Setup Assistant update not supported',
  'update-device-id-unavailable': 'Update eligibility could not be checked',
  'catalogue-unavailable': 'macOS update catalogue unavailable',
  'no-eligible-release': 'No eligible macOS update',
  'software-update-required': 'Software update required',
}
const refusalColumns: readonly TableColumn<ADEMinimumOSRefusal>[] = [
  {
    key: 'reason',
    header: 'Reason',
    primary: true,
    render: (row) => refusalLabels[row.reason],
  },
  {
    key: 'receivedAt',
    header: 'Received at',
    render: (row) => <Time value={row.receivedAt} />,
  },
  {
    key: 'minimumOS',
    header: 'Required macOS',
    render: (row) => row.minimumOS,
  },
  {
    key: 'observedOS',
    header: 'Observed macOS',
    render: (row) => row.observedOS ?? 'Not available',
  },
  {
    key: 'targetOS',
    header: 'Target macOS',
    render: (row) => row.targetOS ?? 'Not selected',
  },
]

type RefusalRead =
  | { status: 'ready'; value: ADEMinimumOSRefusals }
  | { status: 'denied' | 'unavailable' }

function ADEMinimumOSRefusalsPanel({ api }: { readonly api: ADEAPI }) {
  const [read, setRead] = useState<{ api: ADEAPI; result: RefusalRead } | null>(
    null,
  )
  // A replacement transport starts loading immediately; never show the other
  // transport's result while the effect initiates the new read.
  const result = read?.api === api ? read.result : null
  useEffect(() => {
    let current = true
    void api.minimumOSRefusals().then(
      (value) => {
        if (current) setRead({ api, result: { status: 'ready', value } })
      },
      (error: unknown) => {
        if (!current) return
        const denied =
          error instanceof OwnerApiError &&
          (error.status === 401 || error.status === 403)
        setRead({ api, result: { status: denied ? 'denied' : 'unavailable' } })
      },
    )
    return () => {
      current = false
    }
  }, [api])

  return (
    <section aria-labelledby="ade-minimum-os-refusals-heading">
      <Panel as="div">
        <h3 id="ade-minimum-os-refusals-heading">
          Refused below the minimum macOS
        </h3>
        {result === null ? (
          <DataLoadingState label="Loading minimum macOS refusals" />
        ) : result.status === 'ready' ? (
          <>
            <p>Current minimum macOS: {result.value.configuredMinimumOS}</p>
            {result.value.refusals.length ? (
              <>
                <p>
                  Only the latest retained refusal for each reason is shown.
                </p>
                <Table
                  caption="Retained minimum macOS refusals"
                  columns={refusalColumns}
                  rows={result.value.refusals}
                  rowKey={(row) => row.reason}
                  layout="cards"
                />
              </>
            ) : (
              <p>No minimum macOS refusals in the retention window.</p>
            )}
          </>
        ) : result.status === 'denied' ? (
          <p>You do not have access to minimum macOS refusals.</p>
        ) : (
          <p>Minimum macOS refusals could not be loaded.</p>
        )}
      </Panel>
    </section>
  )
}

const blockPanel = 'ui-panel ui-panel--default justify-items-start'

function ADEDepartureObservations({ device }: { readonly device: ADEDevice }) {
  // The ADE read matches history to its persisted bridge event. The ledger
  // requires signed-checkout for checked-out, but an event before activation
  // can lack an actual enrolment ID and cannot be attributed to one.
  const checkOuts = device.enrollment.history.filter(
    (event) => event.state === 'checked-out' && event.enrolmentId !== null,
  )
  return (
    <section className={blockPanel} aria-label="Departure observations">
      <h3>Departure observations</h3>
      <FactList
        items={[
          {
            label: 'Signed CheckOut (ADE bridge history)',
            value:
              checkOuts.length === 0 ? (
                'No signed CheckOut attributed to an enrolment in this snapshot.'
              ) : (
                <ul>
                  {checkOuts.map((event, index) => (
                    <li key={index}>
                      Enrolment {event.enrolmentId} · <Time value={event.at} />
                    </li>
                  ))}
                </ul>
              ),
          },
          {
            label: 'Assignment observation (local ADE sync)',
            value: `${assignmentLabels[device.assignmentState]}. This describes the ADE record, not an individual enrolment.`,
          },
          {
            label: 'Apple Business migration status',
            value: 'Unknown - not available in this ADE read.',
          },
        ]}
      />
    </section>
  )
}

const ownerApi = createOwnerApiClient()

function ADEEnrolmentSoftware({
  enrolmentId,
}: {
  readonly enrolmentId: string
}) {
  const { state, reload } = useConsoleQuery({
    key: `ade-enrolment-software:${enrolmentId}`,
    // The enrolment read enforces access and validates the response ID. Do not
    // follow the pending attempt, agent correlation or a serial-number match.
    load: () => ownerApi.getMDMEnrolment(enrolmentId),
  })
  return (
    <QueryBoundary
      state={state}
      subject="enrolment software"
      capability="fleet.read"
      unchanged="No current enrolment software can be shown from this read."
      onRetry={reload}
      empty={{
        when: ({ enrolment }) => enrolment.state !== 'active',
        view: (
          <EmptyState
            title="Software unavailable"
            description="The linked enrolment is no longer confirmed as active in MDM."
          />
        ),
      }}
    >
      {({ enrolment, installedApplications, personallyOwned }) => (
        <>
          <ApplicationInventorySources
            enrolment={enrolment}
            personallyOwned={personallyOwned}
          />
          {enrolment.platform === 'macos' && !personallyOwned ? (
            <DeviceManagedAppRequests
              key={`self-service-${enrolmentId}`}
              mac={{ enrolmentId }}
            />
          ) : null}
          {installedApplications === null ? (
            <EmptyState
              title="Installed applications unavailable"
              description="MDM installed application inventory is not available for this enrolment."
            />
          ) : (
            <InstalledApplications
              applications={installedApplications}
              personallyOwned={personallyOwned}
              enrolmentId={enrolmentId}
            />
          )}
          {!personallyOwned && (
            <DeviceAppInstallsPanel
              enrolmentId={enrolmentId}
              api={ownerApi.appsCatalogue}
            />
          )}
        </>
      )}
    </QueryBoundary>
  )
}

// Keep the ADE record's own frame and Overview even when Software can show
// evidence from its exact active MDM enrolment.
export function ADEDeviceRecord({
  page,
  device: d,
  betaApi,
}: {
  readonly page: ADEPage
  readonly device: ADEDevice
  readonly betaApi?: BetaPolicyAPI
}) {
  const [params] = useSearchParams()
  const active = d.enrollment.active
  const facts: DeviceRecordFact[] = [
    {
      id: 'assignment',
      label: 'ADE record assignment',
      value: assignmentLabels[d.assignmentState],
      priority: 1,
    },
    {
      id: 'enrolment',
      label: 'ADE enrolment',
      value: enrolmentText(d),
      priority: 2,
    },
    {
      id: 'assigned',
      label: 'Assigned at',
      value: <Time value={d.assignedDate} />,
      priority: 3,
    },
    ...(d.migrationDeadline === null
      ? []
      : [
          {
            id: 'migration-deadline',
            label: 'Migration deadline',
            value: <MigrationDeadline value={d.migrationDeadline} />,
            priority: 4,
          },
        ]),
    {
      id: 'device-contact',
      label: 'Device check-in',
      value:
        active === null ? 'Available after enrolment' : 'See enrolment record',
      priority: 3,
    },
    {
      id: 'profile',
      label: 'Assigned enrolment profile',
      value: profileText(d),
      priority: 5,
    },
    {
      id: 'last-sync',
      label: 'ADE evidence time',
      value: d.lastSyncOp ? (
        lastSyncOperation(d)
      ) : (
        <>
          Record change time unavailable.
          {page.sync.completedAt === null ? null : (
            <>
              {' '}
              Last completed sync: <Time value={page.sync.completedAt} />.
            </>
          )}
        </>
      ),
      priority: 3,
    },
  ]
  const built = createDeviceRecordModel({
    source: 'automated',
    id: d.id,
    title: d.serial,
    subtitle: d.model ?? 'Model not observed',
    platform: adePlatform(d.model),
    managementChannels:
      active !== null
        ? ['mdm', 'ade']
        : d.enrollment.state === 'pending'
          ? ['ade-pending']
          : ['ade'],
    identifiers: [
      { label: 'Serial number', value: d.serial },
      ...(active === null
        ? []
        : [{ label: 'Enrolment ID' as const, value: active.enrolmentId }]),
    ],
    facts,
  })
  const model = {
    ...built,
    tabs: built.tabs.map((tab) =>
      active !== null ||
      (tab.id === 'software' && d.enrollment.state !== 'pending')
        ? { ...tab, applicability: { applicable: true as const } }
        : tab,
    ),
  }
  const platform = adePlatform(d.model)
  const betaOS =
    platform === 'macos'
      ? 'macOS'
      : platform === 'ios' || platform === 'ipados'
        ? 'iOS'
        : null
  const renderTab = (tab: DeviceRecordTabId): ReactNode => {
    if (tab === 'overview')
      return (
        <>
          <ADESyncNote page={page} />
          <div className="grid gap-4">
            <ADEDepartureObservations device={d} />
            <ADEEnrolmentSections device={d} blockClassName={blockPanel} />
          </div>
          {betaApi !== undefined &&
            active === null &&
            d.assignmentState !== 'no-longer-assigned' &&
            betaOS !== null && (
              <DeviceBetaPolicy
                serialNumber={d.serial}
                os={betaOS}
                api={betaApi}
                preEnrolment
              />
            )}
        </>
      )
    if (tab === 'software')
      return active === null ? (
        <EmptyState
          title="Software unavailable"
          description="This ADE snapshot does not identify an exact active enrolment for Software. See Overview for the ADE observations."
        />
      ) : (
        <ADEEnrolmentSoftware
          key={active.enrolmentId}
          enrolmentId={active.enrolmentId}
        />
      )
    const label = built.tabs.find((item) => item.id === tab)?.label ?? tab
    return (
      <EmptyState
        title={`${label} is on the enrolment record`}
        description={`This device has enrolled, so its ${label.toLowerCase()} appears on its enrolment record.`}
        action={
          active ? (
            <Link
              to={deviceRecordHref('enrolment', active.enrolmentId, tab, {
                returnTo: params.get('returnTo') ?? '',
              })}
            >
              Open enrolment record
            </Link>
          ) : null
        }
      />
    )
  }
  return <DeviceRecordFrame model={model} renderTab={renderTab} />
}
export function ADEDeviceDetailPage({ api }: { readonly api: ADEAPI }) {
  const { recordId } = useParams()
  const load = useCallback(async () => {
    if (!recordId) throw ConsoleAPIError.invalidResponse()
    return detailPage(await api.detail(recordId))
  }, [api, recordId])
  const { page, fallback } = useADERead(`detail:${recordId}`, load)
  const device = page?.status === 'observed' ? page.devices[0] : undefined
  const { state } = useLocation()
  const returnContext = adeListReturn(state)
  const back = (
    <Link
      to={consoleHref('ade-devices', undefined, {
        cursor: returnContext?.cursor,
      })}
      state={returnContext ? { adeListReturn: returnContext } : undefined}
    >
      All ADE devices
    </Link>
  )
  if (page && device)
    return (
      <>
        {back}
        <ADEDeviceRecord page={page} device={device} betaApi={api} />
      </>
    )
  return (
    <section>
      <h1>ADE device</h1>
      {back}
      {page ? <ADEObservation page={page} /> : fallback}
    </section>
  )
}
function detailPage(d: ADEDetail): ADEPage {
  return {
    status: d.status,
    asOf: d.asOf,
    sync: d.sync,
    devices: d.device ? [d.device] : [],
    nextCursor: null,
  }
}
export function ADEPanel({
  api,
  deviceId,
  enrolmentId,
}: {
  readonly api: ADEAPI
  readonly deviceId?: string
  readonly enrolmentId?: string
}) {
  const load = useCallback(() => {
    if (Boolean(deviceId) === Boolean(enrolmentId))
      return Promise.reject(ConsoleAPIError.invalidResponse())
    return deviceId ? api.forDevice(deviceId) : api.forEnrolment(enrolmentId!)
  }, [api, deviceId, enrolmentId])
  return (
    <section aria-label="ADE observations">
      <h2>ADE observations</h2>
      <ADERead
        key={`${deviceId ?? ''}:${enrolmentId ?? ''}`}
        requestKey={`panel:${deviceId ?? ''}:${enrolmentId ?? ''}`}
        load={load}
      />
    </section>
  )
}
