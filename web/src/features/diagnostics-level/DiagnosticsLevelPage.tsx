import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams, type NavigateOptions } from 'react-router'
import {
  createOwnerApiClient,
  type DiagnosticsConfiguration,
  type DiagnosticsLevel,
  type DiagnosticsLevels,
  type DiagnosticsOverrideEntry,
  type DiagnosticsOverridePage,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { DurationPicker } from '../../components/duration-picker'
import { humanDuration } from '../../lib/timestamps'
import {
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  EmptyState,
  FactList,
  Field,
  FilterBar,
  ListPage,
  Panel,
  PermissionState,
  DataErrorState,
  QueryBoundary,
  Skeleton,
  validateUUIDIdentifier,
  Table,
  Timestamp,
  IdentifierCopy,
  type TableColumn,
  type TableSort,
} from '../../components'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  DiagnosticsTargetPicker,
  type DiagnosticsTarget,
} from './DiagnosticsTargetPicker'
import { useUnsavedChanges } from '../../components/unsaved-changes'
import './diagnostics-level.css'

const initialLevels: DiagnosticsLevels = {
  daemon: 'info',
  containment: 'info',
  rootHelper: 'info',
}
const emptyOverrides: DiagnosticsOverridePage = {
  groups: [],
  devices: [],
  nextGroupCursor: null,
  nextDeviceCursor: null,
}
type Scope = 'fleet' | 'group' | 'device'
type OverrideScope = Exclude<Scope, 'fleet'>
type OverrideSort = 'name' | 'expiresAt'
type Component = keyof DiagnosticsLevels

export const diagnosticComponents: readonly {
  readonly key: Component
  readonly label: string
}[] = [
  { key: 'daemon', label: 'Daemon' },
  { key: 'containment', label: 'Containment' },
  { key: 'rootHelper', label: 'Root helper' },
]

const levelOptions: readonly {
  readonly value: DiagnosticsLevel
  readonly label: string
}[] = [
  { value: 'error', label: 'Error' },
  { value: 'info', label: 'Info' },
  { value: 'debug', label: 'Debug' },
]

type PendingSave = {
  readonly scope: Scope
  readonly id: string
  readonly name: string
  readonly levels: DiagnosticsLevels
  readonly duration: number
}

/**
 * What a save changes, in operator terms, for the fleet-change confirmation.
 * Every scope starts collection, so every scope is confirmed.
 */
export function diagnosticsSaveBlastRadius(
  scope: Scope,
  id: string,
): {
  readonly object: { readonly kind: string; readonly name: string }
  readonly blastRadius: string
} {
  if (scope === 'fleet')
    return {
      object: { kind: 'Scope', name: 'Fleet default' },
      blastRadius:
        'Every device without a group or device override starts collecting at these levels',
    }
  if (scope === 'group')
    return {
      object: { kind: 'Group', name: id },
      blastRadius:
        'Every device in this group without a device override starts collecting at these levels',
    }
  return {
    object: { kind: 'Device', name: id },
    blastRadius: 'This one device starts collecting at these levels',
  }
}

export function DiagnosticsLevelPage() {
  const api = useMemo(() => createOwnerApiClient(), [])
  const { hasCapability, hasFleetCapability } = useCapabilities()
  const mayManageScoped = hasCapability('diagnostics.manage')
  const mayManageFleet = hasFleetCapability('diagnostics.manage')
  const mayRead = hasCapability('endpoint.update.read')
  const mayReadFleet = hasFleetCapability('endpoint.update.read')
  const mayUsePage = mayRead || mayManageScoped
  const [fleet, setFleet] = useState<DiagnosticsConfiguration | null>(null)
  const [overrides, setOverrides] =
    useState<DiagnosticsOverridePage>(emptyOverrides)
  const [hasLoadedAdditionalOverrides, setHasLoadedAdditionalOverrides] =
    useState(false)
  const [loading, setLoading] = useState(mayReadFleet)
  const effectiveLoading = mayReadFleet && loading
  const [params, setParams] = useSearchParams()
  const query = params.get('overrideSearch') ?? ''
  const [queryDraft, writeQuery] = useAddressDraft(query)
  const scopeFilter = overrideScope(params.get('overrideScope'))
  const sort: TableSort<OverrideSort> = {
    key: params.get('overrideSort') === 'expiresAt' ? 'expiresAt' : 'name',
    direction:
      params.get('overrideDirection') === 'desc' ? 'descending' : 'ascending',
  }
  function updateListParams(
    values: Record<string, string>,
    options?: NavigateOptions,
  ) {
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        for (const [key, value] of Object.entries(values)) {
          if (value === '') next.delete(key)
          else next.set(key, value)
        }
        return next
      },
      { replace: true, ...options },
    )
  }
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [failure, setFailure] = useState<ConsoleAPIError | null>(null)
  const [scope, setScope] = useState<Scope>(() =>
    mayManageFleet ? 'fleet' : 'group',
  )
  const effectiveScope: Scope =
    !mayManageFleet && scope === 'fleet' ? 'group' : scope
  const [target, setTarget] = useState<DiagnosticsTarget>({ id: '' })
  const [levels, setLevels] = useState<DiagnosticsLevels>(initialLevels)
  const [pending, setPending] = useState<PendingSave | null>(null)
  const dirtyLevelComponents = useRef(new Set<keyof DiagnosticsLevels>())
  const [expiresInSeconds, setExpiresInSeconds] = useState('3600')
  const [scopedReadRevision, setScopedReadRevision] = useState(0)

  function recheckScope() {
    setScopedReadRevision((revision) => revision + 1)
  }
  const [formOpen, setFormOpen] = useState(false)
  const [dialogError, setDialogError] = useState('')
  // Closed, the dialog keeps its values; leaving the page would lose them.
  const [edited, setEdited] = useState(false)
  useUnsavedChanges(edited)

  const load = useCallback(async () => {
    setLoading(true)
    setFailure(null)
    setHasLoadedAdditionalOverrides(false)
    try {
      const [fleetResult, overrideResult] = await Promise.all([
        api.getFleetDiagnosticsLevels(),
        api.listDiagnosticsOverrides(),
      ])
      setFleet(fleetResult)
      setLevels((current) => ({
        daemon: dirtyLevelComponents.current.has('daemon')
          ? current.daemon
          : fleetResult.levels.daemon,
        containment: dirtyLevelComponents.current.has('containment')
          ? current.containment
          : fleetResult.levels.containment,
        rootHelper: dirtyLevelComponents.current.has('rootHelper')
          ? current.rootHelper
          : fleetResult.levels.rootHelper,
      }))
      setOverrides(overrideResult)
      return true
    } catch (error) {
      setFleet(null)
      setOverrides(emptyOverrides)
      setFailure(toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse())
      return false
    } finally {
      setLoading(false)
    }
  }, [api])

  useEffect(() => {
    if (!mayReadFleet) return
    const frame = window.requestAnimationFrame(() => void load())
    return () => window.cancelAnimationFrame(frame)
  }, [load, mayReadFleet])

  function refreshDiagnostics() {
    recheckScope()
    if (!mayReadFleet) return Promise.resolve(true)
    return load()
  }

  async function loadMore() {
    if (
      busy ||
      effectiveLoading ||
      (!overrides.nextGroupCursor && !overrides.nextDeviceCursor)
    )
      return
    setBusy(true)
    setMessage('')
    try {
      const next = await api.listDiagnosticsOverrides(
        overrides.nextGroupCursor ?? undefined,
        overrides.nextDeviceCursor ?? undefined,
      )
      setOverrides((current) => ({
        groups: current.nextGroupCursor
          ? [...current.groups, ...next.groups]
          : current.groups,
        devices: current.nextDeviceCursor
          ? [...current.devices, ...next.devices]
          : current.devices,
        nextGroupCursor: current.nextGroupCursor ? next.nextGroupCursor : null,
        nextDeviceCursor: current.nextDeviceCursor
          ? next.nextDeviceCursor
          : null,
      }))
      setHasLoadedAdditionalOverrides(true)
    } catch {
      setMessage(
        'More overrides could not be loaded. The visible lists are incomplete; try again.',
      )
    } finally {
      setBusy(false)
    }
  }

  // Validation first, then the fleet-change confirmation. Nothing is sent
  // until the operator confirms what will start collecting and where.
  function requestSave() {
    const duration = Number(expiresInSeconds)
    if (!Number.isInteger(duration) || duration < 1 || duration > 86400) {
      setDialogError('Choose an expiry from 1 to 86400 seconds.')
      return
    }
    const id = target.id.trim()
    if (
      effectiveScope !== 'fleet' &&
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
        id,
      )
    ) {
      setDialogError(`Choose a ${effectiveScope} or enter a canonical ID.`)
      return
    }
    setMessage('')
    setDialogError('')
    setFormOpen(false)
    setPending({
      scope: effectiveScope,
      id,
      name: target.name ?? id,
      levels,
      duration,
    })
  }

  async function save(request: PendingSave) {
    const overrideListsWerePaginated = hasLoadedAdditionalOverrides
    setBusy(true)
    setMessage('')
    try {
      const body = {
        levels: request.levels,
        expiresInSeconds: request.duration,
      }
      if (request.scope === 'fleet') await api.setFleetDiagnosticsLevels(body)
      else if (request.scope === 'group')
        await api.setGroupDiagnosticsLevels(request.id, body)
      else await api.setDeviceDiagnosticsLevels(request.id, body)
      setPending(null)
      setFormOpen(false)
      setEdited(false)
      const refreshed = await refreshDiagnostics()
      setMessage(
        refreshed
          ? overrideListsWerePaginated
            ? 'Diagnostics levels set. The override lists returned to their first page; load more to review additional overrides.'
            : 'Diagnostics levels set.'
          : 'Levels were set, but current values could not be reloaded. Refresh before another change.',
      )
    } catch {
      setPending(null)
      setFormOpen(true)
      setDialogError(
        'Diagnostics levels could not be set. Check your authority and target, then refresh before retrying.',
      )
    } finally {
      setBusy(false)
    }
  }

  function edit(kind: Scope, entry: DiagnosticsOverrideEntry) {
    dirtyLevelComponents.current = new Set([
      'daemon',
      'containment',
      'rootHelper',
    ])
    setEdited(false)
    setScope(kind)
    setTarget({ id: entry.id, name: entry.name })
    setLevels(entry.levels)
    setMessage(
      `Editing ${entry.name}. Changes apply when you select Set diagnostics levels.`,
    )
    setDialogError('')
    setFormOpen(true)
  }

  const confirmation =
    pending === null
      ? null
      : diagnosticsSaveBlastRadius(pending.scope, pending.name)

  return (
    <ListPage
      eyebrow="Settings"
      title="Diagnostics level"
      description="Raised levels expire automatically."
      about="Device overrides take precedence over group settings, then the fleet default. Overlapping groups use the least verbose level for each component."
      filters={
        mayReadFleet ? (
          <FilterBar label="Diagnostics override filters">
            <Field
              id="diagnostics-override-search"
              label="Search loaded overrides"
            >
              <input
                id="diagnostics-override-search"
                type="search"
                value={queryDraft}
                onChange={(event) => {
                  const next = event.currentTarget.value
                  updateListParams({ overrideSearch: next }, writeQuery(next))
                }}
              />
            </Field>
            <Field id="diagnostics-override-scope" label="Scope">
              <NativeSelect
                id="diagnostics-override-scope"
                value={scopeFilter}
                onChange={(event) =>
                  updateListParams({ overrideScope: event.target.value })
                }
              >
                <option value="">All overrides</option>
                <option value="group">Group overrides</option>
                <option value="device">Device overrides</option>
              </NativeSelect>
            </Field>
            {query !== '' || scopeFilter !== '' ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  updateListParams({ overrideSearch: '', overrideScope: '' })
                }
              >
                Clear filters
              </Button>
            ) : null}
          </FilterBar>
        ) : undefined
      }
      toolbarActions={
        mayUsePage ? (
          <>
            {mayRead ? (
              <Button
                variant="secondary"
                icon="refresh"
                disabled={effectiveLoading || busy}
                onClick={() => void refreshDiagnostics()}
              >
                Refresh diagnostics
              </Button>
            ) : null}
            {mayManageScoped ? (
              <Button
                icon="plus"
                disabled={
                  busy || (mayReadFleet && (effectiveLoading || fleet === null))
                }
                onClick={() => setFormOpen(true)}
              >
                Set diagnostics levels
              </Button>
            ) : null}
          </>
        ) : null
      }
    >
      {!mayUsePage ? (
        <PermissionState capability="endpoint.update.read" />
      ) : null}
      {mayManageScoped && !mayRead ? (
        <Panel>
          <h2>Current diagnostics levels</h2>
          <p>
            Viewing fleet defaults and active overrides requires permission to
            view agent updates. Use <strong>Set diagnostics levels</strong> to
            apply raised diagnostic levels.
          </p>
        </Panel>
      ) : null}
      {mayReadFleet && failure !== null ? (
        <DataErrorState
          subject="diagnostics levels"
          failure={failure}
          capability="endpoint.update.read"
          unchanged="No override list is available."
          action={
            <Button
              variant="secondary"
              onClick={() => void refreshDiagnostics()}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {mayRead ? (
        <>
          {mayReadFleet ? (
            <>
              <DiagnosticsOverridesTable
                overrides={overrides}
                ready={fleet !== null}
                loading={effectiveLoading}
                editable={mayManageScoped}
                search={query}
                scopeFilter={scopeFilter}
                sort={sort}
                onSortChange={(next) =>
                  updateListParams({
                    overrideSort: next.key,
                    overrideDirection:
                      next.direction === 'descending' ? 'desc' : '',
                  })
                }
                onEdit={edit}
              />
              {overrides.nextGroupCursor || overrides.nextDeviceCursor ? (
                <>
                  <p>
                    More active{' '}
                    {overrides.nextGroupCursor && overrides.nextDeviceCursor
                      ? 'group and device'
                      : overrides.nextGroupCursor
                        ? 'group'
                        : 'device'}{' '}
                    overrides are available. Search only checks loaded
                    overrides.
                  </p>
                  <Button
                    variant="secondary"
                    disabled={busy || effectiveLoading}
                    onClick={() => void loadMore()}
                  >
                    Load more overrides
                  </Button>
                </>
              ) : null}
            </>
          ) : null}
          <Panel>
            <h2>Fleet default</h2>
            {!mayReadFleet ? (
              <p>
                Fleet default diagnostics levels require fleet-wide access.{' '}
                {mayManageScoped
                  ? 'You can inspect and set overrides for your assigned groups and devices below.'
                  : 'You can inspect overrides for your assigned groups and devices below.'}
              </p>
            ) : fleet !== null ? (
              <FactList
                label="Fleet default diagnostics levels"
                items={[
                  {
                    label: 'Source',
                    value:
                      fleet.source === 'default'
                        ? 'Built-in default'
                        : 'Active fleet override',
                  },
                  ...diagnosticComponents.map(({ key, label }) => ({
                    label,
                    value: fleet.levels[key],
                  })),
                  ...(fleet.source === 'fleet'
                    ? [
                        {
                          label: 'Expires',
                          value: (
                            <Timestamp
                              value={{
                                kind: 'unix-seconds',
                                value: fleet.expiresAt,
                              }}
                            />
                          ),
                        },
                      ]
                    : []),
                ]}
              />
            ) : (
              <p>
                {effectiveLoading
                  ? 'Loading fleet levels.'
                  : 'Fleet levels are unavailable.'}
              </p>
            )}
          </Panel>
          <ScopedDiagnosticsLookup
            api={api}
            readRevision={scopedReadRevision}
            onRecheck={recheckScope}
          />
        </>
      ) : null}
      {mayManageScoped ? (
        <CreateDialog
          dirty={false}
          open={formOpen}
          title="Set diagnostics levels"
          description="Choose the minimum level needed for an investigation. Every raised level needs an expiry of at most 24 hours. Setting a level starts collection, so you confirm before it is sent."
          submitLabel="Review and set"
          busy={busy}
          submitDisabled={
            effectiveScope === 'fleet' &&
            mayReadFleet &&
            (effectiveLoading || fleet === null)
          }
          error={dialogError === '' ? undefined : dialogError}
          onClose={() => {
            setFormOpen(false)
            setDialogError('')
          }}
          onSubmit={requestSave}
        >
          <Field id="diagnostics-page-scope" label="Apply to">
            <NativeSelect
              id="diagnostics-page-scope"
              value={effectiveScope}
              disabled={busy}
              onChange={(event) => {
                // A new scope starts a new draft. Never carry an edited
                // group/device override into a fleet-wide write.
                dirtyLevelComponents.current.clear()
                setEdited(false)
                setScope(event.target.value as Scope)
                setTarget({ id: '' })
                setLevels(fleet?.levels ?? initialLevels)
                setExpiresInSeconds('3600')
                setMessage('')
              }}
            >
              {mayManageFleet ? <option value="fleet">Fleet</option> : null}
              <option value="group">Group</option>
              <option value="device">Device</option>
            </NativeSelect>
          </Field>
          {effectiveScope !== 'fleet' && formOpen ? (
            <DiagnosticsTargetPicker
              key={effectiveScope}
              api={api}
              scope={effectiveScope}
              id="diagnostics-page-target"
              label={effectiveScope === 'group' ? 'Group' : 'Device'}
              target={target}
              onChange={(next) => {
                setEdited(true)
                setTarget(next)
                setDialogError('')
              }}
              disabled={busy}
            />
          ) : null}
          {diagnosticComponents.map(({ key, label }) => (
            <fieldset
              key={key}
              className="diagnostics-level__radios"
              disabled={busy}
            >
              <legend>{`${label} level`}</legend>
              {levelOptions.map((option) => (
                <label key={option.value}>
                  <input
                    type="radio"
                    name={`diagnostics-page-${key}`}
                    value={option.value}
                    checked={levels[key] === option.value}
                    onChange={() => {
                      dirtyLevelComponents.current.add(key)
                      setEdited(true)
                      setLevels((current) => ({
                        ...current,
                        [key]: option.value,
                      }))
                    }}
                  />{' '}
                  {option.label}
                </label>
              ))}
            </fieldset>
          ))}
          <DurationPicker
            id="diagnostics-page-expiry"
            label="Expiry"
            min={1}
            max={86400}
            value={expiresInSeconds}
            onChange={(next) => {
              setEdited(true)
              setExpiresInSeconds(next)
            }}
            disabled={busy}
          />
        </CreateDialog>
      ) : null}
      {message ? <p role="status">{message}</p> : null}
      {pending === null || confirmation === null ? null : (
        <ConfirmWithBlastRadius
          open
          title="Set diagnostics levels?"
          actionLabel="Set diagnostics levels"
          object={confirmation.object}
          blastRadius={confirmation.blastRadius}
          impact={{
            kind: 'fleet-change',
            description: `The requested levels are ${formatLevels(pending.levels).toLowerCase()}. They apply for ${humanDuration(pending.duration)} (${pending.duration} seconds) from the time the change is saved.`,
          }}
          busy={busy}
          onCancel={() => {
            setPending(null)
            setFormOpen(true)
          }}
          onConfirm={() => void save(pending)}
        />
      )}
    </ListPage>
  )
}

function formatLevels(levels: DiagnosticsLevels): string {
  return `Daemon ${levels.daemon}, containment ${levels.containment}, root helper ${levels.rootHelper}`
}

type OverrideRow = DiagnosticsOverrideEntry & {
  readonly scope: OverrideScope
  readonly actions: string
}

function overrideScope(value: string | null): OverrideScope | '' {
  return value === 'group' || value === 'device' ? value : ''
}

type ScopedRead = Pick<
  OwnerApiClient,
  'getGroupDiagnosticsLevels' | 'getDeviceDiagnosticsLevels' | 'listDevices'
>

function ScopedDiagnosticsLookup({
  api,
  readRevision,
  onRecheck,
}: {
  readonly api: ScopedRead
  readonly readRevision: number
  readonly onRecheck: () => void
}) {
  const [params, setParams] = useSearchParams()
  const scope = params.get('scope') === 'device' ? 'device' : 'group'
  const target = params.get('target') ?? ''
  const [checked, setChecked] = useState<{
    scope: OverrideScope
    target: DiagnosticsTarget
  }>()
  const checkedName =
    checked?.scope === scope && checked.target.id === target
      ? checked.target.name
      : undefined
  return (
    <Panel>
      <h2>Check group or device diagnostics</h2>
      <DiagnosticsLookupForm
        key={`${scope}:${target}`}
        api={api}
        initialScope={scope}
        initialTarget={{ id: target, name: checkedName }}
        onCheck={(checkedScope, checkedTarget) => {
          setChecked({ scope: checkedScope, target: checkedTarget })
          if (checkedScope === scope && checkedTarget.id === target) onRecheck()
          else
            setParams((current) => {
              const next = new URLSearchParams(current)
              next.set('scope', checkedScope)
              next.set('target', checkedTarget.id)
              return next
            })
        }}
      />
      {target !== '' && validateUUIDIdentifier(target) === null ? (
        <ScopedDiagnosticsResult
          api={api}
          scope={scope}
          target={target}
          name={checkedName}
          readRevision={readRevision}
        />
      ) : null}
    </Panel>
  )
}

function DiagnosticsLookupForm({
  api,
  initialScope,
  initialTarget,
  onCheck,
}: {
  readonly api: ScopedRead
  readonly initialScope: OverrideScope
  readonly initialTarget: DiagnosticsTarget
  readonly onCheck: (scope: OverrideScope, target: DiagnosticsTarget) => void
}) {
  const [scope, setScope] = useState(initialScope)
  const [target, setTarget] = useState(initialTarget)
  const [failure, setFailure] = useState<string | null>(null)
  return (
    <form
      className="diagnostics-level__form"
      onSubmit={(event) => {
        event.preventDefault()
        const id = target.id.trim()
        const invalid = validateUUIDIdentifier(id)
        setFailure(
          invalid === null
            ? null
            : `Choose a ${scope} or enter a canonical ID.`,
        )
        if (invalid === null) onCheck(scope, { id, name: target.name })
      }}
    >
      <Field id="diagnostics-lookup-scope" label="Diagnostics scope">
        <NativeSelect
          id="diagnostics-lookup-scope"
          value={scope}
          onChange={(event) => {
            setScope(event.target.value === 'device' ? 'device' : 'group')
            setTarget({ id: '' })
            setFailure(null)
          }}
        >
          <option value="group">Group</option>
          <option value="device">Device</option>
        </NativeSelect>
      </Field>
      <DiagnosticsTargetPicker
        key={scope}
        api={api}
        scope={scope}
        id="diagnostics-lookup-target"
        label="Diagnostics target"
        target={target}
        error={failure ?? undefined}
        onChange={(next) => {
          setTarget(next)
          setFailure(null)
        }}
      />
      <Button variant="secondary" type="submit">
        Check diagnostics levels
      </Button>
    </form>
  )
}

function ScopedDiagnosticsResult({
  api,
  scope,
  target,
  name,
  readRevision,
}: {
  readonly api: ScopedRead
  readonly scope: 'group' | 'device'
  readonly target: string
  readonly name?: string
  readonly readRevision: number
}) {
  const query = useConsoleQuery({
    // A recheck supersedes the old response even when the URL is unchanged.
    key: `${scope}:${target}:${readRevision}`,
    load: () =>
      scope === 'group'
        ? api.getGroupDiagnosticsLevels(target)
        : api.getDeviceDiagnosticsLevels(target),
  })
  return (
    <QueryBoundary
      subject={`${scope} diagnostics`}
      state={query.state}
      onRetry={query.reload}
      capability="endpoint.update.read"
      empty={{ when: () => false, view: null }}
    >
      {(result) => (
        <>
          <p>
            Checked {scope}: {name ?? <code>{target}</code>}
          </p>
          {scope === 'group' && result.source === 'default' ? (
            <p>No active group override.</p>
          ) : (
            <FactList
              label={
                scope === 'group'
                  ? 'Active group override'
                  : 'Effective device diagnostics'
              }
              items={[
                { label: 'Source', value: result.source },
                ...diagnosticComponents.map(({ key, label }) => ({
                  label,
                  value: result.levels[key],
                })),
                {
                  label: 'Expires',
                  value: (
                    <Timestamp
                      value={{ kind: 'unix-seconds', value: result.expiresAt }}
                    />
                  ),
                },
              ]}
            />
          )}
        </>
      )}
    </QueryBoundary>
  )
}

export function DiagnosticsOverridesTable({
  overrides,
  ready,
  loading,
  editable,
  search,
  scopeFilter,
  sort,
  onSortChange,
  onEdit,
}: {
  readonly overrides: DiagnosticsOverridePage
  readonly ready: boolean
  readonly loading: boolean
  readonly editable: boolean
  readonly search: string
  readonly scopeFilter: OverrideScope | ''
  readonly sort: TableSort<OverrideSort>
  readonly onSortChange: (sort: TableSort<OverrideSort>) => void
  readonly onEdit: (
    scope: OverrideScope,
    entry: DiagnosticsOverrideEntry,
  ) => void
}) {
  const canOpenDevice = consoleLinkVisible('fleet-device', useCapabilities())
  if (!ready)
    return loading ? <Skeleton label="Loading diagnostics overrides" /> : null

  const needle = search.trim().toLowerCase()
  const rows: OverrideRow[] = [
    ...overrides.groups.map((entry) => ({
      ...entry,
      scope: 'group' as const,
      actions: entry.id,
    })),
    ...overrides.devices.map((entry) => ({
      ...entry,
      scope: 'device' as const,
      actions: entry.id,
    })),
  ]
  const visible = rows
    .filter(
      (entry) =>
        (scopeFilter === '' || entry.scope === scopeFilter) &&
        (entry.name.toLowerCase().includes(needle) ||
          entry.id.toLowerCase().includes(needle)),
    )
    .sort((left, right) => {
      const compared =
        sort.key === 'name'
          ? left.name.localeCompare(right.name)
          : left.expiresAt - right.expiresAt
      return sort.direction === 'ascending' ? compared : -compared
    })
  const columns: readonly TableColumn<OverrideRow, OverrideSort>[] = [
    {
      key: 'name',
      header: 'Target',
      sortKey: 'name',
      primary: true,
      render: (entry) =>
        entry.scope === 'device' && canOpenDevice ? (
          <Link
            className="diagnostics-level__link"
            to={consoleHref('fleet-device', { deviceId: entry.id })}
          >
            {entry.name}
          </Link>
        ) : (
          entry.name
        ),
    },
    {
      key: 'scope',
      header: 'Scope',
      render: (entry) => (entry.scope === 'group' ? 'Group' : 'Device'),
    },
    {
      key: 'id',
      header: 'ID',
      render: (entry) => (
        <IdentifierCopy
          variant="ghost"
          label={`${entry.scope} ID`}
          value={entry.id}
        />
      ),
    },
    {
      key: 'levels',
      header: 'Levels',
      render: (entry) => formatLevels(entry.levels),
    },
    {
      key: 'expiresAt',
      header: 'Expires',
      sortKey: 'expiresAt',
      render: (entry) => (
        <Timestamp value={{ kind: 'unix-seconds', value: entry.expiresAt }} />
      ),
    },
    ...(editable
      ? [
          {
            key: 'actions' as const,
            header: 'Actions',
            hideable: false,
            render: (entry: OverrideRow) => (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => onEdit(entry.scope, entry)}
              >
                Edit
              </Button>
            ),
          },
        ]
      : []),
  ]
  return visible.length === 0 ? (
    rows.length === 0 ? (
      <EmptyState
        title="No active diagnostics overrides"
        description="Overrides appear here while a group or device has a raised level that has not expired."
      />
    ) : (
      <EmptyState
        title="No loaded diagnostics overrides match"
        description="Change or clear the filters to see other loaded overrides."
      />
    )
  ) : (
    <Table
      caption="Active diagnostics overrides"
      columns={columns}
      rows={visible}
      sort={sort}
      onSortChange={onSortChange}
      rowKey={(entry) => `${entry.scope}:${entry.id}`}
      layout="cards"
    />
  )
}
