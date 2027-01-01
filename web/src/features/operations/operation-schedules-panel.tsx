import { useUnsavedChanges } from '../../components/unsaved-changes'
import { skippedTargetsNotice } from '../../lib/skipped-targets'
import { Button, Input, NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { actionClassName } from '../../components/action-class-name'
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from 'react'
import { Link, useSearchParams } from 'react-router'
import {
  EntityPicker,
  validateUUIDIdentifier,
} from '../../components/entity-picker'
import { SavedGroupPicker } from '../../components/saved-group-picker'
import type { DeviceSummary } from '../../admin-api'
import {
  Badge,
  ConfirmWithBlastRadius,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  Icon,
  Panel,
  Skeleton,
  Timestamp,
  Table,
  IdentifierCopy,
  type TableColumn,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  createOperationSchedulesAPI,
  operationScheduleFiltersFromSearchParams,
  type OperationScheduleCommandOperation,
  type OperationScheduleFilters,
  type OperationScheduleState,
  type OperationScheduleSummary,
  type OperationSchedulesAPI,
} from './operation-schedules-api'
import { newTapHint, newTapRefusal } from './operation-presentation'
import { useAppliedDraft } from '../../lib/use-applied-draft'
import type { CaskUpgradePolicy } from './operations-api'
import { overrideMaintenanceSchedule } from '../remediation/remediation-api'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
} from '../fleet/device-groups-api'
import type { EndpointSelectionState } from './operation-view'
import { downloadVisibleCSV } from './operations-surface-utils'

type LoadState = 'loading' | 'ready' | 'failed' | 'partial-failed'

export function OperationSchedulesPanel({
  devices,
  mayCreate,
  mayAddTap = true,
  mayCancel,
  mayOverride,
  endpointSearch,
  endpointState,
  endpointLoadingMore,
  endpointMessage,
  hasMoreEndpoints,
  onEndpointSearch,
  onRetryEndpoints,
  onLoadMoreEndpoints,
  api: suppliedAPI,
}: {
  readonly devices: readonly DeviceSummary[]
  readonly mayCreate: boolean
  readonly mayAddTap?: boolean
  readonly mayCancel: boolean
  readonly mayOverride: boolean
  readonly endpointSearch: string
  readonly endpointState: EndpointSelectionState
  readonly endpointLoadingMore: boolean
  readonly endpointMessage: string | null
  readonly hasMoreEndpoints: boolean
  readonly onEndpointSearch: (search: string) => void
  readonly onRetryEndpoints: () => void
  readonly onLoadMoreEndpoints: () => void
  readonly api?: OperationSchedulesAPI
}) {
  const api = useMemo(
    () => suppliedAPI ?? createOperationSchedulesAPI(),
    [suppliedAPI],
  )
  const [parameters, setParameters] = useSearchParams()
  const filters = operationScheduleFiltersFromSearchParams(parameters)
  const queryKey = scheduleQueryKey(filters)
  const [items, setItems] = useState<readonly OperationScheduleSummary[]>([])
  const itemsRef = useRef(items)
  const responseKey = useRef<string | null>(null)
  const requestGeneration = useRef(0)
  const [state, setState] = useState<LoadState>('loading')
  const [message, setMessage] = useState('')
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const filtersRef = useRef(filters)
  const queryKeyRef = useRef(queryKey)
  filtersRef.current = filters
  queryKeyRef.current = queryKey
  const mutationGeneration = useRef(0)
  const [pendingCancellation, setPendingCancellation] = useState<{
    readonly id: string
    readonly key: string
  } | null>(null)
  const [cancelling, setCancelling] = useState(false)
  const [pendingOverride, setPendingOverride] = useState<string | null>(null)
  const [overriding, setOverriding] = useState(false)
  const [detail, setDetail] = useState<Awaited<
    ReturnType<OperationSchedulesAPI['read']>
  > | null>(null)
  const detailRequest = useRef(0)
  const [detailScheduleID, setDetailScheduleID] = useState<string | null>(null)
  const [detailState, setDetailState] = useState<
    'idle' | 'loading' | 'ready' | 'failed'
  >('idle')
  const [detailMessage, setDetailMessage] = useState('')
  const [createOpen, setCreateOpen] = useState(false)

  const load = useCallback(
    async (
      activeFilters: OperationScheduleFilters,
      append = false,
      activeKey = scheduleQueryKey(activeFilters),
    ) => {
      const request = ++requestGeneration.current
      setState('loading')
      try {
        const page = await api.list(activeFilters)
        if (request !== requestGeneration.current) return
        const next = append
          ? mergeSchedules(itemsRef.current, page.items)
          : page.items
        itemsRef.current = next
        setItems(next)
        setNextCursor(page.nextCursor)
        responseKey.current = activeKey
        setMessage('')
        setState('ready')
      } catch (error) {
        if (request !== requestGeneration.current) return
        const cause =
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error)
            : 'Unexpected client failure.'
        if (append && itemsRef.current.length > 0) {
          setMessage(
            `More schedules could not be loaded. ${cause} The schedules already shown remain available; retry when ready.`,
          )
          setState('partial-failed')
        } else if (
          responseKey.current === activeKey &&
          itemsRef.current.length > 0
        ) {
          setMessage(
            `Schedules could not be refreshed. ${cause} The schedules already shown remain available; retry when ready.`,
          )
          setState('partial-failed')
        } else {
          setMessage(`Schedules could not be loaded. ${cause} Try again.`)
          setState('failed')
        }
      }
    },
    [api],
  )

  useEffect(() => {
    void load(filtersRef.current, false, queryKey)
  }, [load, queryKey])

  function apply(next: OperationScheduleFilters) {
    const updated = new URLSearchParams(parameters)
    for (const key of [
      'scheduleSearch',
      'scheduleState',
      'scheduleSort',
      'scheduleDirection',
    ])
      updated.delete(key)
    if (next.search) updated.set('scheduleSearch', next.search)
    if (next.state) updated.set('scheduleState', next.state)
    if (next.sort) updated.set('scheduleSort', next.sort)
    if (next.direction) updated.set('scheduleDirection', next.direction)
    setParameters(updated)
  }

  async function cancel() {
    if (pendingCancellation === null) return
    const mutation = ++mutationGeneration.current
    const startedQuery = queryKeyRef.current
    setCancelling(true)
    try {
      await api.cancel(pendingCancellation.id, pendingCancellation.key)
      if (mutation !== mutationGeneration.current) return
      setPendingCancellation(null)
      await load(filtersRef.current, false, queryKeyRef.current)
    } catch (error) {
      if (
        mutation !== mutationGeneration.current ||
        startedQuery !== queryKeyRef.current
      )
        return
      const cause =
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Unexpected client failure.'
      setMessage(
        `Schedule cancellation could not be confirmed. ${cause} Refresh before retrying.`,
      )
      setState(itemsRef.current.length > 0 ? 'partial-failed' : 'failed')
    } finally {
      if (mutation === mutationGeneration.current) setCancelling(false)
    }
  }

  async function inspect(scheduleId: string) {
    const request = ++detailRequest.current
    setDetailScheduleID(scheduleId)
    setDetail(null)
    setDetailState('loading')
    setDetailMessage('')
    try {
      const schedule = await api.read(scheduleId)
      if (request !== detailRequest.current) return
      setDetail(schedule)
      setDetailState('ready')
    } catch (error) {
      if (request !== detailRequest.current) return
      const cause =
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Unexpected client failure.'
      setDetailMessage(
        `Frozen targets could not be loaded. ${cause} Retry when ready.`,
      )
      setDetailState('failed')
    }
  }

  async function override() {
    if (pendingOverride === null) return
    const mutation = ++mutationGeneration.current
    const startedQuery = queryKeyRef.current
    setOverriding(true)
    try {
      await overrideMaintenanceSchedule(
        pendingOverride,
        'Emergency quiet hours override confirmed in console',
      )
      if (mutation !== mutationGeneration.current) return
      setPendingOverride(null)
      setMessage(
        'Quiet hours override was recorded. The schedule will materialise at the next scheduler pass.',
      )
      await load(filtersRef.current, false, queryKeyRef.current)
    } catch (error) {
      if (
        mutation !== mutationGeneration.current ||
        startedQuery !== queryKeyRef.current
      )
        return
      const cause =
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Unexpected client failure.'
      setMessage(
        `Quiet hours override could not be confirmed. ${cause} Refresh before retrying.`,
      )
      setState(itemsRef.current.length > 0 ? 'partial-failed' : 'failed')
    } finally {
      if (mutation === mutationGeneration.current) setOverriding(false)
    }
  }

  const displayed = responseKey.current === queryKey ? items : []
  const scheduleSort: TableSort<NonNullable<OperationScheduleFilters['sort']>> =
    {
      key: filters.sort ?? 'createdAt',
      direction:
        (filters.direction ?? 'desc') === 'asc' ? 'ascending' : 'descending',
    }
  const scheduleColumns: readonly TableColumn<
    OperationScheduleSummary,
    NonNullable<OperationScheduleFilters['sort']>
  >[] = [
    {
      key: 'id',
      header: 'Schedule',
      render: (schedule) => (
        <span>
          <strong>
            {schedule.operation} {schedule.packageIdentity}
          </strong>{' '}
          <IdentifierCopy
            variant="ghost"
            label="schedule ID"
            value={schedule.id}
          />
          {schedule.group ? (
            <span>
              {' '}
              Frozen group {schedule.group.name} · revision{' '}
              {schedule.group.revision}{' '}
              {skippedTargetsNotice(schedule.group.skippedTargets)}
            </span>
          ) : null}
          {schedule.terminalReason ? (
            <span> {scheduleReason(schedule.terminalReason)}</span>
          ) : null}
          {schedule.deferredByWindowName && schedule.deferredUntil ? (
            <span>
              {' '}
              Deferred by quiet hours {schedule.deferredByWindowName} until{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: schedule.deferredUntil }}
              />
            </span>
          ) : null}
        </span>
      ),
      sortKey: 'packageIdentity',
    },
    {
      key: 'state',
      header: 'State',
      render: (schedule) => (
        <Badge dot tone={scheduleTone(schedule.state)}>
          {schedule.state[0]!.toUpperCase() + schedule.state.slice(1)}
        </Badge>
      ),
      sortKey: 'state',
    },
    {
      key: 'notBefore',
      header: 'Window',
      render: (schedule) => (
        <span>
          <Timestamp value={{ kind: 'rfc3339', value: schedule.notBefore }} />{' '}
          to <Timestamp value={{ kind: 'rfc3339', value: schedule.notAfter }} />
        </span>
      ),
      sortKey: 'notBefore',
    },
    {
      key: 'createdAt',
      header: 'Created',
      render: (schedule) => (
        <Timestamp value={{ kind: 'rfc3339', value: schedule.createdAt }} />
      ),
      sortKey: 'createdAt',
      initialDirection: 'descending',
    },
    {
      key: 'targetCount',
      header: 'Targets',
      render: (schedule) => schedule.targetCount,
    },
    {
      key: 'operationId',
      header: 'Actions',
      render: (schedule) => (
        <div className="ui-action-row">
          {schedule.operationId ? (
            <>
              <Link
                className={actionClassName({ variant: 'ghost', size: 'sm' })}
                data-slot="button"
                to={`/activity/operations/${encodeURIComponent(schedule.operationId)}`}
              >
                Open operation
              </Link>
              <IdentifierCopy
                variant="ghost"
                label="operation ID"
                value={schedule.operationId}
              />
            </>
          ) : null}
          {schedule.campaignId ? (
            <>
              <Link
                className={actionClassName({ variant: 'ghost', size: 'sm' })}
                data-slot="button"
                to={`/activity/campaigns/${encodeURIComponent(schedule.campaignId)}`}
              >
                Open campaign
              </Link>
              <IdentifierCopy
                variant="ghost"
                label="campaign ID"
                value={schedule.campaignId}
              />
            </>
          ) : null}
          <Button
            variant="outline"
            size="sm"
            disabled={detailState === 'loading'}
            onClick={() => void inspect(schedule.id)}
          >
            Inspect targets
          </Button>
          {schedule.state === 'pending' && mayCancel ? (
            <Button
              variant="destructive"
              size="sm"
              disabled={cancelling}
              onClick={() =>
                setPendingCancellation({
                  id: schedule.id,
                  key: crypto.randomUUID(),
                })
              }
            >
              Cancel schedule
            </Button>
          ) : null}
          {schedule.state === 'pending' &&
          schedule.deferredByWindowName &&
          schedule.deferredUntil &&
          mayOverride ? (
            <Button
              variant="destructive"
              size="sm"
              disabled={overriding}
              onClick={() => setPendingOverride(schedule.id)}
            >
              Emergency override
            </Button>
          ) : null}
        </div>
      ),
    },
  ]
  return (
    <>
      <div className="console-list-page__toolbar">
        <div className="console-list-page__filters">
          <ScheduleFilters
            filters={filters}
            busy={state === 'loading'}
            onApply={apply}
          />
        </div>
        {mayCreate ? (
          <div className="console-list-page__actions">
            <Button onClick={() => setCreateOpen(true)}>
              <Icon name="plus" />
              New scheduled operation
            </Button>
          </div>
        ) : null}
      </div>
      {mayCreate ? (
        <CreateDrawer
          open={createOpen}
          title="New scheduled operation"
          onClose={() => setCreateOpen(false)}
        >
          <CreateSchedulePanel
            devices={devices}
            mayAddTap={mayAddTap}
            api={api}
            endpointSearch={endpointSearch}
            endpointState={endpointState}
            endpointLoadingMore={endpointLoadingMore}
            endpointMessage={endpointMessage}
            hasMoreEndpoints={hasMoreEndpoints}
            onEndpointSearch={onEndpointSearch}
            onRetryEndpoints={onRetryEndpoints}
            onLoadMoreEndpoints={onLoadMoreEndpoints}
            onCreated={() =>
              load(filtersRef.current, false, queryKeyRef.current)
            }
          />
        </CreateDrawer>
      ) : null}
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Scheduling</p>
            <h2 className="ui-panel__title">Scheduled operations</h2>
          </div>
          <div className="ui-panel__actions">
            <Button
              variant="outline"
              disabled={displayed.length === 0}
              aria-describedby="operation-schedules-export-scope"
              onClick={() =>
                downloadVisibleCSV(
                  'operation-schedules-visible.csv',
                  [
                    'Schedule ID',
                    'Operation',
                    'Package',
                    'State',
                    'Created',
                    'Window start',
                    'Window end',
                    'Targets',
                  ],
                  displayed.map((schedule) => [
                    schedule.id,
                    schedule.operation,
                    schedule.packageIdentity,
                    schedule.state,
                    schedule.createdAt,
                    schedule.notBefore,
                    schedule.notAfter,
                    schedule.targetCount,
                  ]),
                )
              }
            >
              Download visible CSV
            </Button>
            <span id="operation-schedules-export-scope">
              Loaded schedule rows only. Does not include operation outcomes.
            </span>
          </div>
        </header>
        {state === 'loading' && displayed.length === 0 ? (
          <Skeleton label="Loading operation schedules" />
        ) : null}
        {state === 'loading' && displayed.length > 0 ? (
          <p role="status">
            Refreshing operation schedules. The loaded schedules remain visible.
          </p>
        ) : null}
        {state === 'failed' ? (
          <ErrorState
            message={'Schedules unavailable' + '. ' + message}
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => void load(filters, false, queryKey)}
              >
                Try again
              </Button>
            }
          />
        ) : null}
        {state === 'partial-failed' ? (
          <ErrorState
            message={'Schedules are partial' + '. ' + message}
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => void load(filters, false, queryKey)}
              >
                Try again
              </Button>
            }
          />
        ) : null}
        {state !== 'loading' && state !== 'failed' && displayed.length === 0 ? (
          <EmptyState
            title="No schedules found"
            description="Create a scheduled operation or change the schedule filters."
          />
        ) : null}
        {displayed.length > 0 ? (
          <Table
            caption="Scheduled operations"
            columns={scheduleColumns}
            rows={displayed}
            rowKey={(schedule) => schedule.id}
            sort={scheduleSort}
            onSortChange={(next) =>
              apply({
                ...filters,
                sort: next.key,
                direction: next.direction === 'ascending' ? 'asc' : 'desc',
              })
            }
            busy={state === 'loading'}
          />
        ) : null}
        {nextCursor !== null && responseKey.current === queryKey ? (
          <Button
            variant="outline"
            disabled={state === 'loading'}
            onClick={() =>
              void load({ ...filters, cursor: nextCursor }, true, queryKey)
            }
          >
            Load more schedules
          </Button>
        ) : null}
      </Panel>
      <Dialog
        open={detailState !== 'idle'}
        title="Frozen schedule targets"
        onClose={() => {
          if (detailState !== 'loading') setDetailState('idle')
        }}
        actions={
          <Button
            variant="outline"
            disabled={detailState === 'loading'}
            onClick={() => setDetailState('idle')}
          >
            Close
          </Button>
        }
      >
        {detailState === 'loading' ? (
          <Skeleton label="Loading frozen schedule targets" />
        ) : null}
        {detailState === 'failed' ? (
          <ErrorState
            message={'Frozen targets unavailable' + '. ' + detailMessage}
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  if (detailScheduleID !== null) void inspect(detailScheduleID)
                }}
              >
                Try again
              </Button>
            }
          />
        ) : null}
        {detailState === 'ready' && detail !== null ? (
          <>
            <p>
              <IdentifierCopy
                variant="ghost"
                label="schedule ID"
                value={detail.id}
              />
            </p>
            <p>
              {detail.endpointIds.length} frozen device
              {detail.endpointIds.length === 1 ? '' : 's'}:
            </p>
            <ul>
              {detail.endpointIds.map((id) => (
                <li key={id}>
                  <IdentifierCopy
                    variant="ghost"
                    label="device ID"
                    value={id}
                  />
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </Dialog>
      <ConfirmWithBlastRadius
        open={pendingCancellation !== null}
        title="Cancel schedule"
        actionLabel={cancelling ? 'Cancelling…' : 'Cancel schedule'}
        object={{
          kind: 'Operation schedule',
          name: pendingCancellation?.id ?? 'Unknown schedule',
        }}
        blastRadius="Every device in this schedule's frozen target snapshot."
        impact={{
          kind: 'fleet-change',
          description:
            'This prevents the operation from being created while the schedule is pending, regardless of whether its scheduled window has opened. It does not cancel an operation already created.',
        }}
        busy={cancelling}
        onCancel={() => {
          if (!cancelling) setPendingCancellation(null)
        }}
        onConfirm={() => void cancel()}
      />
      <ConfirmWithBlastRadius
        open={pendingOverride !== null}
        title="Override quiet hours?"
        actionLabel={overriding ? 'Overriding…' : 'Override window'}
        object={{
          kind: 'Operation schedule',
          name: pendingOverride ?? 'Unknown schedule',
        }}
        blastRadius="Every device in this schedule's frozen target snapshot."
        impact={{
          kind: 'fleet-change',
          description:
            'This emergency action bypasses the active quiet hours. The explicit confirmation and reason are recorded in the audit trail.',
        }}
        busy={overriding}
        onCancel={() => {
          if (!overriding) setPendingOverride(null)
        }}
        onConfirm={() => void override()}
      />
    </>
  )
}

function CreateSchedulePanel({
  devices,
  api,
  endpointSearch,
  endpointState,
  endpointLoadingMore,
  endpointMessage,
  hasMoreEndpoints,
  onEndpointSearch,
  onRetryEndpoints,
  onLoadMoreEndpoints,
  onCreated,
  mayAddTap,
}: {
  readonly devices: readonly DeviceSummary[]
  readonly mayAddTap: boolean
  readonly api: OperationSchedulesAPI
  readonly endpointSearch: string
  readonly endpointState: EndpointSelectionState
  readonly endpointLoadingMore: boolean
  readonly endpointMessage: string | null
  readonly hasMoreEndpoints: boolean
  readonly onEndpointSearch: (search: string) => void
  readonly onRetryEndpoints: () => void
  readonly onLoadMoreEndpoints: () => void
  readonly onCreated: () => Promise<void>
}) {
  // The server refuses a schedule for a Linux device.
  const activeDevices = devices.filter(
    (device) =>
      device.authorityStatus === 'active' && device.platform !== 'linux',
  )
  const [operation, setOperation] = useState<
    'homebrew-install' | 'homebrew-upgrade' | 'homebrew-uninstall'
  >('homebrew-install')
  const [packageKind, setPackageKind] = useState<'formula' | 'cask'>('formula')
  const [caskUpgradePolicy, setCaskUpgradePolicy] =
    useState<CaskUpgradePolicy>('skip-self-updating')
  const [identity, setIdentity] = useState('')
  const [notBefore, setNotBefore] = useState('')
  const [notAfter, setNotAfter] = useState('')
  const [selected, setSelected] = useState<readonly string[]>([])
  const [endpointSearchDraft, setEndpointSearchDraft] = useState(endpointSearch)
  const [targetMode, setTargetMode] = useState<'endpoints' | 'group'>(
    'endpoints',
  )
  const [groups, setGroups] = useState<readonly DeviceGroup[]>([])
  const groupsRef = useRef<readonly DeviceGroup[]>([])
  const [groupState, setGroupState] =
    useState<EndpointSelectionState>('loading')
  const [groupCursor, setGroupCursor] = useState<string | null>(null)
  const [groupSearch, setGroupSearch] = useState('')
  const [groupSearchDraft, setGroupSearchDraft] = useState('')
  const [selectedGroupID, setSelectedGroupID] = useState('')
  const groupRequest = useRef(0)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const options = JSON.stringify([
    operation,
    packageKind,
    caskUpgradePolicy,
    notBefore,
    notAfter,
    targetMode,
    selectedGroupID,
  ])
  const [savedOptions, setSavedOptions] = useState(options)
  useUnsavedChanges(
    identity !== '' || selected.length > 0 || options !== savedOptions,
  )
  const pendingCreationKey = useRef<string | null>(null)
  const selectedGroup = groups.find((group) => group.id === selectedGroupID)

  useEffect(() => {
    setEndpointSearchDraft(endpointSearch)
  }, [endpointSearch])
  useEffect(() => {
    pendingCreationKey.current = null
  }, [
    operation,
    packageKind,
    caskUpgradePolicy,
    identity,
    notBefore,
    notAfter,
    selected,
    targetMode,
    selectedGroupID,
    selectedGroup?.currentRevision,
  ])

  const loadGroups = useCallback(
    async (append = false, cursor?: string) => {
      const request = ++groupRequest.current
      setGroupState('loading')
      try {
        const page = await createDeviceGroupsAPI().list({
          ...(groupSearch === '' ? {} : { search: groupSearch }),
          ...(cursor === undefined ? {} : { cursor }),
        })
        if (request !== groupRequest.current) return
        const next = append
          ? mergeGroups(groupsRef.current, page.items)
          : page.items
        groupsRef.current = next
        setGroups(next)
        setGroupCursor(page.nextCursor)
        setGroupState('ready')
      } catch {
        if (request !== groupRequest.current) return
        setGroupState(
          append && groupsRef.current.length > 0 ? 'partial-failed' : 'failed',
        )
      }
    },
    [groupSearch],
  )

  useEffect(() => {
    void loadGroups()
  }, [loadGroups])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const before = new Date(notBefore)
    const after = new Date(notAfter)
    const hasTarget =
      targetMode === 'endpoints'
        ? selected.length > 0
        : selectedGroup !== undefined
    if (
      identity.trim() === '' ||
      !hasTarget ||
      !Number.isFinite(before.valueOf()) ||
      !Number.isFinite(after.valueOf()) ||
      before <= new Date() ||
      before >= after
    ) {
      setMessage(
        'Choose a valid future UTC window, package identity and at least one device.',
      )
      return
    }
    setBusy(true)
    try {
      let scheduleOperation: OperationScheduleCommandOperation
      if (packageKind === 'cask') {
        if (operation === 'homebrew-upgrade') {
          scheduleOperation = {
            kind: operation,
            target: { kind: packageKind, identity: identity.trim() },
            caskUpgradePolicy,
          }
        } else if (operation === 'homebrew-uninstall') {
          scheduleOperation = {
            kind: operation,
            target: { kind: packageKind, identity: identity.trim() },
          }
        } else {
          setBusy(false)
          setMessage('Choose a supported cask operation.')
          return
        }
      } else {
        scheduleOperation = {
          kind: operation,
          target: { kind: packageKind, identity: identity.trim() },
        }
      }
      const common = {
        operation: scheduleOperation,
        notBefore: before.toISOString(),
        notAfter: after.toISOString(),
      }
      const input =
        targetMode === 'group' && selectedGroup !== undefined
          ? {
              ...common,
              targetGroup: {
                groupId: selectedGroup.id,
                revision: selectedGroup.currentRevision,
              },
            }
          : { ...common, targetEndpointIds: selected }
      const idempotencyKey = pendingCreationKey.current ?? crypto.randomUUID()
      pendingCreationKey.current = idempotencyKey
      await api.create(input, idempotencyKey)
      pendingCreationKey.current = null
      setSavedOptions(options)
      setIdentity('')
      setSelected([])
      setMessage('Schedule created.')
      await onCreated()
    } catch (error) {
      const refusal = newTapRefusal(error, operation, identity)
      const cause =
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Unexpected client failure.'
      setMessage(
        refusal ??
          `Schedule could not be created. ${cause} The unchanged request can be retried safely.`,
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Schedule</p>
          <h2 className="ui-panel__title">New scheduled operation</h2>
        </div>
      </header>
      <form onSubmit={(event) => void submit(event)}>
        <div className="operations-page__form-grid">
          <Field id="schedule-package-kind" label="Package kind">
            <NativeSelect
              value={packageKind}
              disabled={busy}
              onChange={(event) => {
                const kind = event.target.value as 'formula' | 'cask'
                setPackageKind(kind)
                if (kind === 'cask') {
                  setOperation('homebrew-uninstall')
                  setCaskUpgradePolicy('skip-self-updating')
                }
              }}
            >
              <NativeSelectOption value="formula">Formula</NativeSelectOption>
              <NativeSelectOption value="cask">Cask</NativeSelectOption>
            </NativeSelect>
          </Field>
          <Field id="schedule-operation" label="Operation">
            <NativeSelect
              value={operation}
              disabled={busy}
              onChange={(event) => {
                const next = event.target.value as typeof operation
                setOperation(next)
                if (packageKind === 'cask' && next === 'homebrew-upgrade')
                  setCaskUpgradePolicy('skip-self-updating')
              }}
            >
              {packageKind === 'formula' ? (
                <>
                  <NativeSelectOption value="homebrew-install">
                    Install
                  </NativeSelectOption>
                  <NativeSelectOption value="homebrew-upgrade">
                    Upgrade
                  </NativeSelectOption>
                </>
              ) : null}
              {packageKind === 'cask' ? (
                <NativeSelectOption value="homebrew-upgrade">
                  Upgrade
                </NativeSelectOption>
              ) : null}
              <NativeSelectOption value="homebrew-uninstall">
                Uninstall
              </NativeSelectOption>
            </NativeSelect>
          </Field>
          {packageKind === 'cask' && operation === 'homebrew-upgrade' ? (
            <Field
              id="schedule-cask-upgrade-policy"
              label="Cask upgrade policy"
            >
              <NativeSelect
                value={caskUpgradePolicy}
                disabled={busy}
                onChange={(event) =>
                  setCaskUpgradePolicy(event.target.value as CaskUpgradePolicy)
                }
              >
                <NativeSelectOption value="skip-self-updating">
                  Skip self-updating casks
                </NativeSelectOption>
                <NativeSelectOption value="include-self-updating">
                  Include self-updating casks
                </NativeSelectOption>
              </NativeSelect>
            </Field>
          ) : null}
          <Field
            id="schedule-package"
            label="Package identity"
            hint={mayAddTap ? undefined : newTapHint}
          >
            <Input
              value={identity}
              disabled={busy}
              required
              onChange={(event) => setIdentity(event.target.value)}
            />
          </Field>
          <Field
            id="schedule-not-before"
            label="Window opens (viewer local time)"
          >
            <Input
              type="datetime-local"
              value={notBefore}
              disabled={busy}
              required
              onChange={(event) => setNotBefore(event.target.value)}
            />
          </Field>
          <Field
            id="schedule-not-after"
            label="Window closes (viewer local time)"
          >
            <Input
              type="datetime-local"
              value={notAfter}
              disabled={busy}
              required
              onChange={(event) => setNotAfter(event.target.value)}
            />
          </Field>
          <Field
            id="schedule-target-mode"
            label="Target selection"
            hint="Choose Macs only. A group that includes Linux devices cannot run a scheduled operation."
          >
            <NativeSelect
              value={targetMode}
              disabled={busy}
              onChange={(event) =>
                setTargetMode(event.target.value as 'endpoints' | 'group')
              }
            >
              <NativeSelectOption value="endpoints">
                Select devices
              </NativeSelectOption>
              <NativeSelectOption value="group">
                Saved group revision
              </NativeSelectOption>
            </NativeSelect>
          </Field>
        </div>
        {targetMode === 'endpoints' ? (
          <fieldset disabled={busy}>
            <legend>Frozen device selection</legend>
            <div className="operations-page__form-grid">
              <Field id="schedule-endpoint-search" label="Search devices">
                <Input
                  value={endpointSearchDraft}
                  onChange={(event) =>
                    setEndpointSearchDraft(event.target.value)
                  }
                  onKeyDown={(event) => {
                    if (event.key === 'Enter') {
                      event.preventDefault()
                      onEndpointSearch(endpointSearchDraft.trim())
                    }
                  }}
                />
              </Field>
              <Button
                variant="outline"
                type="button"
                disabled={endpointState === 'loading'}
                onClick={() => onEndpointSearch(endpointSearchDraft.trim())}
              >
                Search devices
              </Button>
            </div>
            {selected.length > 0 ? (
              <div role="status">
                <p>
                  {selected.length} device{selected.length === 1 ? '' : 's'}{' '}
                  selected. The exact IDs remain shown when you search or load
                  more.
                </p>
                <ul>
                  {selected.map((id) => (
                    <li key={id}>
                      <IdentifierCopy
                        variant="ghost"
                        label="device ID"
                        value={id}
                      />{' '}
                      <Button
                        variant="outline"
                        type="button"
                        onClick={() =>
                          setSelected((current) =>
                            current.filter((value) => value !== id),
                          )
                        }
                      >
                        Remove
                      </Button>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {endpointState === 'loading' && activeDevices.length === 0 ? (
              <Skeleton label="Loading scheduled devices" />
            ) : null}
            {endpointState === 'failed' && endpointMessage ? (
              <ErrorState
                message={
                  'Device selection unavailable' + '. ' + endpointMessage
                }
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={onRetryEndpoints}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            {endpointState === 'partial-failed' && endpointMessage ? (
              <ErrorState
                message={'Device selection is partial' + '. ' + endpointMessage}
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={onRetryEndpoints}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            {endpointState === 'ready' && activeDevices.length === 0 ? (
              <EmptyState
                title="No active Macs found"
                description="Try another search or choose a group of Macs. Linux formula changes cannot be scheduled. Open the device’s Software tab to change one formula."
              />
            ) : null}
            {activeDevices.length > 0 ? (
              <EntityPicker
                label="Scheduled devices"
                entityKind="device"
                options={activeDevices.map((device) => ({
                  kind: 'device',
                  identifier: device.id,
                  name: device.name,
                  serialNumber: device.facts?.serialNumber ?? null,
                  context: device.liveness ?? 'Liveness unavailable',
                }))}
                selectedIdentifiers={selected}
                onChange={setSelected}
                validateIdentifier={validateUUIDIdentifier}
                disabled={busy}
                allowPaste={false}
              />
            ) : null}
            {hasMoreEndpoints ? (
              <Button
                variant="outline"
                type="button"
                disabled={endpointLoadingMore || endpointState === 'loading'}
                onClick={onLoadMoreEndpoints}
              >
                {endpointLoadingMore
                  ? 'Loading more devices…'
                  : 'Load more devices'}
              </Button>
            ) : null}
          </fieldset>
        ) : null}
        {targetMode === 'group' ? (
          <fieldset disabled={busy}>
            <legend>Frozen saved group revision</legend>
            <div className="operations-page__form-grid">
              <Field id="schedule-group-search" label="Search saved groups">
                <Input
                  value={groupSearchDraft}
                  onChange={(event) => setGroupSearchDraft(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter') {
                      event.preventDefault()
                      setGroupSearch(groupSearchDraft.trim())
                    }
                  }}
                />
              </Field>
              <Button
                variant="outline"
                type="button"
                disabled={groupState === 'loading'}
                onClick={() => setGroupSearch(groupSearchDraft.trim())}
              >
                Search groups
              </Button>
            </div>
            {groupState === 'loading' && groups.length === 0 ? (
              <Skeleton label="Loading saved groups for scheduling" />
            ) : null}
            {groupState === 'failed' ? (
              <ErrorState
                message={
                  'Saved groups unavailable' +
                  '. ' +
                  'Saved groups could not be loaded. Retry when ready.'
                }
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void loadGroups()}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            {groupState === 'partial-failed' ? (
              <ErrorState
                message={
                  'Saved groups are partial' +
                  '. ' +
                  'More saved groups could not be loaded. The exact revisions already shown remain available.'
                }
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      void loadGroups(true, groupCursor ?? undefined)
                    }
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            {groupState === 'ready' && groups.length === 0 ? (
              <EmptyState
                title="No saved groups"
                description="Create a saved group in Fleet or change the search."
              />
            ) : null}
            {groups.length > 0 ? (
              <SavedGroupPicker
                label="Exact group revision"
                groups={groups}
                selected={selectedGroupID}
                onChange={setSelectedGroupID}
                disabled={busy}
              />
            ) : null}
            {groupCursor !== null ? (
              <Button
                variant="outline"
                type="button"
                disabled={groupState === 'loading'}
                onClick={() => void loadGroups(true, groupCursor)}
              >
                Load more groups
              </Button>
            ) : null}
          </fieldset>
        ) : null}
        <div className="operations-page__form-actions">
          <Button
            type="submit"
            disabled={
              busy ||
              (targetMode === 'endpoints' && selected.length === 0) ||
              (targetMode === 'group' && selectedGroup === undefined)
            }
          >
            {busy ? 'Creating schedule…' : 'Create schedule'}
          </Button>
          {message ? (
            <p role={message === 'Schedule created.' ? 'status' : 'alert'}>
              {message}
            </p>
          ) : null}
        </div>
      </form>
    </Panel>
  )
}

function ScheduleFilters({
  filters,
  busy,
  onApply,
}: {
  readonly filters: OperationScheduleFilters
  readonly busy: boolean
  readonly onApply: (filters: OperationScheduleFilters) => void
}) {
  const [search, setSearch] = useAppliedDraft(filters.search ?? '')
  const [state, setState] = useAppliedDraft(filters.state ?? '')
  useEffect(() => {
    const next = search.trim()
    if (next === (filters.search ?? '')) return
    const timer = window.setTimeout(
      () =>
        onApply({
          ...filters,
          search: next === '' ? undefined : next,
          cursor: undefined,
        }),
      250,
    )
    return () => window.clearTimeout(timer)
  }, [filters, onApply, search])
  return (
    <FilterBar
      label="Operation schedule controls"
      activeFilters={[
        ...(search.trim() === ''
          ? []
          : [
              {
                key: 'search',
                label: `Search: ${search.trim()}`,
                onRemove: () => setSearch(''),
              },
            ]),
        ...(state === ''
          ? []
          : [
              {
                key: 'state',
                label: `State: ${state}`,
                onRemove: () => {
                  setState('')
                  onApply({ ...filters, state: undefined, cursor: undefined })
                },
              },
            ]),
      ]}
      onClear={() => {
        setSearch('')
        setState('')
        onApply({
          sort: filters.sort ?? 'createdAt',
          direction: filters.direction ?? 'desc',
        })
      }}
    >
      <Field id="schedule-search" label="Search schedules">
        <Input
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
      </Field>
      <Field id="schedule-state" label="State">
        <NativeSelect
          value={state}
          disabled={busy}
          onChange={(event) => {
            const next = event.target.value
            setState(next)
            onApply({
              ...filters,
              state: next === '' ? undefined : (next as OperationScheduleState),
              cursor: undefined,
            })
          }}
        >
          <NativeSelectOption value="">All states</NativeSelectOption>
          <NativeSelectOption value="pending">Pending</NativeSelectOption>
          <NativeSelectOption value="materialized">
            Materialised
          </NativeSelectOption>
          <NativeSelectOption value="failed">Failed</NativeSelectOption>
          <NativeSelectOption value="cancelled">Cancelled</NativeSelectOption>
          <NativeSelectOption value="expired">Expired</NativeSelectOption>
        </NativeSelect>
      </Field>
    </FilterBar>
  )
}

function scheduleQueryKey(filters: OperationScheduleFilters): string {
  return JSON.stringify({
    search: filters.search ?? '',
    state: filters.state ?? '',
    sort: filters.sort ?? 'createdAt',
    direction: filters.direction ?? 'desc',
  })
}
function mergeSchedules(
  current: readonly OperationScheduleSummary[],
  incoming: readonly OperationScheduleSummary[],
): readonly OperationScheduleSummary[] {
  const byID = new Map(current.map((item) => [item.id, item]))
  for (const item of incoming) byID.set(item.id, item)
  return [...byID.values()]
}
function mergeGroups(
  current: readonly DeviceGroup[],
  incoming: readonly DeviceGroup[],
): readonly DeviceGroup[] {
  const byID = new Map(current.map((item) => [item.id, item]))
  for (const item of incoming) if (!byID.has(item.id)) byID.set(item.id, item)
  return [...byID.values()]
}
function scheduleTone(
  state: OperationScheduleState,
): 'neutral' | 'success' | 'info' | 'warn' | 'danger' {
  if (state === 'materialized') return 'success'
  if (state === 'pending') return 'info'
  if (state === 'expired') return 'warn'
  if (state === 'failed') return 'danger'
  return 'neutral'
}
function scheduleReason(
  reason: NonNullable<OperationScheduleSummary['terminalReason']>,
): string {
  if (reason === 'creator-authority-unavailable')
    return 'The creator no longer had operation authority when the window opened.'
  if (reason === 'materialization-conflict')
    return 'The operation could not be created for all its fixed targets.'
  if (reason === 'window-expired')
    return 'The window closed before the operation could start.'
  return 'The schedule was cancelled before the operation was created.'
}
