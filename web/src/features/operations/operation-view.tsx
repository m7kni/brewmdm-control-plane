import { outcomeHint, presentation } from '../../lib/homebrew-outcomes'
import { useUnsavedChanges } from '../../components/unsaved-changes'
import type { OperationDeviceReturn } from './activity-links'
import { skippedTargetsNotice } from '../../lib/skipped-targets'
import {
  Button as PublishedButton,
  Input,
  NativeSelect,
  NativeSelectOption,
} from '@m7kni/ui'
import { Link } from 'react-router'
import { SegmentedMeter } from '../../components/segmented-meter'
import { TargetPicker } from '../../components/target-picker'
import { ConfirmWithBlastRadius } from '../../components/confirm-with-blast-radius'
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from 'react'
import {
  Badge,
  ColumnVisibilityMenu,
  EmptyState,
  FactList,
  Field,
  Icon,
  PageHeader,
  Panel,
  PermissionState,
  Table,
  Timestamp,
  type BadgeProps,
  type ColumnVisibilityOption,
  type FactListItem,
  IdentifierCopy,
  IdentifierMenu,
  type TableColumn,
  type TableSort,
} from '../../components'
import { FilterBar, type FilterBarChip } from '../../components/filter-bar'
import { epochSecondsToDate, utcTimestamp } from '../../lib/timestamps'
import { useAppliedDraft } from '../../lib/use-applied-draft'
import { consoleHref } from '../../lib/console-links'
import { allLeftOutText, leftOutText } from '../../lib/left-out-macs'
import {
  createIntentKeyHolder,
  submitWithIntentKey,
} from '../../lib/intent-idempotency-key'
import {
  buildCampaignCreationRequest,
  buildOperationCreationRequest,
  campaignPresentation,
  canCancelOperation,
  canCancelOperationSummary,
  canRetryOperation,
  canRetryOperationTarget,
  caskUpgradePolicyLabel,
  newTapHint,
  newTapRefusal,
  operationErrorMessage,
  operationKindsForPackage,
  operationStatePresentation,
  outputManifestPresentation,
  outputSummaryPresentation,
  retryOperationActionLabel,
  singleOperationDeviceLimit,
  targetOutcomeEvidence,
  terminalDispositionPresentation,
  tooManyDevicesRefusal,
} from './operation-presentation'
import type {
  FailureCause,
  FailureGroup,
  CampaignV1,
  OperationDetailV1,
  CaskUpgradePolicy,
  OperationKind,
  ClosedTap,
  OperationListFilters,
  OperationListSort,
  OperationSummaryV1,
  OperationTargetListFilters,
  OperationTargetListSort,
  OperationTargetV1,
  OperationTransitionEvidenceV1,
  OperationsApiClient,
  PackageKind,
} from './operations-api'

export type ViewLoadState = 'loading' | 'ready' | 'failed' | 'not-found'
export type EndpointSelectionState =
  'idle' | 'loading' | 'ready' | 'failed' | 'partial-failed'

export const defaultOperationColumnKeys = [
  'operationId',
  'state',
  'createdAt',
  'targetCounts',
  'creator',
] as const

export type OperationColumnKey = (typeof defaultOperationColumnKeys)[number]

export const operationColumnLabels: Record<OperationColumnKey, string> = {
  operationId: 'Operation',
  state: 'State',
  createdAt: 'Created',
  targetCounts: 'Targets',
  creator: 'Actions',
}

export function operationColumnsFromSearchParams(
  parameters: URLSearchParams,
): readonly OperationColumnKey[] {
  const raw = parameters.get('columns')
  if (raw === null) return defaultOperationColumnKeys
  const columns = raw
    .split(',')
    .filter((key): key is OperationColumnKey =>
      defaultOperationColumnKeys.includes(key as OperationColumnKey),
    )
  return columns.length === 0
    ? defaultOperationColumnKeys
    : [...new Set(columns)]
}

export function operationColumnsToSearchParams(
  columns: readonly OperationColumnKey[],
  current = new URLSearchParams(),
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  if (
    columns.length === defaultOperationColumnKeys.length &&
    columns.every(
      (column, index) => column === defaultOperationColumnKeys[index],
    )
  )
    parameters.delete('columns')
  else parameters.set('columns', columns.join(','))
  return parameters
}

/**
 * The columns the table renders: the primary Operation column never hides, so
 * a URL or saved view that omits it still shows it, and the visible CSV
 * carries it too.
 */
export function renderedOperationColumnKeys(
  columns: readonly OperationColumnKey[],
): readonly OperationColumnKey[] {
  return columns.includes('operationId') ? columns : ['operationId', ...columns]
}

export function toggleOperationColumn(
  columns: readonly OperationColumnKey[],
  key: OperationColumnKey,
): readonly OperationColumnKey[] {
  if (columns.includes(key))
    return columns.length === 1
      ? columns
      : columns.filter((column) => column !== key)
  return [...columns, key]
}

export function OperationsPermissionDenied({
  title = 'Operations',
}: {
  readonly title?: string
}) {
  return (
    <div className="console-page">
      <PageHeader eyebrow="Activity" title={title} />
      <PermissionState capability="operations.read" />
    </div>
  )
}

export function OperationNotFound({
  returnLink,
}: {
  readonly returnLink: ReactNode
}) {
  return (
    <div className="console-page">
      <PageHeader eyebrow="Activity" title="Operation detail" />
      <EmptyState
        title="Operation not found"
        description="This operation is not available in the current console view."
        action={returnLink}
      />
    </div>
  )
}

function OperationListProgress({
  operation,
  operationListQuery,
}: {
  readonly operation: OperationSummaryV1
  readonly operationListQuery?: string
}) {
  const counts = operation.targetCounts
  const pending =
    counts.queued + counts.offered + counts.acknowledged + counts.running
  const unrun =
    counts.cancelled + counts.targetAuthorityRevoked + counts.expired
  const summary = (
    <>
      {counts.succeeded} succeeded ·{' '}
      {counts.failed === 0 ? (
        '0 failed'
      ) : (
        <Link
          className="ui-inline-link"
          to={`/activity/operations/${encodeURIComponent(operation.operationId)}?state=failed`}
          state={{ operationListQuery }}
        >
          {counts.failed} failed
          <span className="sr-only">
            {' '}
            · View failed devices for {operation.operation.target.identity}
          </span>
        </Link>
      )}{' '}
      · {pending} pending{unrun > 0 ? ` · ${unrun} not run` : null}
    </>
  )
  // Finished failures have no further progress breakdown. The link opens the
  // existing filtered evidence, including each failed device and its cause.
  if (!pending && !unrun && counts.failed > 0) return summary
  return (
    <details className="operation-list-progress">
      <summary>{summary}</summary>
      <OperationTargetProgress operation={operation} />
    </details>
  )
}

export function OperationsTable({
  items,
  mayCancel,
  busy,
  onCancel,
  sort,
  onSortChange,
  visibleColumnKeys = defaultOperationColumnKeys,
  operationListQuery,
}: {
  readonly items: readonly OperationSummaryV1[]
  readonly mayCancel: boolean
  readonly busy: boolean
  readonly onCancel: (operation: OperationSummaryV1) => void
  readonly sort: TableSort<OperationListSort>
  readonly onSortChange: (sort: TableSort<OperationListSort>) => void
  readonly visibleColumnKeys?: readonly OperationColumnKey[]
  readonly operationListQuery?: string
}) {
  const columns: readonly TableColumn<OperationSummaryV1, OperationListSort>[] =
    [
      {
        key: 'operationId',
        header: 'Operation',
        primary: true,
        render: (operation) => (
          <div className="operation-list-name">
            <Link
              className="operations-page__link operations-page__operation-name"
              to={`/activity/operations/${encodeURIComponent(operation.operationId)}`}
              state={{ operationListQuery }}
            >
              <span>
                {operationLabel(operation.operation.kind)}{' '}
                <span className="ui-machine-value">
                  {operation.operation.target.identity}
                </span>
              </span>
            </Link>
            <IdentifierMenu
              subject="Operation"
              ids={[
                { label: 'operation ID', value: operation.operationId },
                ...(operation.campaign
                  ? [
                      {
                        label: 'campaign ID',
                        value: operation.campaign.campaignId,
                      },
                    ]
                  : []),
                ...(operation.targetGroup
                  ? [
                      {
                        label: 'group ID',
                        value: operation.targetGroup.groupId,
                      },
                    ]
                  : []),
              ]}
            />
            {operation.campaign === undefined ? null : (
              <Link
                to={`/activity/campaigns/${encodeURIComponent(operation.campaign.campaignId)}`}
                state={{ operationListQuery }}
              >
                Campaign-managed — stage{' '}
                <span className="ui-machine-value">
                  {operation.campaign.stageNumber}
                </span>{' '}
                · batch{' '}
                <span className="ui-machine-value">
                  {operation.campaign.batchNumber}
                </span>
              </Link>
            )}
          </div>
        ),
        sortKey: 'packageIdentity',
      },
      {
        key: 'state',
        header: 'State',
        render: (operation) => <OperationStateBadge operation={operation} />,
      },
      {
        key: 'createdAt',
        header: 'Created',
        render: (operation) => (
          <Timestamp
            value={{ kind: 'unix-seconds', value: operation.createdAt }}
          />
        ),
        sortKey: 'createdAt',
        initialDirection: 'descending',
      },
      {
        key: 'targetCounts',
        header: 'Targets',
        render: (operation) => (
          <OperationListProgress
            operation={operation}
            operationListQuery={operationListQuery}
          />
        ),
      },
      {
        key: 'creator',
        header: 'Actions',
        render: (operation) =>
          mayCancel && canCancelOperationSummary(operation) ? (
            <PublishedButton
              variant="outline"
              size="sm"
              onClick={() => onCancel(operation)}
              disabled={busy}
            >
              Cancel
            </PublishedButton>
          ) : (
            '—'
          ),
      },
    ]

  // The primary column carries the row's identity and never hides.
  const visibleColumns = columns.filter(
    (column) =>
      column.primary === true ||
      visibleColumnKeys.includes(column.key as OperationColumnKey),
  )

  return (
    <Table
      caption="Recorded operations"
      columns={visibleColumns}
      rows={items}
      rowKey={(operation) => operation.operationId}
      sort={sort}
      busy={busy}
      onSortChange={onSortChange}
      stickyHeader
      layout="cards"
    />
  )
}

/** The Columns menu over the URL-backed column choice, so a view stays shareable. */
export function OperationColumnsMenu({
  visibleColumnKeys,
  onChange,
}: {
  readonly visibleColumnKeys: readonly OperationColumnKey[]
  readonly onChange: (columns: readonly OperationColumnKey[]) => void
}) {
  const options: readonly ColumnVisibilityOption[] =
    defaultOperationColumnKeys.map((key) => ({
      key,
      label: operationColumnLabels[key],
      visible: key === 'operationId' || visibleColumnKeys.includes(key),
      hideable:
        key !== 'operationId' &&
        !(visibleColumnKeys.length === 1 && visibleColumnKeys.includes(key)),
    }))
  return (
    <ColumnVisibilityMenu
      options={options}
      onChange={(key) =>
        onChange(
          toggleOperationColumn(visibleColumnKeys, key as OperationColumnKey),
        )
      }
    />
  )
}

export function OperationFilters({
  filters,
  busy,
  onApply,
}: {
  readonly filters: OperationListFilters
  readonly busy: boolean
  readonly onApply: (filters: OperationListFilters) => void
}) {
  const [showFilters, setShowFilters] = useState(false)
  const [state, setState] = useAppliedDraft(filters.state ?? '')
  const [endpointId, setEndpointID] = useAppliedDraft(filters.endpointId ?? '')
  const [from, setFrom] = useAppliedDraft(toLocalDateTime(filters.from))
  const [to, setTo] = useAppliedDraft(toLocalDateTime(filters.to))
  const [packageSearch, setPackageSearch] = useAppliedDraft(
    filters.search ?? '',
  )

  const apply = useCallback(
    (next: Partial<OperationListFilters>) => {
      onApply({
        ...filters,
        ...next,
        cursor: undefined,
      })
    },
    [filters, onApply],
  )

  function clear() {
    setState('')
    setEndpointID('')
    setFrom('')
    setTo('')
    setPackageSearch('')
    onApply({ sort: 'createdAt', direction: 'desc' })
  }

  useEffect(() => {
    const search = packageSearch.trim()
    if (search === (filters.search ?? '')) return
    const timer = window.setTimeout(
      () => apply({ search: search === '' ? undefined : search }),
      250,
    )
    return () => window.clearTimeout(timer)
  }, [apply, filters.search, packageSearch])

  const activeFilters: readonly FilterBarChip[] = (
    [
      state === ''
        ? undefined
        : {
            key: 'state',
            label: `State: ${state === 'completed-with-failures' ? 'Completed with failures' : state}`,
            onRemove: () => {
              setState('')
              apply({ state: undefined })
            },
          },
      filters.completedBy === undefined
        ? undefined
        : {
            key: 'completedBy',
            label: `Completed in the 24 hours to ${filters.completedBy}`,
            onRemove: () => apply({ completedBy: undefined }),
          },
      endpointId.trim() === ''
        ? undefined
        : {
            key: 'endpointId',
            label: `Device: ${endpointId.trim()}`,
            onRemove: () => {
              setEndpointID('')
              apply({ endpointId: undefined })
            },
          },
      from === ''
        ? undefined
        : {
            key: 'from',
            label: 'Created from ' + from.replace('T', ' '),
            onRemove: () => {
              setFrom('')
              apply({ from: undefined })
            },
          },
      to === ''
        ? undefined
        : {
            key: 'to',
            label: 'Created before ' + to.replace('T', ' '),
            onRemove: () => {
              setTo('')
              apply({ to: undefined })
            },
          },
      packageSearch.trim() === ''
        ? undefined
        : {
            key: 'search',
            label: `Package: ${packageSearch.trim()}`,
            onRemove: () => setPackageSearch(''),
          },
    ] as readonly (FilterBarChip | undefined)[]
  ).filter((filter): filter is FilterBarChip => filter !== undefined)

  function leaveDateTimeField(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key !== 'Tab') return
    const form = event.currentTarget.form
    if (form === null) return
    const controls = Array.from(form.elements).filter(
      (control): control is HTMLElement =>
        control instanceof HTMLElement &&
        !('disabled' in control && control.disabled),
    )
    const current = controls.indexOf(event.currentTarget)
    const next = controls[current + (event.shiftKey ? -1 : 1)]
    if (next === undefined) return
    event.preventDefault()
    next.focus()
  }

  return (
    <div className="operations-page__filters">
      <PublishedButton
        className="operations-page__toggle-filters"
        variant="outline"
        type="button"
        aria-expanded={showFilters}
        onClick={() => setShowFilters((open) => !open)}
      >
        Operation filters
        {activeFilters.length ? ` (${activeFilters.length})` : ''}{' '}
        <Icon name={showFilters ? 'caret-up' : 'caret-down'} size={16} />
      </PublishedButton>
      <FilterBar
        label="Operation list controls"
        activeFilters={activeFilters}
        onClear={clear}
      >
        <div className="operations-page__filter-grid">
          <Field id="operation-filter-state" label="State">
            <NativeSelect
              value={state}
              disabled={busy}
              onChange={(event) => {
                const next = event.target.value
                setState(next)
                apply({
                  state:
                    next === ''
                      ? undefined
                      : (next as OperationListFilters['state']),
                })
              }}
            >
              <NativeSelectOption value="">All states</NativeSelectOption>
              <NativeSelectOption value="active">Active</NativeSelectOption>
              <NativeSelectOption value="cancelled">
                Cancelled
              </NativeSelectOption>
              <NativeSelectOption value="terminal">Complete</NativeSelectOption>
              <NativeSelectOption value="completed-with-failures">
                Completed with failures
              </NativeSelectOption>
            </NativeSelect>
          </Field>
          <details
            className="operations-page__endpoint-filter"
            name="operation-list-filters"
          >
            <summary>
              Target device{endpointId === '' ? '' : ' (1 selected)'}
            </summary>
            <TargetPicker
              label="Target device"
              kind="device"
              activeOnly={false}
              single
              selected={endpointId === '' ? [] : [endpointId]}
              disabled={busy}
              onChange={(ids) => {
                const next = ids[0] ?? ''
                setEndpointID(next)
                apply({ endpointId: next || undefined })
              }}
            />
          </details>
          <details
            data-console-menu
            name="operation-list-filters"
            className="operations-page__dates"
          >
            <summary>Date range</summary>
            <div>
              <Field id="operation-filter-from" label="Created from">
                <input
                  type="datetime-local"
                  value={from}
                  disabled={busy}
                  onChange={(event) => {
                    const next = event.target.value
                    setFrom(next)
                    apply({
                      from:
                        next === '' ? undefined : new Date(next).toISOString(),
                    })
                  }}
                  onKeyDown={leaveDateTimeField}
                />
              </Field>
              <Field id="operation-filter-to" label="Created before">
                <input
                  type="datetime-local"
                  value={to}
                  disabled={busy}
                  onChange={(event) => {
                    const next = event.target.value
                    setTo(next)
                    apply({
                      to:
                        next === '' ? undefined : new Date(next).toISOString(),
                    })
                  }}
                  onKeyDown={leaveDateTimeField}
                />
              </Field>
            </div>
          </details>
          <Field id="operation-filter-package" label="Package identity">
            <input
              value={packageSearch}
              autoComplete="off"
              onChange={(event) => setPackageSearch(event.target.value)}
            />
          </Field>
        </div>
      </FilterBar>
    </div>
  )
}

export function OperationCreatePanel({
  api,
  enabled,
  mayAddTap = true,
  busy,
  open,
  onCreate,
  initialTargetEndpointIDs,
  inventoryUpgrade,
  operationListQuery,
}: {
  readonly api: OperationsApiClient
  readonly enabled: boolean
  readonly mayAddTap?: boolean
  readonly busy: boolean
  /** False while the dialog is closed but still mounted: nothing is read. */
  readonly open: boolean
  readonly onCreate: () => Promise<void>
  readonly initialTargetEndpointIDs?: readonly string[]
  readonly inventoryUpgrade?: {
    readonly kind: PackageKind
    readonly identity: string
    readonly installed: string
    readonly target: string
    readonly deviceId: string
  }
  readonly operationListQuery?: string
}) {
  const intentKey = useRef(createIntentKeyHolder())
  const [packageKind, setPackageKind] = useState<PackageKind>(
    inventoryUpgrade?.kind ?? 'formula',
  )
  const [operationKind, setOperationKind] = useState<OperationKind>(
    inventoryUpgrade ? 'homebrew-upgrade' : 'homebrew-install',
  )
  const [caskUpgradePolicy, setCaskUpgradePolicy] = useState<
    CaskUpgradePolicy | undefined
  >()
  const [packageIdentity, setPackageIdentity] = useState(
    inventoryUpgrade?.identity ?? '',
  )
  const [targetEndpointIds, setTargetEndpointIds] = useState<readonly string[]>(
    initialTargetEndpointIDs ?? [],
  )
  const [message, setMessage] = useState<string | null>(null)
  const [packageError, setPackageError] = useState<string | null>(null)
  const [leftOut, setLeftOut] = useState<string | null>(null)
  const [createdOperationID, setCreatedOperationID] = useState<string | null>(
    null,
  )
  const [createdCampaignID, setCreatedCampaignID] = useState<string | null>(
    null,
  )
  const [confirmingMany, setConfirmingMany] = useState(false)
  const [selectingAll, setSelectingAll] = useState(false)
  const [groupSizes, setGroupSizes] = useState<ReadonlyMap<
    string,
    number
  > | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [targetMode, setTargetMode] = useState<'endpoints' | 'group'>(
    'endpoints',
  )
  const [selectedGroupID, setSelectedGroupID] = useState('')
  // The revisions the group picker is showing right now (null while it is
  // closed, loading or failed). The revision sent on Create is read from here at
  // render, never remembered from the moment of selection, so it is always the
  // revision displayed for the selected group.
  const [groupRevisions, setGroupRevisions] = useState<ReadonlyMap<
    string,
    number
  > | null>(null)
  const selectedGroupRevision =
    selectedGroupID === ''
      ? null
      : (groupRevisions?.get(selectedGroupID) ?? null)
  const options = JSON.stringify([
    packageKind,
    operationKind,
    caskUpgradePolicy,
    targetMode,
  ])
  const [savedOptions, setSavedOptions] = useState(options)
  const [savedIdentity, setSavedIdentity] = useState(packageIdentity)
  const [initialTargets, setInitialTargets] = useState(
    initialTargetEndpointIDs ?? [],
  )
  useUnsavedChanges(
    options !== savedOptions ||
      packageIdentity !== savedIdentity ||
      selectedGroupID !== '' ||
      targetEndpointIds.length !== initialTargets.length ||
      targetEndpointIds.some((id, index) => id !== initialTargets[index]),
  )
  const disabled = busy || submitting || !enabled
  // For a group this is its member count. The server leaves some members out,
  // so only it knows whether the rest fit one operation.
  const deviceCount =
    targetMode === 'endpoints'
      ? targetEndpointIds.length
      : (groupSizes?.get(selectedGroupID) ?? 0)
  const many = deviceCount > singleOperationDeviceLimit
  const caskUpgrade =
    packageKind === 'cask' && operationKind === 'homebrew-upgrade'
  const mayBecomeCampaign = many
  const confirmAction = `${operationLabel(operationKind)} ${
    targetMode === 'endpoints'
      ? `on ${deviceCount.toLocaleString('en-GB')} devices`
      : `for ${deviceCount.toLocaleString('en-GB')} group members`
  }`
  const kinds = operationKindsForPackage(packageKind)
  const canSubmit =
    enabled &&
    !busy &&
    !submitting &&
    !selectingAll &&
    packageIdentity.trim() !== '' &&
    (packageKind !== 'cask' ||
      operationKind !== 'homebrew-upgrade' ||
      caskUpgradePolicy !== undefined) &&
    (targetMode === 'endpoints'
      ? targetEndpointIds.length > 0
      : selectedGroupID !== '' && selectedGroupRevision !== null)

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!canSubmit) return
    if (mayBecomeCampaign) setConfirmingMany(true)
    else void create()
  }

  async function create() {
    if (!canSubmit) return
    setSubmitting(true)
    setMessage(null)
    setPackageError(null)
    setLeftOut(null)
    setCreatedOperationID(null)
    setCreatedCampaignID(null)
    try {
      const explicit = buildOperationCreationRequest({
        packageKind,
        operationKind,
        caskUpgradePolicy,
        packageIdentity: packageIdentity.trim(),
        targetEndpointIds,
      })
      const body =
        targetMode === 'group' && selectedGroupRevision !== null
          ? {
              schemaVersion: 1 as const,
              operation: explicit.operation,
              targetGroup: {
                groupId: selectedGroupID,
                revision: selectedGroupRevision,
              },
            }
          : explicit
      const campaign = mayBecomeCampaign
        ? buildCampaignCreationRequest(body)
        : null
      await completeOperationListMutation(async () => {
        // A large group is offered as one operation first, because the server
        // alone knows how many members can run it. Both routes take one key.
        const send = (key: string): Promise<OperationDetailV1 | CampaignV1> => {
          if (campaign === null) return api.createOperation(body, key)
          if (targetMode === 'endpoints')
            return api.createCampaign(campaign, key)
          return api.createOperation(body, key).catch((error: unknown) => {
            if (tooManyDevicesRefusal(error, deviceCount) === null) throw error
            return api.createCampaign(campaign, key)
          })
        }
        const created = await submitWithIntentKey(
          intentKey.current,
          JSON.stringify(campaign ?? body),
          send,
        )
        setSavedOptions(options)
        setInitialTargets([])
        setPackageIdentity('')
        setSavedIdentity('')
        setTargetEndpointIds([])
        setSelectedGroupID('')
        if ('campaignId' in created) setCreatedCampaignID(created.campaignId)
        else setCreatedOperationID(created.operationId)
        setLeftOut(leftOutText(created.leftOut))
      }, onCreate)
    } catch (error) {
      const targetError = allLeftOutText(error)
      const tapError =
        targetError === null
          ? newTapRefusal(error, operationKind, packageIdentity)
          : null
      if (tapError !== null) setPackageError(tapError)
      else
        setMessage(
          targetError ??
            (many ? tooManyDevicesRefusal(error, deviceCount) : null) ??
            operationErrorMessage(error, 'create'),
        )
    } finally {
      setSubmitting(false)
      setConfirmingMany(false)
    }
  }

  return (
    <form className="ui-form-grid" onSubmit={submit}>
      {inventoryUpgrade &&
      targetMode === 'endpoints' &&
      targetEndpointIds.length === 1 &&
      targetEndpointIds[0] === inventoryUpgrade.deviceId &&
      operationKind === 'homebrew-upgrade' &&
      packageKind === inventoryUpgrade.kind &&
      packageIdentity === inventoryUpgrade.identity ? (
        <p>
          Installed: {inventoryUpgrade.installed} · Target:{' '}
          {inventoryUpgrade.target} (last reported by this Mac)
        </p>
      ) : null}
      <Field id="operation-package-kind" label="Package kind">
        <NativeSelect
          value={packageKind}
          disabled={disabled}
          onChange={(event) => {
            const nextKind = event.target.value as PackageKind
            setPackageKind(nextKind)
            setOperationKind(operationKindsForPackage(nextKind)[0]!)
            setCaskUpgradePolicy(undefined)
            setPackageError(null)
          }}
        >
          <NativeSelectOption value="formula">Formula</NativeSelectOption>
          <NativeSelectOption value="cask">Cask</NativeSelectOption>
        </NativeSelect>
      </Field>
      <Field id="operation-kind" label="Operation">
        <NativeSelect
          value={operationKind}
          disabled={disabled}
          onChange={(event) => {
            setOperationKind(event.target.value as OperationKind)
            setCaskUpgradePolicy(undefined)
            setPackageError(null)
          }}
        >
          {kinds.map((kind) => (
            <NativeSelectOption key={kind} value={kind}>
              {operationLabel(kind)}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
      {packageKind === 'cask' && operationKind === 'homebrew-upgrade' ? (
        <Field
          id="operation-cask-upgrade-policy"
          label="Self-updating applications"
          hint="Choose Include to upgrade applications that update themselves. Skip leaves those applications alone."
        >
          <NativeSelect
            value={caskUpgradePolicy ?? ''}
            disabled={disabled}
            onChange={(event) =>
              setCaskUpgradePolicy(
                event.target.value === ''
                  ? undefined
                  : (event.target.value as CaskUpgradePolicy),
              )
            }
          >
            <NativeSelectOption value="">Choose a policy</NativeSelectOption>
            <NativeSelectOption value="skip-self-updating">
              Skip self-updating applications
            </NativeSelectOption>
            <NativeSelectOption value="include-self-updating">
              Include self-updating applications
            </NativeSelectOption>
          </NativeSelect>
        </Field>
      ) : null}
      <Field
        id="operation-package-identity"
        label="Package identity"
        error={packageError ?? undefined}
        hint={
          mayAddTap
            ? 'Use the package identity accepted by the service.'
            : newTapHint
        }
      >
        <Input
          value={packageIdentity}
          disabled={disabled}
          required
          autoComplete="off"
          onChange={(event) => {
            setPackageIdentity(event.target.value)
            setPackageError(null)
          }}
        />
      </Field>
      <Field
        id="operation-target-mode"
        label="Target selection"
        hint="Choose Macs only. For Linux, open the device’s Software tab to change one formula."
      >
        <NativeSelect
          value={targetMode}
          disabled={disabled}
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
      {targetMode === 'endpoints' ? (
        <TargetPicker
          key="endpoints"
          label="Operation devices"
          kind="device"
          excludeLinux
          active={open}
          allowPaste={false}
          selectAll
          onSelectingAll={setSelectingAll}
          disabled={disabled}
          selected={targetEndpointIds}
          onChange={setTargetEndpointIds}
        />
      ) : (
        <TargetPicker
          key="group"
          label="Target saved group"
          kind="group"
          single
          active={open}
          allowPaste={false}
          disabled={disabled}
          selected={selectedGroupID === '' ? [] : [selectedGroupID]}
          onChange={(ids) => setSelectedGroupID(ids[0] ?? '')}
          onRevisions={setGroupRevisions}
          onMemberCounts={setGroupSizes}
        />
      )}
      {selectingAll ? (
        <p className="operations-page__status" role="status">
          Selecting every device. Wait before you create.
        </p>
      ) : null}
      {createdOperationID === null ? null : (
        <p className="operations-page__status" role="status">
          Operation recorded by the service. This is not a device result.{' '}
          <Link
            to={`/activity/operations/${encodeURIComponent(createdOperationID)}`}
            state={{ operationListQuery }}
          >
            View operation outcomes
          </Link>
        </p>
      )}
      {createdCampaignID === null ? null : (
        <p className="operations-page__status" role="status">
          Campaign recorded by the service. This is not a device result.{' '}
          <Link
            to={`/activity/campaigns/${encodeURIComponent(createdCampaignID)}`}
            state={{ operationListQuery }}
          >
            View campaign progress
          </Link>
        </p>
      )}
      {leftOut === null ? null : (
        <p className="operations-page__status" role="status">
          {leftOut}
        </p>
      )}
      {message ? (
        <p className="operations-page__status" role="alert">
          {message}
        </p>
      ) : null}
      <footer className="ui-form-actions">
        <PublishedButton type="submit" disabled={!canSubmit}>
          {submitting ? 'Creating operation…' : 'Create operation'}
        </PublishedButton>
      </footer>
      <ConfirmWithBlastRadius
        open={confirmingMany}
        title={confirmAction}
        actionLabel={submitting ? 'Creating…' : confirmAction}
        object={{
          kind: packageKind === 'cask' ? 'Cask' : 'Formula',
          name: packageIdentity.trim(),
        }}
        blastRadius={
          targetMode === 'endpoints'
            ? `The ${deviceCount.toLocaleString('en-GB')} devices you selected.`
            : `The ${deviceCount.toLocaleString('en-GB')} members of the saved group. Members this action cannot run on are left out.`
        }
        impact={{
          kind: 'fleet-change',
          description: `${
            caskUpgrade && caskUpgradePolicy !== undefined
              ? `Selected cask upgrade mode (${caskUpgradePolicyLabel(caskUpgradePolicy)}) applies to every batch. `
              : ''
          }${
            targetMode === 'endpoints'
              ? `This is more than ${singleOperationDeviceLimit} devices, so it is sent as one campaign, in batches. From the campaign page, you can cancel before any device starts, or stop remaining batches while running devices finish.`
              : `If more than ${singleOperationDeviceLimit} eligible members can run it, it is sent as one campaign, in batches. From the campaign page, you can cancel before any device starts, or stop remaining batches while running devices finish.`
          }`,
        }}
        portal
        busy={submitting}
        onCancel={() => setConfirmingMany(false)}
        onConfirm={() => void create()}
      />
    </form>
  )
}

export async function completeOperationListMutation<T>(
  mutation: () => Promise<T>,
  reloadActiveQuery: () => Promise<void>,
): Promise<T> {
  const result = await mutation()
  await reloadActiveQuery()
  return result
}

/** Absolute UTC wording for a recorded time, so a fact never depends on the viewer's zone. */
export function absoluteUTC(epochSeconds: number): string {
  return utcTimestamp(epochSecondsToDate(epochSeconds))
}

export function operationFactItems(
  operation: OperationDetailV1,
): readonly FactListItem[] {
  return [
    {
      key: 'operation',
      label: 'Operation',
      value: (
        <>
          {operationLabel(operation.operation.kind)}{' '}
          <span className="ui-machine-value">
            {operation.operation.target.identity}
          </span>
          <IdentifierMenu
            subject="Operation"
            ids={[{ label: 'operation ID', value: operation.operationId }]}
          />
        </>
      ),
    },
    {
      key: 'state',
      label: 'State',
      value: <OperationStateBadge operation={operation} />,
    },
    {
      key: 'created',
      label: 'Created by the operation service',
      value: (
        <Timestamp
          value={{ kind: 'unix-seconds', value: operation.createdAt }}
        />
      ),
    },
    {
      key: 'snapshot',
      label: 'Target snapshot',
      value: (
        <IdentifierCopy
          variant="ghost"
          label="target snapshot digest"
          value={operation.targetSnapshotDigest}
        />
      ),
    },
    {
      key: 'creator',
      label: 'Creator',
      value: (
        <IdentifierCopy
          variant="ghost"
          label="creator identifier"
          value={operationCreatorLabel(operation.creator)}
        />
      ),
    },
    ...(operation.targetGroup === undefined
      ? []
      : [
          {
            key: 'group',
            label: 'Target group',
            value: (
              <>
                {`${operation.targetGroup.name} (revision ${operation.targetGroup.revision}) ${skippedTargetsNotice(operation.targetGroup.skippedTargets)}`.trim()}
                <IdentifierMenu
                  subject="Group"
                  ids={[
                    { label: 'group ID', value: operation.targetGroup.groupId },
                  ]}
                />
              </>
            ),
          },
        ]),
    ...(operation.campaign === undefined
      ? []
      : [
          {
            key: 'campaign',
            label: 'Campaign',
            value: campaignPresentation(operation.campaign),
          },
        ]),
  ]
}

export function OperationStateBadge({
  operation,
}: {
  readonly operation: Pick<OperationSummaryV1, 'state' | 'targetCounts'>
}) {
  const { label, tone } = operationStatePresentation(operation)
  return (
    <Badge dot tone={tone}>
      {label}
    </Badge>
  )
}

export function OperationFacts({
  operation,
}: {
  readonly operation: OperationDetailV1
}) {
  return (
    <FactList label="Operation facts" items={operationFactItems(operation)} />
  )
}

/** Refresh, Retry failed targets, and Cancel only while the server would accept it. */
export function OperationDetailActions({
  operation,
  canCancel,
  canRetry = false,
  busy,
  onCancel,
  onRefresh,
  onRetryFailed,
}: {
  readonly operation: OperationDetailV1
  readonly canCancel: boolean
  readonly canRetry?: boolean
  readonly busy: boolean
  readonly onCancel: () => void
  readonly onRefresh: () => void
  readonly onRetryFailed?: () => void
}) {
  return (
    <div className="operations-page__detail-actions">
      <PublishedButton
        variant="outline"
        size="sm"
        onClick={onRefresh}
        disabled={busy}
      >
        <Icon name="refresh-target" />
        Refresh
      </PublishedButton>
      {canRetry &&
      onRetryFailed !== undefined &&
      canRetryOperation(operation) ? (
        <PublishedButton
          type="button"
          variant="outline"
          size="sm"
          onClick={onRetryFailed}
          disabled={busy}
        >
          {retryOperationActionLabel(operation.targetCounts)}
        </PublishedButton>
      ) : null}
      {canCancelOperation(operation) ? (
        <PublishedButton
          variant="destructive"
          onClick={onCancel}
          disabled={!canCancel || busy}
        >
          Cancel operation
        </PublishedButton>
      ) : null}
    </div>
  )
}

function failureAdvice(cause: FailureCause, kind: PackageKind) {
  return (
    outcomeHint(cause.outcome, cause.platform, kind) ??
    presentation(cause.outcome)
  )
}

export function FailureSummary({
  groups,
  kind,
  canRetry,
}: {
  readonly groups?: readonly FailureGroup[]
  readonly kind: PackageKind
  readonly canRetry: boolean
}) {
  if (!groups?.length) return null
  return (
    <div>
      <h3 className="ui-panel__title">Failures by cause</h3>
      <ul>
        {groups.map((group) => (
          <li key={group.platform + group.outcome}>
            <strong>
              {group.count} {group.count === 1 ? 'device' : 'devices'} (
              {group.platform === 'linux' ? 'Linux' : 'macOS'})
            </strong>{' '}
            · {failureAdvice(group, kind)}
            {canRetry && group.policyUnchanged ? (
              <p>
                The recorded policy is unchanged since the last attempt. Retry
                uses the same command and package. Check the cause first.
              </p>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  )
}

export function OperationDetailPanels({
  operation,
  mayReadFleet,
  deviceReturn,
  canRetry = false,
  targetSort,
  targetBusy,
  retryBusy = false,
  targetControls,
  onTargetSortChange,
  onRetryTarget,
}: {
  readonly operation: OperationDetailV1
  readonly mayReadFleet: boolean
  readonly deviceReturn?: OperationDeviceReturn
  readonly canRetry?: boolean
  readonly targetSort: TableSort<OperationTargetListSort>
  readonly targetBusy: boolean
  readonly retryBusy?: boolean
  readonly targetControls?: ReactNode
  readonly onTargetSortChange: (
    sort: TableSort<OperationTargetListSort>,
  ) => void
  readonly onRetryTarget?: (target: OperationTargetV1) => void
}) {
  return (
    <Panel padding="var(--space-3)" style={{ gap: 'var(--space-2)' }}>
      <h2 className="ui-panel__title">Target outcomes</h2>
      <OperationTargetProgress operation={operation} compact />
      <FailureSummary
        groups={operation.failureGroups}
        kind={operation.operation.target.kind}
        canRetry={canRetry && canRetryOperation(operation)}
      />
      {targetControls}
      <div className="operations-page__outcomes-table">
        <Table
          caption="Operation target outcomes"
          columns={targetColumns(
            operation,
            mayReadFleet,
            deviceReturn,
            canRetry &&
              onRetryTarget !== undefined &&
              canRetryOperation(operation)
              ? { busy: targetBusy || retryBusy, onRetryTarget }
              : undefined,
          )}
          rows={operation.targets}
          rowKey={(target) => target.endpointId}
          empty={
            Object.values(operation.targetCounts).some((count) => count > 0)
              ? 'No recorded targets match this view.'
              : 'This operation has no recorded targets.'
          }
          sort={targetSort}
          busy={targetBusy}
          onSortChange={onTargetSortChange}
          stickyHeader
          layout="cards"
        />
      </div>
    </Panel>
  )
}

const targetColumns = (
  operation: Pick<OperationDetailV1, 'operationId' | 'state'> & {
    readonly operation: Pick<OperationDetailV1['operation'], 'target'>
  },
  mayReadFleet: boolean,
  deviceReturn?: OperationDeviceReturn,
  retry?: {
    readonly busy: boolean
    readonly onRetryTarget: (target: OperationTargetV1) => void
  },
): readonly TableColumn<OperationTargetV1, OperationTargetListSort>[] => [
  {
    key: 'endpointId',
    header: 'Device',
    primary: true,
    render: (target) => (
      <>
        {mayReadFleet ? (
          <Link
            className="operations-page__link"
            aria-label={`View device activity for ${target.endpointName ?? target.endpointId}`}
            state={deviceReturn}
            to={consoleHref(
              'fleet-device',
              { deviceId: target.endpointId },
              {
                tab: 'activity',
                deviceOperationsSearch: operation.operationId,
                returnTo: deviceReturn?.returnTo,
              },
            )}
          >
            {target.endpointName ?? (
              <code className="ui-machine-value">{target.endpointId}</code>
            )}
          </Link>
        ) : (
          <code className="ui-machine-value">{target.endpointId}</code>
        )}
        <IdentifierMenu
          subject="Device"
          ids={[{ label: 'device ID', value: target.endpointId }]}
        />
      </>
    ),
    sortKey: 'endpointId',
  },
  {
    key: 'state',
    header: 'Outcome',
    render: (target) => (
      <div>
        <OperationTargetOutcome target={target} />
        {mayReadFleet ? (
          <Link
            state={deviceReturn}
            to={consoleHref(
              'fleet-device',
              { deviceId: target.endpointId },
              {
                tab: 'software',
                inventorySearch: operation.operation.target.identity,
                inventoryKind: operation.operation.target.kind,
                returnTo: deviceReturn?.returnTo,
              },
            )}
          >
            Check observed state in device software
          </Link>
        ) : null}
      </div>
    ),
  },
  {
    key: 'attemptCount',
    header: 'Attempts',
    render: (target) => (
      <span className="ui-machine-value">{target.attemptCount}</span>
    ),
  },
  {
    key: 'terminalDisposition',
    header: 'Disposition',
    render: (target) => {
      if (target.offerBlockReason === 'missing-bottle') {
        return 'Waiting for a Linux bottle'
      }
      if (target.offerBlockReason === 'policy-unavailable') {
        return 'Waiting for signed policy'
      }
      return targetDispositionBadge(target.terminalDisposition)
    },
  },
  {
    key: 'outputManifest',
    header: 'Diagnostics',
    render: (target) => (
      <div className="operations-page__output">
        <p>{outputManifestPresentation(target.outputManifest)}</p>
        {target.failureCause ? (
          <p>
            {failureAdvice(
              target.failureCause,
              operation.operation.target.kind,
            )}
          </p>
        ) : null}
        {target.outputSummary || !target.failureCause ? (
          <p className="operations-page__muted">
            {outputSummaryPresentation(
              target.outputSummary,
              target.terminalDisposition,
            )}
          </p>
        ) : null}
      </div>
    ),
  },
  ...(retry === undefined
    ? []
    : [
        {
          key: 'outputSummary' as const,
          header: 'Actions',
          label: 'Actions',
          render: (target: OperationTargetV1) =>
            canRetryOperationTarget(operation, target) ? (
              <PublishedButton
                type="button"
                variant="outline"
                size="sm"
                disabled={retry.busy}
                onClick={() => retry.onRetryTarget(target)}
              >
                Retry
              </PublishedButton>
            ) : (
              '—'
            ),
        },
      ]),
]

export function OperationTargetFilters({
  filters,
  busy,
  onApply,
}: {
  readonly filters: OperationTargetListFilters
  readonly busy: boolean
  readonly onApply: (filters: OperationTargetListFilters) => void
}) {
  const [state, setState] = useAppliedDraft(filters.state ?? '')
  const [terminalDisposition, setTerminalDisposition] = useAppliedDraft(
    filters.terminalDisposition ?? '',
  )
  const [search, setSearch] = useAppliedDraft(filters.search ?? '')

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

  const activeFilters: readonly FilterBarChip[] = (
    [
      search.trim() === ''
        ? undefined
        : {
            key: 'search',
            label: `Device: ${search.trim()}`,
            onRemove: () => setSearch(''),
          },
      state === ''
        ? undefined
        : {
            key: 'state',
            label: `State: ${state}`,
            onRemove: () => {
              setState('')
              onApply({ ...filters, state: undefined, cursor: undefined })
            },
          },
      terminalDisposition === ''
        ? undefined
        : {
            key: 'disposition',
            label: `Disposition: ${terminalDispositionPresentation(terminalDisposition as NonNullable<OperationTargetListFilters['terminalDisposition']>)}`,
            onRemove: () => {
              setTerminalDisposition('')
              onApply({
                ...filters,
                terminalDisposition: undefined,
                cursor: undefined,
              })
            },
          },
    ] as readonly (FilterBarChip | undefined)[]
  ).filter((filter): filter is FilterBarChip => filter !== undefined)

  return (
    <FilterBar
      label="Operation target controls"
      activeFilters={activeFilters}
      onClear={() => {
        setSearch('')
        setState('')
        setTerminalDisposition('')
        onApply({ sort: 'endpointId', direction: 'asc' })
      }}
    >
      <div className="operations-page__target-state-filter">
        <Field id="operation-target-filter-state" label="Target state">
          <NativeSelect
            value={state}
            disabled={busy}
            onChange={(event) => {
              const next = event.target.value
              setState(next)
              onApply({
                ...filters,
                state:
                  next === ''
                    ? undefined
                    : (next as OperationTargetListFilters['state']),
                cursor: undefined,
              })
            }}
          >
            <NativeSelectOption value="">All states</NativeSelectOption>
            <NativeSelectOption value="queued">Queued</NativeSelectOption>
            <NativeSelectOption value="offered">Offered</NativeSelectOption>
            <NativeSelectOption value="acknowledged">
              Accepted (acknowledged)
            </NativeSelectOption>
            <NativeSelectOption value="running">Running</NativeSelectOption>
            <NativeSelectOption value="succeeded">
              Completed successfully
            </NativeSelectOption>
            <NativeSelectOption value="failed">Failed</NativeSelectOption>
            <NativeSelectOption value="cancelled">Cancelled</NativeSelectOption>
            <NativeSelectOption value="expired">Expired</NativeSelectOption>
            <NativeSelectOption value="target-authority-revoked">
              Target authority revoked
            </NativeSelectOption>
          </NativeSelect>
        </Field>
      </div>
      <details className="operations-page__advanced-target-filters">
        <summary>Advanced filters</summary>
        <div className="operations-page__advanced-target-grid">
          <Field id="operation-target-filter-search" label="Search device IDs">
            <Input
              value={search}
              disabled={busy}
              autoComplete="off"
              onChange={(event) => setSearch(event.target.value)}
            />
          </Field>
          <Field
            id="operation-target-filter-disposition"
            label="Terminal disposition"
          >
            <NativeSelect
              value={terminalDisposition}
              disabled={busy}
              onChange={(event) => {
                const next = event.target.value
                setTerminalDisposition(next)
                onApply({
                  ...filters,
                  terminalDisposition:
                    next === ''
                      ? undefined
                      : (next as NonNullable<
                          OperationTargetListFilters['terminalDisposition']
                        >),
                  cursor: undefined,
                })
              }}
            >
              <NativeSelectOption value="">All dispositions</NativeSelectOption>
              <NativeSelectOption value="succeeded">
                Completed successfully
              </NativeSelectOption>
              <NativeSelectOption value="failed">Failed</NativeSelectOption>
              <NativeSelectOption value="requester-ended">
                Requester no longer has access
              </NativeSelectOption>
              <NativeSelectOption value="authority-revoked">
                Authority revoked
              </NativeSelectOption>
              <NativeSelectOption value="authority-revoked-postcondition-unavailable">
                Authority revoked, postcondition unavailable
              </NativeSelectOption>
              <NativeSelectOption value="cancelled">
                Cancelled
              </NativeSelectOption>
              <NativeSelectOption value="expired">Expired</NativeSelectOption>
              <NativeSelectOption value="attempts-exhausted">
                Attempts exhausted
              </NativeSelectOption>
              <NativeSelectOption value="policy-changed">
                Policy changed or version ceiling
              </NativeSelectOption>
              <NativeSelectOption value="policy-unavailable">
                Policy unavailable
              </NativeSelectOption>
            </NativeSelect>
          </Field>
        </div>
      </details>
    </FilterBar>
  )
}

export function operationCreatorLabel(
  creator: OperationSummaryV1['creator'],
): string {
  if (creator.kind === 'console-user') return creator.userId
  return `Local UID ${creator.localUser.uid} on ${creator.deviceId}`
}

export function operationLabel(kind: OperationKind): string {
  if (kind === 'homebrew-install') return 'Install'
  if (kind === 'homebrew-upgrade') return 'Upgrade'
  return 'Uninstall'
}

/**
 * The segmented meter covers targets that were offered the operation and are
 * still moving or finished by running. Cancelled, expired and authority-revoked
 * targets never ran, so they stay as counts beside it instead of looking queued.
 */
export function operationMeterCounts(
  counts: OperationSummaryV1['targetCounts'],
) {
  return {
    total:
      counts.queued +
      counts.offered +
      counts.acknowledged +
      counts.running +
      counts.succeeded +
      counts.failed,
    succeeded: counts.succeeded,
    failed: counts.failed,
    exhausted: 0,
    running: counts.acknowledged + counts.running,
  }
}

export function OperationTargetProgress({
  operation,
  compact = false,
}: {
  readonly operation: OperationSummaryV1
  readonly compact?: boolean
}) {
  const counts = operation.targetCounts
  const unrun =
    counts.cancelled + counts.expired + counts.targetAuthorityRevoked
  const mixed = counts.succeeded > 0 && counts.failed + unrun > 0
  const meter = operationMeterCounts(counts)
  const progress =
    meter.total === 0 ||
    (counts.failed > 0 &&
      meter.total === counts.failed + counts.succeeded) ? null : (
      <>
        <p>
          Share of active and finished targets with a result, including failures
        </p>
        <SegmentedMeter
          label={`Target progress for operation ${operation.operationId}`}
          {...meter}
        />
      </>
    )
  return (
    <div className="operations-page__target-summary">
      <p>
        <strong>
          {counts.succeeded} succeeded · {counts.failed} failed
        </strong>{' '}
        · {meter.total - counts.succeeded - counts.failed} pending
      </p>
      {progress === null || !compact ? (
        progress
      ) : (
        <details className="operations-page__target-progress">
          <summary>Progress</summary>
          {progress}
        </details>
      )}
      {counts.queued + counts.offered + counts.acknowledged + counts.running >
      0 ? (
        <p>
          {counts.queued} queued · {counts.offered} offered ·{' '}
          {counts.acknowledged} accepted · {counts.running} running
        </p>
      ) : null}
      {mixed ? (
        <p>
          Partial failure: some targets completed successfully and others did
          not.
        </p>
      ) : null}
      {unrun === 0 ? null : (
        <p>
          <strong className="ui-machine-value">{counts.cancelled}</strong>{' '}
          cancelled ·{' '}
          <strong className="ui-machine-value">{counts.expired}</strong> expired
          ·{' '}
          <strong className="ui-machine-value">
            {counts.targetAuthorityRevoked}
          </strong>{' '}
          authority revoked
        </p>
      )}
    </div>
  )
}

function toLocalDateTime(value: string | undefined): string {
  if (value === undefined) return ''
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return ''
  const offset = date.getTimezoneOffset() * 60_000
  return new Date(date.getTime() - offset).toISOString().slice(0, 16)
}

function targetDispositionBadge(
  disposition: OperationDetailV1['targets'][number]['terminalDisposition'],
) {
  return (
    <Badge dot tone={targetDispositionTone(disposition)}>
      {terminalDispositionPresentation(disposition)}
    </Badge>
  )
}

function targetDispositionTone(
  disposition: OperationDetailV1['targets'][number]['terminalDisposition'],
): BadgeProps['tone'] {
  if (disposition === null) return 'info'
  if (disposition === 'succeeded') return 'success'
  if (
    disposition === 'failed' ||
    disposition === 'authority-revoked-postcondition-unavailable' ||
    disposition === 'attempts-exhausted'
  )
    return 'danger'
  if (
    disposition === 'authority-revoked' ||
    disposition === 'requester-ended' ||
    disposition === 'expired' ||
    disposition === 'policy-changed'
  )
    return 'warn'
  if (disposition === 'policy-unavailable') return 'outline'
  return 'neutral'
}

/** The same recorded facts appear in Activity and in the device record. */
export function OperationTargetOutcome({
  target,
}: {
  readonly target: OperationTargetV1
}) {
  const { label, source } = targetOutcomeEvidence(target)
  const { initialQueueEvidence, acceptanceEvidence, terminalEvidence } = target
  const hasStateTime =
    target.state === 'queued'
      ? target.attemptCount === 0 && initialQueueEvidence !== undefined
      : target.state === 'acknowledged'
        ? acceptanceEvidence !== undefined
        : target.state !== 'offered' &&
          target.state !== 'running' &&
          terminalEvidence !== undefined
  return (
    <div>
      <Badge dot tone={targetStateTone(target.state)}>
        Target: {label}
      </Badge>
      <p>
        {source}.{hasStateTime ? '' : ' Transition time not available.'}
      </p>
      {initialQueueEvidence ? (
        <TargetEvidenceTime evidence={initialQueueEvidence} />
      ) : null}
      {acceptanceEvidence ? (
        <TargetEvidenceTime evidence={acceptanceEvidence} />
      ) : null}
      {terminalEvidence ? (
        <TargetEvidenceTime evidence={terminalEvidence} />
      ) : null}
    </div>
  )
}

const targetTimeSources = {
  'queue-record': 'Initial queue entry (operation service queue record)',
  'agent-acknowledgement':
    'Device agent acknowledgement received by the server',
  'terminal-record': 'Target outcome recorded by the operation service',
} as const

function TargetEvidenceTime({
  evidence,
}: {
  readonly evidence: OperationTransitionEvidenceV1
}) {
  return (
    <p>
      {targetTimeSources[evidence.source]}:{' '}
      <Timestamp value={{ kind: 'unix-seconds', value: evidence.at }} />
    </p>
  )
}

function targetStateTone(
  state: OperationDetailV1['targets'][number]['state'],
): BadgeProps['tone'] {
  if (state === 'succeeded') return 'success'
  if (state === 'failed' || state === 'target-authority-revoked')
    return 'danger'
  if (state === 'cancelled') return 'neutral'
  if (state === 'expired') return 'warn'
  return 'info'
}

export function ClosedTaps({
  items,
}: {
  readonly items: readonly ClosedTap[]
}) {
  if (items.length === 0) return null
  return (
    <section>
      <h3>Recently closed taps</h3>
      <ul>
        {items.map((tap) => (
          <li key={tap.operationId + tap.endpointId}>
            {tap.tapName} on {tap.endpointId}.{' '}
            {terminalDispositionPresentation(tap.reason)}
          </li>
        ))}
      </ul>
    </section>
  )
}
