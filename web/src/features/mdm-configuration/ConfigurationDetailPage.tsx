import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useNavigate, useParams } from 'react-router'
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  NativeSelect,
} from '@m7kni/ui'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataLoadingState,
  DetailPage,
  ErrorState,
  FactList,
  StatusWord,
  Table,
  Timestamp,
} from '../../components'
import { validateUUIDIdentifier } from '../../components/entity-picker'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  consoleAPIErrorIsPermission,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { listMDMDeclarations } from '../mdm-declarations/mdm-declarations-api'
import { SavedProfileDownloadButton } from '../mdm-profiles/ProfileDownloadButton'
import {
  readDependencies,
  type Dependencies,
  type LibraryItem,
  type Reference,
} from './builder-client'
import {
  configurationReadCapability,
  NoConfigurationPermission,
  useLibrary,
} from './ConfigurationLibraryPage'
import {
  assignedText,
  deploymentText,
  displayName,
  kindText,
  reasonsText,
  reportedDeclaration,
  revisionText,
  stateNote,
  statusWord,
  canEdit,
  canDuplicateDeclaration,
  needsAttention,
  cohortKind,
  declarationTargetsView,
  findLibraryItem,
  targetsNotListedNote,
  targetsText,
  targetsTruncatedNote,
  type DeclarationTargetsNotice,
} from './library-presentation'
import { carriesSoftware } from './declaration-software'
import { RevisionHistory } from './revision-history'
import { ProfileRevisionHistory } from './ProfileRevisionHistory'
import { ConfigurationGroups } from './ConfigurationGroups'
import { ProfileDeliveryEvidence } from './ProfileDeliveryEvidence'
import { GroupAssignmentEditor } from '../library-assignments/GroupAssignmentEditor'
import { allMacOSDevices } from '../mdm-cohorts/cohort-api'
import { useAssignedGroups } from '../library-assignments/use-assigned-groups'
import { NotFoundPage } from '../../app/NotFoundPage'
import { ConfigurationWithdrawal } from './ConfigurationWithdrawal'
import { AssignProfileToGroup } from './AssignProfileToGroup'
import { StandingAssignment } from './StandingAssignment'
import { ConfigurationArchive } from './ConfigurationArchive'
import { LibraryProfileReplace } from './LibraryProfileReplace'
import { SaveProfileForMyGroups } from './SaveProfileForMyGroups'

// Configuration detail (frozen frame ConfigDetail).

export function ConfigurationDetailPage() {
  const { hasCapability } = useCapabilities()
  if (!hasCapability(configurationReadCapability))
    return <NoConfigurationPermission />
  return <DetailRoute />
}

function DetailRoute() {
  const { family, configurationId } = useParams()
  const { state } = useLocation()
  const navigate = useNavigate()
  const { sessionIdentity } = useCapabilities()
  const [receipt, setReceipt] = useState<{
    readonly family: string | undefined
    readonly id: string
    readonly sessionIdentity: object
  } | null>(null)
  const showReceipt =
    receipt?.sessionIdentity === sessionIdentity &&
    receipt.family === family &&
    receipt.id === configurationId
  const exact = showReceipt && family === 'profile'
  const onRestored = (id: string) => {
    setReceipt({ family, id, sessionIdentity })
    if (family === 'profile')
      void navigate(`/library/configuration/profile/${id}`, {
        replace: true,
        state: { librarySearch: libraryReturnSearch(state) },
      })
  }
  return (
    <>
      {showReceipt ? (
        <p role="status" className="m-0 px-6 pt-3 text-sm">
          Saved as a new revision.
        </p>
      ) : null}
      <ConfigurationLookup
        key={exact ? configurationId : undefined}
        family={family}
        configurationId={configurationId}
        exact={exact}
        onRestored={onRestored}
      />
    </>
  )
}

function libraryReturnSearch(state: unknown): string {
  return typeof state === 'object' &&
    state !== null &&
    'librarySearch' in state &&
    typeof state.librarySearch === 'string' &&
    state.librarySearch.startsWith('?')
    ? state.librarySearch
    : ''
}

function ConfigurationLookup({
  family,
  configurationId,
  exact = false,
  onRestored,
}: {
  readonly family: string | undefined
  readonly configurationId: string | undefined
  readonly exact?: boolean
  readonly onRestored: (id: string) => void
}) {
  const { state, retry, refresh } = useLibrary(
    exact ? configurationId : undefined,
  )
  if (state.kind === 'loading')
    return <DataLoadingState label="Loading configuration" rows={3} />
  if (state.kind === 'failed')
    return (
      <section className="flex flex-col gap-3 px-6 py-8">
        <ErrorState
          title="The configuration list could not be loaded"
          message="Nothing was changed. Try again in a moment; if it keeps failing, check System for server health."
          action={
            <Button variant="secondary" onClick={retry}>
              Try again
            </Button>
          }
        />
      </section>
    )
  const item = findLibraryItem(state.library.items, family, configurationId)
  if (
    item === undefined &&
    !exact &&
    state.library.status === 'partial' &&
    (family === 'profile' || family === 'declaration') &&
    configurationId !== undefined &&
    validateUUIDIdentifier(configurationId) === null
  )
    return (
      <ConfigurationLookup
        key={configurationId}
        exact
        family={family}
        configurationId={configurationId}
        onRestored={onRestored}
      />
    )
  if (item === undefined)
    return family === 'profile' && configurationId !== undefined ? (
      <ProfileRevisionHistory
        key={configurationId}
        profileId={configurationId}
        standalone
      />
    ) : (
      <NotFoundPage subject="page" />
    )
  return (
    <ConfigurationDetail
      key={item.id}
      item={item}
      readAt={state.library.readAt}
      stale={state.stale}
      onWithdrawn={refresh}
      onRestored={onRestored}
    />
  )
}

function referenceList(references: readonly Reference[]) {
  return references.map((reference) => reference.identifier).join(', ')
}

function DependencySummary({ item }: { readonly item: LibraryItem }) {
  const [state, setState] = useState<
    | { readonly kind: 'loading' }
    | { readonly kind: 'failed' }
    | { readonly kind: 'loaded'; readonly value: Dependencies }
  >({ kind: 'loading' })
  useEffect(() => {
    const controller = new AbortController()
    readDependencies(item.id, controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setState({ kind: 'loaded', value })
      })
      .catch(() => {
        if (!controller.signal.aborted) setState({ kind: 'failed' })
      })
    return () => controller.abort()
  }, [item.id])
  if (state.kind === 'loading') return <p role="status">Loading dependencies</p>
  if (state.kind === 'failed')
    return (
      <p role="alert">
        <StatusWord status="fail" /> The dependencies could not be loaded.
        Nothing was changed.
      </p>
    )
  const value = state.value
  const rows: {
    readonly label: string
    readonly references: readonly Reference[]
  }[] = [
    { label: 'Activation', references: value.activatedBy },
    { label: 'Configuration', references: value.activates },
    { label: 'Asset', references: value.assets },
    { label: 'Configuration', references: value.referencedBy },
  ].filter((row) => row.references.length > 0)
  if (rows.length === 0)
    return (
      <p className="text-sm text-ink-muted">No activation or asset lists it.</p>
    )
  return (
    <dl className="m-0 grid gap-2">
      {rows.map((row, index) => (
        <div key={`${row.label}-${index}`}>
          <dt className="font-mono text-xs uppercase text-ink-muted">
            {row.label}
          </dt>
          <dd className="m-0 font-mono">{referenceList(row.references)}</dd>
        </div>
      ))}
    </dl>
  )
}

type EvidenceView =
  | (ReturnType<typeof declarationTargetsView> & { readonly readAt: string })
  | null
  | 'failed'
  | 'refused'

const deliveryEvidenceAnchor = 'delivery-evidence'
const reportStates = [
  { value: '', label: 'Every report state' },
  { value: 'invalid', label: 'Reported invalid' },
  { value: 'stale-token', label: 'Report for another revision' },
  { value: 'pending', label: 'Reported pending' },
  { value: 'unreported', label: 'No declaration report' },
  { value: 'inactive', label: 'Reported inactive' },
  { value: 'matched', label: 'Matches current revision' },
] as const

function DeclarationTargets({ item }: { readonly item: LibraryItem }) {
  const [view, setView] = useState<EvidenceView>(null)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    listMDMDeclarations(controller.signal, item.id)
      .then((value) => {
        if (controller.signal.aborted) return
        setView({
          ...declarationTargetsView(value, item.id),
          readAt: value.readAt,
        })
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return
        const failure = toConsoleAPIError(error)
        setView(
          failure !== null && consoleAPIErrorIsPermission(failure)
            ? 'refused'
            : 'failed',
        )
      })
    return () => controller.abort()
  }, [item.id, attempt])
  return (
    <DeclarationDeliveryEvidence
      item={item}
      view={view}
      onRetry={() => {
        setView(null)
        setAttempt((value) => value + 1)
      }}
    />
  )
}

export function DeclarationDeliveryEvidence({
  item,
  view,
  onRetry,
}: {
  readonly item: LibraryItem
  readonly view: EvidenceView
  readonly onRetry: () => void
}) {
  const id = useId()
  const { pathname, search, hash, state } = useLocation()
  const navigate = useNavigate()
  const query = new URLSearchParams(search)
  const filter =
    reportStates.find(({ value }) => value === query.get('reportState'))
      ?.value ?? ''
  const returnTo = {
    returnTo: `${pathname}${search}${hash || `#${deliveryEvidenceAnchor}`}`,
  }
  const setFilter = (value: string) => {
    if (value === '') query.delete('reportState')
    else query.set('reportState', value)
    void navigate(
      { pathname, search: query.toString(), hash },
      { replace: true, state, preventScrollReset: true },
    )
  }
  if (view === null) return <p role="status">Loading delivery evidence</p>
  if (view === 'failed' || view === 'refused')
    return (
      <div>
        <p role="alert">
          <StatusWord status="fail" />{' '}
          {view === 'refused'
            ? 'This session is not permitted to read declaration delivery evidence.'
            : 'The delivery evidence could not be loaded.'}{' '}
          Nothing was changed.
        </p>
        <Button variant="secondary" onClick={onRetry}>
          Retry evidence read
        </Button>
      </div>
    )
  const differentRevision =
    view.revisionId !== null && view.revisionId !== item.revisionId
  const rows = view.rows.filter(
    (row) => filter === '' || filter === (row.reported?.state ?? 'unreported'),
  )
  const empty =
    view.rows.length > 0
      ? 'No returned targets match this filter.'
      : view.notice === 'none'
        ? 'No declaration assignments were returned.'
        : 'No assignment rows are available in this read.'
  return (
    <>
      {item.targets.unactivated > 0 ? (
        <p role="status" className="m-0 text-sm">
          <StatusWord status="warn" /> {item.targets.unactivated} of{' '}
          {item.targets.total} targets have no activation that lists this
          configuration. Assignment does not activate it. Add an activation that
          lists {item.identifier} and assign it to the same devices.
        </p>
      ) : null}
      <TargetsNotice notice={view.notice} />
      {differentRevision ? (
        <p role="status" className="m-0 text-sm">
          <StatusWord status="warn" /> Report states below are relative to
          evidence revision <code>{view.revisionId}</code>, not the library
          revision <code>{item.revisionId}</code> shown above.
        </p>
      ) : null}
      <div className="flex flex-wrap items-center gap-3">
        <p className="m-0 text-sm text-ink-muted">
          Declaration assignments and device status reports read{' '}
          <Timestamp value={{ kind: 'rfc3339', value: view.readAt }} />. Sent
          means the server wrote a payload response for the enrolment. It does
          not prove receipt or application.
        </p>
        <Button variant="secondary" onClick={onRetry}>
          Refresh evidence
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <label htmlFor={id}>Device report state</label>
        <NativeSelect
          id={id}
          value={filter}
          disabled={view.rows.length === 0}
          onChange={(event) => setFilter(event.target.value)}
        >
          {reportStates.map(({ value, label }) => (
            <option key={value} value={value}>
              {value === 'matched' && differentRevision
                ? 'Matches evidence revision'
                : label}
            </option>
          ))}
        </NativeSelect>
        <span role="status" className="text-sm text-ink-muted">
          Showing {rows.length} of {view.rows.length} returned targets.
        </span>
      </div>
      <Table
        caption="Per-enrolment delivery evidence"
        empty={empty}
        columns={[
          {
            key: 'enrolmentId',
            header: 'Target',
            render: (row) => {
              const name = row.deviceName?.trim() || null
              const label =
                name ??
                (row.channel === 'user'
                  ? row.enrolmentId
                  : (row.evidenceDeviceId ?? row.enrolmentId))
              return (
                <>
                  {row.channel === 'user' ? (
                    // Device record routes cannot address this exact user channel.
                    <span>{label}</span>
                  ) : (
                    <Link
                      to={
                        row.evidenceDeviceId === null
                          ? deviceRecordHref(
                              'enrolment',
                              row.enrolmentId,
                              'configuration',
                              { ...returnTo, section: 'declarations' },
                            )
                          : deviceRecordHref(
                              'agent',
                              row.evidenceDeviceId,
                              'configuration',
                              { ...returnTo, section: 'declarations' },
                            )
                      }
                    >
                      {label}
                    </Link>
                  )}
                  {label === row.enrolmentId ? null : (
                    <div className="text-sm text-ink-muted">
                      Enrolment <code>{row.enrolmentId}</code>
                    </div>
                  )}
                  {row.evidenceDeviceId === null ||
                  label === row.evidenceDeviceId ? null : (
                    <div className="text-sm text-ink-muted">
                      Correlated device <code>{row.evidenceDeviceId}</code>
                    </div>
                  )}
                </>
              )
            },
          },
          { key: 'channel', header: 'Channel', render: (row) => row.channel },
          {
            key: 'assignedAt',
            header: 'Intended',
            render: (row) => (
              <>
                {row.ownership === 'cohort'
                  ? 'Assigned by cohort'
                  : row.ownership === 'all-devices'
                    ? 'Assigned to all devices'
                    : 'Assigned directly'}
                <br />
                <Timestamp value={{ kind: 'rfc3339', value: row.assignedAt }} />
                {view.revisionId === null ? null : (
                  <div>
                    Revision <code>{view.revisionId}</code>
                  </div>
                )}
              </>
            ),
          },
          {
            key: 'sentAt',
            header: 'Sent',
            render: (row) => (
              <>
                {row.sentAt === null ? (
                  <span className="text-ink-muted">
                    No payload send recorded
                  </span>
                ) : (
                  <>
                    {row.sentRevisionId === view.revisionId
                      ? 'Intended revision sent'
                      : 'Different revision sent'}
                    <br />
                    <Timestamp value={{ kind: 'rfc3339', value: row.sentAt }} />
                    <div>
                      Revision <code>{row.sentRevisionId}</code>
                    </div>
                  </>
                )}
                {row.manifestRecomputeFailedAt === null ? null : (
                  <>
                    <br />
                    Manifest evaluation issue recorded{' '}
                    <Timestamp
                      value={{
                        kind: 'rfc3339',
                        value: row.manifestRecomputeFailedAt,
                      }}
                    />
                  </>
                )}
              </>
            ),
          },
          {
            key: 'reported',
            header: 'Device-reported declaration',
            render: (row) => {
              const reported = reportedDeclaration(row.reported)
              const matchesEvidenceOnly =
                differentRevision && row.reported?.state === 'matched'
              return reported === null ? (
                <span className="text-ink-muted">
                  Not reported for this declaration
                </span>
              ) : (
                <>
                  <StatusWord
                    status={matchesEvidenceOnly ? 'warn' : reported.status}
                  />{' '}
                  {reported.text}
                  {matchesEvidenceOnly ? '. Not the library revision.' : ''}
                  {reported.observedAt === null ? null : (
                    <>
                      {' '}
                      (reported{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: reported.observedAt }}
                      />
                      )
                    </>
                  )}
                  {row.reported !== null && row.reported.reasons.length > 0
                    ? `. Reasons: ${reasonsText(row.reported.reasons)}`
                    : ''}
                </>
              )
            },
          },
          {
            key: 'lastReportAt',
            header: 'Channel reports',
            render: (row) => (
              <>
                {row.lastReportAt === null ? (
                  <span className="text-ink-muted">No channel report</span>
                ) : (
                  <div>
                    Last report{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.lastReportAt }}
                    />
                  </div>
                )}
                {row.lastFullReportAt === null ? null : (
                  <div>
                    <span>Last full report</span>{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.lastFullReportAt }}
                    />
                  </div>
                )}
              </>
            ),
          },
        ]}
        rows={rows}
        rowKey={(row) => row.enrolmentId}
      />
    </>
  )
}

function TargetsNotice({
  notice,
}: {
  readonly notice: DeclarationTargetsNotice
}) {
  if (notice === 'none') return null
  return (
    <p role="status" className="m-0 text-sm">
      <StatusWord status="warn" />{' '}
      {notice === 'truncated' ? targetsTruncatedNote : targetsNotListedNote}
    </p>
  )
}

// Nothing renders, heading included, when no target needs attention.
export function NeedsAttention({ item }: { readonly item: LibraryItem }) {
  if (!needsAttention(item)) return null
  return (
    <aside
      aria-label="Needs attention"
      className="flex flex-wrap items-center gap-2"
    >
      <p className="m-0 font-mono text-xs uppercase text-ink-muted">
        Needs attention
      </p>
      {item.targets.fail > 0 ? (
        <StatusWord status="fail" note={String(item.targets.fail)} />
      ) : null}
      {item.targets.warn > 0 ? (
        <StatusWord status="warn" note={String(item.targets.warn)} />
      ) : null}
      {item.targets.withdrawing > 0 ? (
        <StatusWord
          status="warn"
          note={`${item.targets.withdrawing} withdrawal pending`}
        />
      ) : null}
    </aside>
  )
}

export function ConfigurationDetail({
  item,
  readAt,
  stale = false,
  onWithdrawn,
  onRestored,
}: {
  readonly item: LibraryItem
  readonly readAt: string
  readonly stale?: boolean
  readonly onWithdrawn?: () => void
  readonly onRestored: (id: string) => void
}) {
  const location = useLocation()
  const navigate = useNavigate()
  const currentTab =
    location.hash === '#revisions'
      ? 'revisions'
      : location.hash === '#dependencies' && item.kind === 'declaration'
        ? 'dependencies'
        : 'targets'
  const navigationState: unknown = location.state
  const hasNavigationState =
    typeof navigationState === 'object' && navigationState !== null
  const openDeliveryEvidence =
    location.hash === `#${deliveryEvidenceAnchor}` ||
    (location.hash === '' &&
      hasNavigationState &&
      'openDeliveryEvidence' in navigationState &&
      navigationState.openDeliveryEvidence === true)
  const evidenceRef = useRef<HTMLElement>(null)
  useEffect(() => {
    if (!openDeliveryEvidence) return
    const evidence = evidenceRef.current
    evidence?.scrollIntoView({ block: 'start' })
    evidence?.focus({ preventScroll: true })
  }, [openDeliveryEvidence])
  // Keep the destination fixed; only the originating list query is restored.
  const declarationSearch =
    hasNavigationState &&
    'declarationSearch' in navigationState &&
    typeof navigationState.declarationSearch === 'string' &&
    (navigationState.declarationSearch === '' ||
      navigationState.declarationSearch.startsWith('?'))
      ? navigationState.declarationSearch
      : null
  const librarySearch = libraryReturnSearch(navigationState)
  const assignmentsRef = useRef<HTMLDetailsElement>(null)
  useEffect(() => {
    if (
      (location.hash !== '#assignments' &&
        !(location.hash === '' && declarationSearch !== null)) ||
      !assignmentsRef.current
    )
      return
    assignmentsRef.current.open = true
    assignmentsRef.current.querySelector('summary')?.focus()
  }, [location.hash, declarationSearch])
  const kind = kindText(item)
  const isDeclaration = item.kind === 'declaration'
  const {
    hasCapability,
    administrativeAuthority,
    deviceGroupScoped,
    sessionIdentity,
  } = useCapabilities()
  const canChange = hasCapability('operations.create')
  const canManageReserved =
    administrativeAuthority &&
    hasCapability('software.manage') &&
    !deviceGroupScoped
  const editable =
    canEdit(item) &&
    (item.class !== 'asset' || (administrativeAuthority && canChange)) &&
    (canManageReserved || !carriesSoftware(item.type ?? ''))
  const archiveScope = useMemo(
    () => ({ identity: sessionIdentity, key: crypto.randomUUID() }),
    [sessionIdentity],
  )
  const copyKey =
    item.editorKind !== undefined ? 'duplicateProfile' : 'duplicate'
  const canCopy =
    canChange &&
    (item.editorKind !== undefined || canDuplicateDeclaration(item))
  const canArchive =
    canChange &&
    (!isDeclaration ||
      item.class === 'configuration' ||
      item.class === 'activation')
  const { state: groups, reload: reloadGroups } = useAssignedGroups()
  const assignmentKind = cohortKind(item.kind, item.type ?? '')
  const standingPlatforms = item.standingPlatforms ?? []
  const cohortChoicesComplete =
    groups.kind === 'loaded' && groups.choices.complete
  const hasMacCohort =
    groups.kind === 'loaded' &&
    groups.choices.workloads.some(
      (workload) =>
        workload.kind === assignmentKind &&
        workload.sourceId === item.id &&
        workload.includeGroups.includes(allMacOSDevices),
    )
  const standingGroupsWithheld =
    (item.layerAssignments?.groups ?? 0) > 0 &&
    item.layerAssignments?.groupIds === undefined
  // A separate non-Mac standing claim does not replace the Mac cohort editor.
  const separateMacCohort =
    isDeclaration &&
    canChange &&
    hasMacCohort &&
    !standingGroupsWithheld &&
    standingPlatforms.every(
      (platform) => platform !== 'supported' && platform !== 'macos',
    )
  // An incomplete read may have omitted a Mac workload. Keep recorded scope
  // visible without offering new standing scope until the choices are known.
  const showStandingControl =
    standingPlatforms.length > 0 ||
    (cohortChoicesComplete && (!hasMacCohort || separateMacCohort))
  const refreshAssignments = () => {
    reloadGroups()
    onWithdrawn?.()
  }
  const assigned =
    standingPlatforms.length > 0 ||
    item.targets.total > 0 ||
    (item.layerAssignments?.groups ?? 0) > 0 ||
    (item.layerAssignments?.devices ?? 0) > 0 ||
    (groups.kind === 'loaded' &&
      groups.choices.workloads.some(
        (workload) => workload.sourceId === item.id,
      ))
  const [withdrawalVersion, setWithdrawalVersion] = useState(0)
  const refreshWithdrawalEvidence = () => {
    setWithdrawalVersion((value) => value + 1)
    // Only a withdrawal rebuilds the editor. Ordinary saves keep its notes.
    reloadGroups(true)
    onWithdrawn?.()
  }
  return (
    <DetailPage
      eyebrow={
        declarationSearch === null ? (
          <Button variant="ghost" href={`/library${librarySearch}`}>
            ‹ Configuration
          </Button>
        ) : (
          <Button
            variant="ghost"
            href={`/library/declarations${declarationSearch}`}
          >
            ‹ Declaration diagnostics
          </Button>
        )
      }
      title={displayName(item)}
      actions={
        <>
          <StatusWord status={statusWord(item.worst)} note={stateNote(item)} />
          {!isDeclaration &&
          item.libraryRevision !== undefined &&
          item.worst !== 'RETIRED' ? (
            <AssignProfileToGroup
              profileId={item.revisionId}
              name={displayName(item)}
              revision={item.libraryRevision}
              onSaved={refreshAssignments}
            />
          ) : null}
          {!isDeclaration && hasCapability('operations.read') ? (
            <SavedProfileDownloadButton
              key={archiveScope.key}
              profileId={item.revisionId}
            />
          ) : null}
          {editable ? (
            <Button
              href={`/library/configuration/${item.kind}/${item.id}/edit`}
            >
              Edit
            </Button>
          ) : null}
          {canCopy ? (
            <Button
              variant="secondary"
              href={`/library/configuration/new?${copyKey}=${encodeURIComponent(item.id)}`}
            >
              Duplicate
            </Button>
          ) : null}
          {canManageReserved && item.libraryRevision !== undefined ? (
            <LibraryProfileReplace item={item} onReplaced={onWithdrawn} />
          ) : null}
          {!isDeclaration &&
          canChange &&
          hasCapability('operations.read') &&
          hasCapability('device-groups.read') &&
          item.libraryRevision !== undefined &&
          item.worst !== 'RETIRED' &&
          item.payloadTypes.length === 1 &&
          item.payloadTypes[0] !== 'com.apple.ManagedClient.preferences' ? (
            <SaveProfileForMyGroups
              key={`${archiveScope.key}:${item.revisionId}`}
              item={item}
              onSaved={refreshAssignments}
            />
          ) : null}
        </>
      }
      facts={
        <FactList
          label="Configuration facts"
          items={[
            {
              label: 'Kind',
              value:
                kind.sub === null ? kind.main : `${kind.main}, ${kind.sub}`,
            },
            { label: 'Identifier', value: item.identifier },
            {
              label: 'Revision',
              value:
                isDeclaration || item.libraryRevision !== undefined
                  ? `${revisionText(item.revisionId)} (${item.libraryRevision ?? item.revisionCount} of ${item.revisionCount})`
                  : revisionText(item.revisionId),
            },
            {
              label: 'Updated',
              value: (
                <Timestamp value={{ kind: 'rfc3339', value: item.updatedAt }} />
              ),
            },
            {
              label: 'Assigned groups',
              value: <ConfigurationGroups item={item} cohorts={groups} />,
            },
            { label: 'Assigned to', value: assignedText(item) },
            { label: 'Deployment', value: deploymentText(item) },
          ]}
        />
      }
    >
      <div className="flex min-w-0 flex-col gap-4 px-6 py-4">
        {stale ? (
          <p role="alert" className="m-0 text-sm">
            <StatusWord status="warn" /> Refresh failed. Showing the last
            successful library read.{' '}
            <Button variant="secondary" onClick={onWithdrawn}>
              Try again
            </Button>
          </p>
        ) : null}
        <NeedsAttention item={item} />
        <div className="min-w-0">
          <Tabs
            value={currentTab}
            onValueChange={(value) => {
              if (typeof value !== 'string') return
              void navigate(
                {
                  search: location.search,
                  hash:
                    value === 'targets'
                      ? '#' + deliveryEvidenceAnchor
                      : '#' + value,
                },
                { state: location.state, preventScrollReset: true },
              )
            }}
          >
            <TabsList variant="line" aria-label="Configuration detail">
              <TabsTrigger className="text-ink-soft" value="targets">
                Delivery evidence
              </TabsTrigger>
              <TabsTrigger className="text-ink-soft" value="revisions">
                Revisions{isDeclaration ? ` ${item.revisionCount}` : ''}
              </TabsTrigger>
              {isDeclaration ? (
                <TabsTrigger className="text-ink-soft" value="dependencies">
                  Dependencies
                </TabsTrigger>
              ) : null}
            </TabsList>
            <TabsContent value="targets" className="flex flex-col gap-3 pt-3">
              <p className="m-0 font-mono text-sm text-ink-muted">
                {targetsText(item)}. Configuration library read{' '}
                <Timestamp value={{ kind: 'rfc3339', value: readAt }} />.
                {isDeclaration
                  ? null
                  : ' Profile deployment comes from delivery workflow, not installed inventory.'}
              </p>
              <details
                id="assignments"
                ref={assignmentsRef}
                className="border border-border p-3"
              >
                <summary className="cursor-pointer font-medium">
                  {canChange ? 'Edit assignments' : 'View assignments'}
                </summary>
                <div key={withdrawalVersion} className="pt-3">
                  {groups.kind === 'loaded' ? (
                    <GroupAssignmentEditor
                      sourceId={item.id}
                      kind={assignmentKind}
                      choices={groups.choices}
                      standingGroupIds={item.layerAssignments?.groupIds ?? []}
                      standingGroupsWithheld={standingGroupsWithheld}
                      keepMacCohortControl={separateMacCohort}
                      fleetControl={
                        showStandingControl ? (
                          <StandingAssignment
                            kind={item.kind}
                            itemId={item.id}
                            name={displayName(item)}
                            platforms={standingPlatforms}
                            nonMacOnly={
                              cohortChoicesComplete && separateMacCohort
                            }
                            readOnly={!cohortChoicesComplete}
                            onSaved={refreshAssignments}
                          />
                        ) : undefined
                      }
                      onPublished={refreshAssignments}
                    />
                  ) : (
                    <>
                      <p role="status">
                        {groups.kind === 'loading'
                          ? 'Loading group assignments.'
                          : 'Group assignments could not be read.'}
                      </p>
                      {groups.kind === 'failed' ? (
                        <Button
                          variant="secondary"
                          onClick={() => reloadGroups(true)}
                        >
                          Retry group assignments
                        </Button>
                      ) : null}
                      {item.layerAssignments?.groupNames?.map((name) => (
                        <label key={name} className="flex items-center gap-2">
                          <input type="checkbox" checked disabled />
                          {name} (standing assignment)
                        </label>
                      ))}
                      {standingPlatforms.length > 0 ? (
                        <StandingAssignment
                          kind={item.kind}
                          itemId={item.id}
                          name={displayName(item)}
                          platforms={standingPlatforms}
                          readOnly
                          onSaved={refreshAssignments}
                        />
                      ) : null}
                    </>
                  )}
                </div>
              </details>
              <section
                ref={evidenceRef}
                id={deliveryEvidenceAnchor}
                aria-label="Per-device delivery evidence"
                tabIndex={-1}
              >
                {isDeclaration ? (
                  <DeclarationTargets key={withdrawalVersion} item={item} />
                ) : (
                  <ProfileDeliveryEvidence
                    key={`${withdrawalVersion}:${readAt}`}
                    item={item}
                  />
                )}
              </section>
              <p className="m-0 text-sm text-ink-muted">
                Route is chosen by the server from the device&apos;s
                capabilities, never by the operator.
              </p>
              <ConfigurationWithdrawal
                item={item}
                onWithdrawn={refreshWithdrawalEvidence}
              />
              {canArchive ? (
                <ConfigurationArchive
                  key={archiveScope.key}
                  item={item}
                  assigned={assigned}
                />
              ) : null}
            </TabsContent>
            <TabsContent value="revisions" className="pt-3">
              {isDeclaration ? (
                <RevisionHistory
                  key={item.revisionId}
                  declarationId={item.id}
                  onSaved={(id) => {
                    onRestored(id)
                    refreshAssignments()
                  }}
                />
              ) : (
                <ProfileRevisionHistory
                  key={item.revisionId}
                  profileId={item.revisionId}
                  libraryRevision={item.libraryRevision}
                  onSaved={onRestored}
                />
              )}
            </TabsContent>
            {isDeclaration ? (
              <TabsContent value="dependencies" className="pt-3">
                <DependencySummary item={item} />
              </TabsContent>
            ) : null}
          </Tabs>
        </div>
      </div>
    </DetailPage>
  )
}
