import { IdentifierMenu } from '../../components/identifier-menu'
import {
  groupLayerPriorityMaximum,
  groupLayerPriorityMinimum,
} from '../../../../api/cohort-limits.v1.json'
import { Input } from '@m7kni/ui'
import {
  toConsoleAPIError,
  type ConsoleAPIErrorCause,
} from '../../lib/console-api-error'
import { OwnershipSummary } from '../code-ownership/ownership'
import { OwnershipSuspension } from '../code-ownership/suspension'
import { useEffect, useMemo, useState, type ReactNode } from 'react'
import {
  Link,
  NavLink,
  useLocation,
  useNavigate,
  useParams,
  useSearchParams,
} from 'react-router'

import { useCapabilities } from '../../auth/CapabilityContext'
import { CreateDrawer } from '../../components/create-drawer'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import { SendCompanionNotice } from '../fleet/CompanionNotices'
import {
  deviceListPlatformLabels,
  mdmEnrolmentName,
  mdmPlatform,
  secondaryName,
} from '../fleet/all-devices-model'
import {
  Button,
  DataErrorState,
  IdentifierCopy,
  ErrorState,
  FactList,
  Field,
  PageHeader,
  Panel,
  Skeleton,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  assignedDirectoryGroupFact,
  createDeviceGroupsAPI,
  type DirectoryTermEvidence,
  type DeviceGroupDetail,
  type DeviceGroupMutationResult,
  type DeviceGroupRevision,
  type GroupLayerPriority,
} from '../fleet/device-groups-api'
import {
  groupRevisionSaveFailureMessage,
  isStaleGroupRevision,
} from '../fleet/device-groups-panel'
import { someoneLeaves, useAppRemovalReview } from '../fleet/group-app-removals'
import {
  editableStaticGroup,
  groupRevisionInput,
  groupRosterInput,
  groupRosterKeys,
  linuxOnlyGroup,
  mdmRosterKey,
} from '../fleet/group-roster'
import '../fleet/fleet.css'
import './group-record.css'
import { AgentRolloutPanel } from './AgentRolloutPanel'
import { GitGroupProposal } from './GitGroupProposal'
import { GroupAddDevices } from './GroupAddDevices'
import {
  consoleHref,
  consoleLinkVisible,
  type ConsoleRouteId,
} from '../../lib/console-links'
import {
  deleteGroup,
  loadAssignedItems,
  loadRevisionWindow,
  type AssignedItemsResult,
} from './group-data'
import {
  assignedItemKindLabel,
  assignedItemPath,
  assignedItemRelationLabel,
  deviceReference,
  enrolmentPath,
  groupKindLabel,
  keyedValue,
  mergeRevisions,
  revisionChange,
  revisionMemberKeys,
  type AssignedItem,
  type Keyed,
} from './group-model'

const defaultAPI = createDeviceGroupsAPI()

export type GroupDetailTab = 'members' | 'assigned' | 'history'

const tabRoutes = {
  members: 'fleet-group-detail',
  assigned: 'fleet-group-assigned',
  history: 'fleet-group-history',
} as const

const tabs: readonly { readonly id: GroupDetailTab; readonly label: string }[] =
  [
    { id: 'members', label: 'Members' },
    { id: 'assigned', label: 'Assigned items' },
    { id: 'history', label: 'History' },
  ]

function tabLinkClassName({ isActive }: { readonly isActive: boolean }) {
  return isActive
    ? 'console-navigation__tab-link console-navigation__tab-link--active'
    : 'console-navigation__tab-link'
}

function LayerPriority({ groupId }: { readonly groupId: string }) {
  const { hasCapability } = useCapabilities()
  const [read, setRead] = useState<GroupLayerPriority | 'failed' | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [draft, setDraft] = useState('')
  const [notice, setNotice] = useState('')
  const [saving, setSaving] = useState(false)
  useBusyOverlay(saving)
  useUnsavedChanges(
    read !== null && read !== 'failed' && draft !== String(read.priority ?? ''),
  )
  const [key, setKey] = useState(() => crypto.randomUUID())
  useEffect(() => {
    let active = true
    defaultAPI.readLayerPriority(groupId).then(
      (value) => {
        if (!active) return
        setRead(value)
        setDraft(String(value.priority ?? ''))
      },
      () => {
        if (active) setRead('failed')
      },
    )
    return () => {
      active = false
    }
  }, [groupId, attempt])
  const reload = () => {
    setRead(null)
    setKey(crypto.randomUUID())
    setAttempt((n) => n + 1)
  }
  if (read === null) return <p>Loading configuration priority</p>
  if (read === 'failed')
    return (
      <p>
        Configuration priority could not be read.{' '}
        <Button variant="secondary" onClick={reload}>
          Try again
        </Button>
      </p>
    )
  const value = Number(draft)
  const valid =
    /^-?\d+$/u.test(draft) &&
    value >= groupLayerPriorityMinimum &&
    value <= groupLayerPriorityMaximum
  const save = async () => {
    if (!valid || saving || read.setInGit || value === read.priority) return
    setSaving(true)
    try {
      const saved = await defaultAPI.setLayerPriority(
        groupId,
        value,
        read.priorityRevision,
        key,
      )
      setRead(saved)
      setDraft(String(saved.priority))
      setNotice('Priority saved.')
      setKey(crypto.randomUUID())
    } catch (error) {
      const cause = toConsoleAPIError(error)?.cause
      if (cause?.kind === 'http-status' && cause.status === 409) {
        setNotice(
          'The priority changed or is now set in Git. Review the latest value before saving again.',
        )
        reload()
      } else
        setNotice(
          'Could not save the priority. Check your access and try again.',
        )
    } finally {
      setSaving(false)
    }
  }
  return (
    <Panel>
      {read.setInGit || !hasCapability('operations.create') ? (
        <FactList
          label="Profile settings"
          items={[
            {
              label: 'Configuration priority',
              value: `${read.priority ?? 'Not set'}${read.setInGit ? ' (read-only: set in Git)' : ''}`,
            },
          ]}
        />
      ) : (
        <div className="flex flex-wrap items-end gap-2">
          <Field id="group-priority" label="Configuration priority">
            <Input
              id="group-priority"
              value={draft}
              disabled={saving}
              placeholder="Not set"
              onChange={(e) => {
                setDraft(e.target.value)
                setNotice('')
                setKey(crypto.randomUUID())
              }}
            />
          </Field>
          <Button
            variant="secondary"
            disabled={saving || !valid || value === read.priority}
            onClick={() => void save()}
          >
            Save priority
          </Button>
        </div>
      )}
      <p className="m-0 text-sm text-ink-muted">
        Set a priority before assigning a profile to this group. Higher numbers
        take precedence when group settings conflict.
      </p>
      {draft !== '' && !valid ? (
        <p role="alert">
          Enter a whole number from {groupLayerPriorityMinimum} to{' '}
          {groupLayerPriorityMaximum}.
        </p>
      ) : null}
      {notice !== '' ? <p role="status">{notice}</p> : null}
    </Panel>
  )
}

function GroupManagement({
  label,
  children,
}: {
  readonly label: string
  readonly children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button
        type="button"
        variant="secondary"
        size="sm"
        onClick={() => setOpen(true)}
      >
        {label}
      </Button>
      {open ? (
        <CreateDrawer
          open
          discardsOnClose
          title={label}
          onClose={() => setOpen(false)}
        >
          {children}
        </CreateDrawer>
      ) : null}
    </>
  )
}

function useRecordAssignments(
  groupId: string,
  revision: number | undefined,
  enabled: boolean,
) {
  const { sessionIdentity, capabilities } = useCapabilities()
  const capabilityKey = capabilities.join(' ')
  const readKey = JSON.stringify([groupId, revision, capabilityKey])
  const [attempt, setAttempt] = useState(0)
  const [read, setRead] = useState<{
    key: string
    session: object
    attempt: number
    value: AssignedItemsResult | 'failed'
  } | null>(null)
  useEffect(() => {
    if (!enabled || revision === undefined) return
    let active = true
    const publish = (value: AssignedItemsResult | 'failed') => {
      if (active)
        setRead({ key: readKey, session: sessionIdentity, attempt, value })
    }
    void loadAssignedItems(groupId).then(publish, () => publish('failed'))
    return () => {
      active = false
    }
  }, [groupId, revision, enabled, readKey, sessionIdentity, attempt])
  return {
    value:
      enabled &&
      read?.key === readKey &&
      read.session === sessionIdentity &&
      read.attempt === attempt
        ? read.value
        : null,
    refresh: () => setAttempt((value) => value + 1),
  }
}

function assignmentCountLabel(
  assignments: AssignedItemsResult | 'failed' | null,
): string {
  if (assignments === null) return 'Reading'
  if (assignments === 'failed') return 'Unavailable'
  if (assignments.restricted || assignments.truncated)
    return `${assignments.items.length} visible`
  return String(assignments.items.length)
}

/**
 * One group, three tabs: who is in it, what is assigned to it, and how its
 * membership changed. Every tab reads through an existing contract.
 */
export function GroupDetailPage({
  tab = 'members',
}: {
  readonly tab?: GroupDetailTab
}) {
  const session = useCapabilities()
  const { hasCapability, appleMDMDisabled } = session
  const canReadGroup = consoleLinkVisible(tabRoutes[tab], session)
  const canBrowseGroups = consoleLinkVisible('fleet-groups', session)
  const { groupId = '' } = useParams()
  const { state } = useLocation()
  const [loaded, setLoaded] = useState<{
    readonly groupId: string
    readonly result: DeviceGroupDetail
  } | null>(null)
  const [failedGroupId, setFailedGroupId] = useState<string | null>(null)
  const [reloadToken, setReloadToken] = useState(0)
  const assignments = useRecordAssignments(
    groupId,
    loaded?.groupId === groupId
      ? loaded.result.group.currentRevision
      : undefined,
    canReadGroup && consoleLinkVisible(tabRoutes.assigned, session),
  )

  useEffect(() => {
    if (!canReadGroup) return
    let active = true
    void (async () => {
      await Promise.resolve()
      if (!active) return
      setFailedGroupId(null)
      try {
        const next = await defaultAPI.read(groupId)
        if (active) {
          setLoaded({ groupId, result: next })
          setFailedGroupId(null)
        }
      } catch {
        if (active) setFailedGroupId(groupId)
      }
    })()
    return () => {
      active = false
    }
  }, [canReadGroup, groupId, reloadToken])

  if (!canReadGroup)
    return (
      <DataErrorState
        subject="Group"
        unchanged="Your current role does not include permission to view device groups."
      />
    )
  if (failedGroupId === groupId)
    return (
      <ErrorState
        message="Group unavailable. It may no longer exist or could not be loaded."
        action={
          <div className="flex items-center gap-3">
            {canBrowseGroups ? (
              <Link to={consoleHref('fleet-groups')} state={state}>
                Return to groups
              </Link>
            ) : null}
            <Button
              variant="outline"
              size="sm"
              onClick={() => setReloadToken((value) => value + 1)}
            >
              Try again
            </Button>
          </div>
        }
      />
    )
  if (loaded === null || loaded.groupId !== groupId)
    return <Skeleton label="Loading group" />

  const { group } = loaded.result
  const linuxOnly = hasCapability('fleet.read') && linuxOnlyGroup(loaded.result)
  return (
    <section
      className="console-page group-record"
      aria-labelledby="fleet-group-heading"
    >
      <PageHeader
        eyebrow="Group"
        title={<span id="fleet-group-heading">{group.name}</span>}
        titleAside={
          group.ownership === null ? (
            <span className="text-sm text-ink-muted">
              <OwnershipSummary ownership={null} />
            </span>
          ) : (
            <span className="text-sm text-ink-muted">
              {group.ownership.state === 'code-owned'
                ? 'Managed in code'
                : 'Ownership suspended'}
            </span>
          )
        }
        description={group.description ?? undefined}
        about={
          <>
            {tab === 'assigned' ? (
              <p>Items that target this group or explicitly leave it out.</p>
            ) : tab === 'history' ? (
              <p>
                Each saved or evaluated change to this group is an immutable
                revision.
              </p>
            ) : null}
            <FactList
              label="Group facts"
              items={[
                { label: 'Kind', value: groupKindLabel(group.kind) },
                { label: 'Current revision', value: group.currentRevision },
                { label: 'Members', value: group.memberCount },
                {
                  label: 'Updated',
                  value: (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: group.updatedAt }}
                    />
                  ),
                },
                {
                  label: 'Group ID',
                  value: (
                    <IdentifierMenu
                      subject="Group"
                      ids={[{ label: 'group ID', value: group.id }]}
                    />
                  ),
                },
              ]}
            />
          </>
        }
        actions={
          <>
            {canBrowseGroups ? (
              <Link to={consoleHref('fleet-groups')} state={state}>
                All groups
              </Link>
            ) : null}
            {!linuxOnly && hasCapability('operations.create') && (
              <SendCompanionNotice
                key={group.id}
                target={{ kind: 'group', id: group.id }}
                targetName={group.name}
              />
            )}
            {tab === 'members' && (
              <GroupManagement
                label={
                  linuxOnly ? 'Agent rollout status' : 'Configure agent rollout'
                }
                key={`rollout-${group.id}`}
              >
                <AgentRolloutPanel groupId={groupId} linuxOnly={linuxOnly} />
              </GroupManagement>
            )}
            {hasCapability('operations.read') &&
            !appleMDMDisabled &&
            !linuxOnly ? (
              <GroupManagement
                label="Edit profile layer priority"
                key={`priority-${group.id}`}
              >
                <LayerPriority
                  key={`${group.id}:${group.ownership?.version ?? 0}:${group.ownership?.state ?? ''}`}
                  groupId={group.id}
                />
              </GroupManagement>
            ) : null}
            {group.ownership !== null ? (
              <GroupManagement
                label="Group ownership and Git"
                key={`ownership-${group.id}`}
              >
                <Panel>
                  <OwnershipSummary ownership={group.ownership} />
                  {group.kind === 'dynamic' &&
                  group.ownership.state === 'code-owned' &&
                  hasCapability('fleet-config:apply') ? (
                    <GitGroupProposal key={group.id} groupId={group.id} />
                  ) : null}
                  <OwnershipSuspension
                    key={group.id}
                    resourceClass="group"
                    resourceId={group.id}
                    ownership={group.ownership}
                    onSuspended={async (ownership) => {
                      setLoaded((current) =>
                        current?.groupId === groupId
                          ? {
                              ...current,
                              result: {
                                ...current.result,
                                group: { ...current.result.group, ownership },
                              },
                            }
                          : current,
                      )
                      const next = await defaultAPI.read(groupId)
                      setLoaded({ groupId, result: next })
                    }}
                  />
                </Panel>
              </GroupManagement>
            ) : null}
          </>
        }
      />
      <dl className="group-record__summary">
        <div>
          <dt>Members</dt>
          <dd>{group.memberCount}</dd>
        </div>
        {consoleLinkVisible(tabRoutes.assigned, session) ? (
          <div>
            <dt>Assigned items</dt>
            <dd>{assignmentCountLabel(assignments.value)}</dd>
          </div>
        ) : null}
        <div>
          <dt>Membership</dt>
          <dd>{groupKindLabel(group.kind)}</dd>
        </div>
        <div>
          <dt>Revision</dt>
          <dd>{group.currentRevision}</dd>
        </div>
      </dl>
      <nav
        className="console-navigation__tabs min-w-0"
        aria-label="Group sections"
      >
        <ul className="console-navigation__tab-list">
          {tabs
            .filter((item) => consoleLinkVisible(tabRoutes[item.id], session))
            .map((item) => (
              <li key={item.id}>
                <NavLink
                  end
                  className={tabLinkClassName}
                  to={consoleHref(tabRoutes[item.id], { groupId })}
                  state={state}
                >
                  {item.label}
                </NavLink>
              </li>
            ))}
        </ul>
      </nav>
      {tab === 'members' ? (
        <MembersTab
          key={groupId}
          detail={loaded.result}
          canOpenDevices={hasCapability('fleet.read')}
          canReadDirectory={hasCapability('fleet.metadata.read')}
          canManage={
            hasCapability('device-groups.manage') && editableStaticGroup(group)
          }
          onReload={() => setReloadToken((token) => token + 1)}
          onSaved={(result) => {
            setLoaded((current) => {
              if (
                current?.groupId !== groupId ||
                current.result.revision.revision >= result.revision.revision
              )
                return current
              const endpointMembers = current.result.endpointMembers?.filter(
                (member) =>
                  result.revision.endpointIds.includes(member.endpointId),
              )
              const mdmMembers = new Set(
                result.revision.mdmMembers.map(
                  ({ enrolmentId }) => enrolmentId,
                ),
              )
              const mdmDisplay = new Map(
                [...(current.result.mdmDisplay ?? [])].filter(([id]) =>
                  mdmMembers.has(id),
                ),
              )
              return {
                groupId,
                result: {
                  ...result,
                  ...(endpointMembers === undefined ? {} : { endpointMembers }),
                  ...(mdmDisplay.size ? { mdmDisplay } : {}),
                  endpointMembersIncomplete:
                    current.result.endpointMembersIncomplete ||
                    (endpointMembers?.length ?? 0) <
                      result.revision.endpointIds.length,
                },
              }
            })
          }}
        />
      ) : tab === 'assigned' ? (
        <AssignedItemsTab
          currentRevision={group.currentRevision}
          linuxOnly={linuxOnly}
          key={groupId}
          groupId={groupId}
          assignments={assignments.value}
          retryAssignments={assignments.refresh}
          onMissing={() => {
            setLoaded((current) =>
              current?.groupId === groupId ? null : current,
            )
            setFailedGroupId((current) => current ?? groupId)
          }}
          canDelete={
            hasCapability('device-groups.manage') &&
            group.ownership?.state !== 'code-owned'
          }
        />
      ) : (
        <HistoryTab groupId={groupId} currentRevision={group.currentRevision} />
      )}
    </section>
  )
}

type MemberRow = {
  readonly logicalName?: string | undefined
  readonly disambiguator?: string
  readonly key: string
  readonly path: string
  readonly name: string
  readonly platform: string
  readonly liveness: string
  readonly source: string
  readonly directory: readonly DirectoryTermEvidence[] | undefined
}

const memberSortValues = {
  name: (row: MemberRow) => row.name,
  source: (row: MemberRow) => row.source,
  platform: (row: MemberRow) => row.platform,
  liveness: (row: MemberRow) => row.liveness,
}

function MembersTab({
  detail,
  canOpenDevices,
  canReadDirectory,
  canManage,
  onReload,
  onSaved,
}: {
  readonly detail: DeviceGroupDetail
  readonly canOpenDevices: boolean
  readonly canReadDirectory: boolean
  readonly canManage: boolean
  readonly onReload: () => void
  readonly onSaved: (result: DeviceGroupMutationResult) => void
}) {
  const { group, revision } = detail
  const origin = useLocation()
  const roster = useMemo(() => groupRosterKeys(revision), [revision])
  const { search, sort, setSort, order } = useGroupListView(memberSortValues)
  const [adding, setAdding] = useState(false)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const [staleRevision, setStaleRevision] = useState<number | null>(null)
  const stale = staleRevision === revision.revision
  const [notice, setNotice] = useState('')
  const canEdit = canManage && !busy && !stale
  const removals = useAppRemovalReview(defaultAPI)

  async function save(next: readonly string[], done: string) {
    if (!canEdit) return
    setBusy(true)
    setFailure('')
    setNotice('')
    try {
      if (
        someoneLeaves(roster, next) &&
        !(await removals.review(group, groupRosterInput(next)))
      )
        return
      const result = await defaultAPI.revise(
        group.id,
        groupRevisionInput(group, revision, next),
        crypto.randomUUID(),
      )
      onSaved(result)
      setAdding(false)
      setNotice(done)
    } catch (error) {
      if (isStaleGroupRevision(error)) setStaleRevision(revision.revision)
      setFailure(groupRevisionSaveFailureMessage(error))
    } finally {
      setBusy(false)
    }
  }

  function reload() {
    setAdding(false)
    setFailure('')
    onReload()
  }
  const endpoints = canOpenDevices ? (detail.endpointMembers ?? []) : []
  const known = new Map(endpoints.map((entry) => [entry.endpointId, entry]))
  const names = new Map(
    endpoints.map((entry) => [
      entry.endpointId,
      mdmEnrolmentName({
        ...entry,
        deviceName: entry.deviceName ?? entry.name,
      }),
    ]),
  )
  const evidence = new Map(
    (canReadDirectory ? (detail.directoryMembers ?? []) : []).map(
      ({ id, kind, terms }) =>
        [kind === 'mdm' ? mdmRosterKey(id) : id, terms] as const,
    ),
  )
  const directoryIncomplete =
    canReadDirectory && detail.directoryMembersIncomplete
  const rows: MemberRow[] = revision.endpointIds.map((id) => {
    const entry = known.get(id)
    const reference = deviceReference(names, id)
    return {
      key: id,
      path: `/devices/${encodeURIComponent(id)}`,
      name: reference.named ? reference.label : 'Unknown device',
      logicalName: secondaryName(reference.label, entry),
      platform:
        entry?.platform === 'linux' || entry?.platform === 'macos'
          ? deviceListPlatformLabels[entry.platform]
          : (entry?.platform ?? 'Unknown'),
      liveness: entry?.liveness ?? 'Unknown',
      source: 'Agent',
      disambiguator: `Agent record ${id.slice(-8)}`,
      directory: evidence.get(id),
    }
  })
  for (const { enrolmentId } of revision.mdmMembers) {
    const info = canOpenDevices
      ? detail.mdmDisplay?.get(enrolmentId)
      : undefined
    const name = info ? mdmEnrolmentName(info) : 'MDM device'
    const platform = info ? mdmPlatform(info) : null
    rows.push({
      key: mdmRosterKey(enrolmentId),
      path: enrolmentPath(enrolmentId),
      name,
      logicalName: secondaryName(name, info),
      platform:
        platform === null ? 'Unknown' : deviceListPlatformLabels[platform],
      liveness: 'Not applicable',
      source:
        platform === 'macos' || platform === null
          ? 'MDM enrolment'
          : 'MDM only',
      disambiguator: info?.serialNumber ?? `Enrolment ${enrolmentId.slice(-8)}`,
      directory: evidence.get(mdmRosterKey(enrolmentId)),
    })
  }
  const sameNames = new Map<string, number>()
  for (const row of rows) {
    const label = row.name.trim().toLowerCase()
    sameNames.set(label, (sameNames.get(label) ?? 0) + 1)
  }
  const visible = rows.filter((row) =>
    [
      row.name,
      row.logicalName,
      row.platform,
      row.source,
      row.liveness,
      canOpenDevices ? row.disambiguator : undefined,
    ].some((field) => field?.toLowerCase().includes(search.term)),
  )
  const columns: readonly TableColumn<
    MemberRow,
    keyof typeof memberSortValues
  >[] = [
    {
      key: 'name',
      header: 'Device',
      primary: true,
      sortKey: 'name',
      render: (row) => {
        if (!canOpenDevices) return row.name
        const context = [
          row.logicalName ? `Logical name: ${row.logicalName}` : '',
          (sameNames.get(row.name.trim().toLowerCase()) ?? 0) > 1
            ? row.disambiguator
            : '',
        ]
          .filter(Boolean)
          .join(' · ')
        const description = `group-member-context-${row.key}`
        return (
          <>
            <Link
              to={row.path}
              state={{
                fleetReturnTo: origin.pathname + origin.search,
                groupList: origin.state?.groupList,
              }}
              aria-describedby={context ? description : undefined}
            >
              {row.name}
            </Link>
            {context ? (
              <small className="group-record__device-context" id={description}>
                {context}
              </small>
            ) : null}
          </>
        )
      },
    },
    {
      key: 'source',
      header: 'Source',
      sortKey: 'source',
      render: (row) => row.source,
    },
    {
      key: 'platform',
      header: 'Platform',
      sortKey: 'platform',
      render: (row) => row.platform,
    },
    {
      key: 'liveness',
      header: 'Liveness',
      sortKey: 'liveness',
      render: (row) => row.liveness,
    },
    ...(evidence.size > 0 || directoryIncomplete
      ? [
          {
            key: 'directory' as const,
            header: 'Current directory evidence',
            render: (row: MemberRow) => (
              <DirectoryEvidence terms={row.directory} />
            ),
          },
        ]
      : []),
    ...(canManage
      ? [
          {
            key: 'key' as const,
            header: 'Actions',
            render: (row: MemberRow) => (
              <Button
                variant="ghost"
                disabled={!canEdit || adding}
                onClick={() =>
                  void save(
                    roster.filter((key) => key !== row.key),
                    `Removed ${row.name} from ${group.name}.`,
                  )
                }
              >
                Remove<span className="sr-only"> {row.name}</span>
              </Button>
            ),
          },
        ]
      : []),
  ]
  return (
    <Panel>
      <h2 className="sr-only">Members</h2>
      {canManage && canOpenDevices && adding ? (
        <GroupAddDevices
          existing={roster}
          groupName={group.name}
          revision={revision.revision}
          busy={busy}
          stale={stale}
          failure={failure}
          onClose={() => setAdding(false)}
          onReload={reload}
          onSave={(selected) =>
            void save(
              [...roster, ...selected],
              `Added ${selected.length} device${selected.length === 1 ? '' : 's'} to ${group.name}.`,
            )
          }
        />
      ) : failure === '' ? null : (
        <p role="alert">{failure}</p>
      )}
      {notice === '' ? null : <p role="status">{notice}</p>}
      {removals.checking}
      {removals.dialog}
      {group.kind === 'dynamic' ? (
        <p className="ui-text-secondary">
          Membership comes from the published roster.
          {evidence.size > 0 || directoryIncomplete
            ? ' Current SCIM readings are for the saved rule and can differ from the last evaluation.'
            : ''}
        </p>
      ) : null}
      {directoryIncomplete ? (
        <p role="status">Directory evidence did not fit for all members.</p>
      ) : null}
      {canOpenDevices && group.memberCount > 0 && !linuxOnlyGroup(detail) ? (
        <p>
          <Link
            to={consoleHref('fleet', undefined, { groupId: group.id })}
            state={{ groupRevision: revision.revision }}
          >
            Review devices for bulk actions
          </Link>{' '}
          <span className="ui-text-secondary">
            Across all {group.memberCount} membership{' '}
            {group.memberCount === 1 ? 'record' : 'records'}. Linked records can
            refer to one device. Check eligibility before sending.
          </span>
        </p>
      ) : null}
      {canOpenDevices && detail.endpointMembersIncomplete ? (
        <p role="status">
          All members are listed, but display details for some agent devices did
          not fit.
        </p>
      ) : null}
      <GroupListSearch
        search={search}
        id="group-members-search"
        label="Search members"
        subject="members"
        counts={{ visible: visible.length, loaded: rows.length }}
        actions={
          <>
            {canManage && canOpenDevices ? (
              <Button
                variant="primary"
                disabled={!canEdit}
                onClick={() => {
                  setFailure('')
                  setAdding(true)
                }}
              >
                Add devices
              </Button>
            ) : null}
            {stale && !adding ? (
              <Button variant="secondary" onClick={reload}>
                Reload membership
              </Button>
            ) : null}
          </>
        }
      />
      <Table
        layout="cards"
        caption="Group members"
        columns={columns}
        rows={order(visible)}
        rowKey={(row) => row.key}
        sort={sort}
        onSortChange={setSort}
        empty={
          rows.length === 0
            ? 'This group has no members at its current revision.'
            : 'No members match this search.'
        }
      />
    </Panel>
  )
}

function DirectoryEvidence({
  terms,
}: {
  readonly terms: readonly DirectoryTermEvidence[] | undefined
}) {
  if (terms === undefined) return 'Not available'
  return (
    <ul>
      {terms.map(({ fact, op, expected, value, verdict, observedAt }) => (
        <li key={JSON.stringify([fact, op, expected])}>
          {fact === assignedDirectoryGroupFact
            ? 'Group'
            : fact === 'assigned_directory_department'
              ? 'Department'
              : 'Title'}
          : {value ?? 'Unavailable'}
          {' - '}
          Rule: {op.replaceAll('_', ' ')} {expected}
          {' - '}
          {verdict === 'true'
            ? 'Term matches'
            : verdict === 'false'
              ? 'Term does not match'
              : 'Term unknown'}
          {' - SCIM push: '}
          {observedAt === null ? (
            'age unknown'
          ) : (
            <Timestamp value={{ kind: 'rfc3339', value: observedAt }} />
          )}
        </li>
      ))}
    </ul>
  )
}

// The URL owns the view, not the read. Sorting and filtering never fetch
// another page or change the roster or revision order used by the actions.
function useGroupListView<Row, Key extends string>(
  sortValues: Readonly<Record<Key, (row: Row) => string | number>>,
  initialSort: TableSort<Key> | null = null,
) {
  const { state } = useLocation()
  const [parameters, setParameters] = useSearchParams()
  const value = parameters.get('search') ?? ''
  const key = parameters.get('sort')
  const direction = parameters.get('direction')
  const sort: TableSort<Key> | null =
    key !== null &&
    Object.hasOwn(sortValues, key) &&
    (direction === 'asc' || direction === 'desc')
      ? {
          key: key as Key,
          direction: direction === 'asc' ? 'ascending' : 'descending',
        }
      : initialSort
  const change = (update: (query: URLSearchParams) => void) =>
    setParameters(
      (current) => {
        const query = new URLSearchParams(current)
        update(query)
        return query
      },
      { replace: true, preventScrollReset: true, state },
    )
  const setValue = (next: string) =>
    change((query) => {
      if (next === '') query.delete('search')
      else query.set('search', next)
    })
  const setSort = (next: TableSort<Key>) =>
    change((query) => {
      query.set('sort', next.key)
      query.set('direction', next.direction === 'ascending' ? 'asc' : 'desc')
    })
  function order(rows: readonly Row[]) {
    if (sort === null) return rows
    const read = sortValues[sort.key]
    return [...rows].sort((left, right) => {
      const a = read(left)
      const b = read(right)
      const comparison =
        typeof a === 'number' && typeof b === 'number'
          ? a - b
          : String(a).localeCompare(String(b))
      return sort.direction === 'ascending' ? comparison : -comparison
    })
  }
  return {
    search: { value, setValue, term: value.trim().toLowerCase() },
    sort,
    setSort,
    order,
  }
}

function GroupListSearch({
  search,
  id,
  label,
  subject,
  counts,
  actions,
}: {
  readonly search: ReturnType<typeof useGroupListView>['search']
  readonly id: string
  readonly label: string
  readonly subject: string
  readonly counts: { readonly visible: number; readonly loaded: number } | null
  readonly actions?: ReactNode
}) {
  return (
    <div className="console-list-page__toolbar">
      <div className="flex flex-wrap items-end gap-3">
        <Field id={id} label={label}>
          <input
            type="search"
            value={search.value}
            onChange={(event) => search.setValue(event.currentTarget.value)}
          />
        </Field>
        {search.value !== '' ? (
          <Button variant="secondary" onClick={() => search.setValue('')}>
            Clear search
          </Button>
        ) : null}
        {search.term === '' || counts === null ? null : (
          <p role="status">
            Showing {counts.visible} of {counts.loaded} loaded {subject}.
          </p>
        )}
      </div>
      {actions ? (
        <div className="console-list-page__actions">{actions}</div>
      ) : null}
    </div>
  )
}

const assignmentSortValues = {
  name: (item: AssignedItem) => item.name,
  kind: (item: AssignedItem) => assignedItemKindLabel(item.kind),
  relation: (item: AssignedItem) => assignedItemRelationLabel(item.relation),
}

const assignedItemLinkRoutes: Partial<
  Record<AssignedItem['kind'], ConsoleRouteId>
> = {
  profile: 'mdm-configuration',
  app: 'mdm-apps-catalogue',
  'profile-layer': 'mdm-profiles',
  'declaration-layer': 'mdm-declarations',
}

function AssignedItemsTab({
  currentRevision,
  linuxOnly,
  groupId,
  canDelete,
  onMissing,
  assignments,
  retryAssignments,
}: {
  readonly groupId: string
  readonly assignments: AssignedItemsResult | 'failed' | null
  readonly retryAssignments: () => void
  readonly linuxOnly: boolean
  readonly currentRevision: number
  readonly canDelete: boolean
  readonly onMissing: () => void
}) {
  const session = useCapabilities()
  const { appleMDMDisabled } = session
  const { search, sort, setSort, order } =
    useGroupListView(assignmentSortValues)
  const visible =
    assignments === null || assignments === 'failed'
      ? []
      : assignments.items.filter((item) =>
          [
            item.name,
            assignedItemKindLabel(item.kind),
            assignedItemRelationLabel(item.relation),
          ].some((field) => field.toLowerCase().includes(search.term)),
        )
  const duplicateLabels = new Map<string, number>()
  for (const item of assignments === null || assignments === 'failed'
    ? []
    : assignments.items) {
    const label = `${item.kind}:${item.name.trim().toLowerCase()}`
    duplicateLabels.set(label, (duplicateLabels.get(label) ?? 0) + 1)
  }
  const columns: readonly TableColumn<
    AssignedItem,
    keyof typeof assignmentSortValues
  >[] = [
    {
      key: 'name',
      header: 'Item',
      sortKey: 'name',
      render: (item) => {
        const path = assignedItemPath(item.kind, item.id)
        const route = assignedItemLinkRoutes[item.kind]
        const visible =
          route === undefined || consoleLinkVisible(route, session)
        return (
          <>
            {path === null || !visible ? (
              item.name
            ) : (
              <Link to={path}>{item.name}</Link>
            )}
            {(duplicateLabels.get(
              `${item.kind}:${item.name.trim().toLowerCase()}`,
            ) ?? 0) > 1 ? (
              <small className="group-record__device-context">
                Ref {item.id.slice(-8)}
              </small>
            ) : null}
          </>
        )
      },
    },
    {
      key: 'kind',
      header: 'Type',
      sortKey: 'kind',
      render: assignmentSortValues.kind,
    },
    {
      key: 'relation',
      header: 'Assignment',
      sortKey: 'relation',
      render: assignmentSortValues.relation,
    },
  ]
  return (
    <Panel>
      <h2>Assigned items</h2>
      <GroupListSearch
        search={search}
        id="group-assigned-search"
        label="Search assigned items"
        subject="assignments"
        counts={
          assignments === null || assignments === 'failed'
            ? null
            : { visible: visible.length, loaded: assignments.items.length }
        }
        actions={
          !appleMDMDisabled &&
          !linuxOnly &&
          consoleLinkVisible('mdm-cohorts', session) ? (
            <Link to={consoleHref('mdm-cohorts')}>Revise assignments</Link>
          ) : null
        }
      />
      {assignments === null ? (
        <p role="status">Loading assigned items…</p>
      ) : assignments === 'failed' ? (
        <ErrorState
          message="Assigned items could not be loaded."
          action={
            <Button variant="outline" onClick={retryAssignments}>
              Try again
            </Button>
          }
        />
      ) : (
        <>
          {assignments.restricted ? (
            <p role="status">
              This list is incomplete. Some types of assignment cannot be shown
              here.
            </p>
          ) : null}
          {assignments.truncated ? (
            <p role="status">
              Some visible assignments did not fit in this list.
            </p>
          ) : null}
          <Table
            caption="Items assigned to this group"
            columns={columns}
            rows={order(visible)}
            rowKey={(item) => item.key}
            sort={sort}
            onSortChange={setSort}
            empty={
              assignments.items.length > 0
                ? 'No assigned items match this search.'
                : assignments.restricted || assignments.truncated
                  ? 'No assignments to show for this group.'
                  : 'Nothing is assigned to this group.'
            }
          />
          {canDelete &&
          assignments.items.length === 0 &&
          !assignments.truncated ? (
            <DeleteGroupAction
              key={currentRevision}
              groupId={groupId}
              currentRevision={currentRevision}
              onMissing={onMissing}
            />
          ) : canDelete ? (
            <p>Remove this group’s assignments before deleting it.</p>
          ) : null}
        </>
      )}
    </Panel>
  )
}

function deletionFailure(cause: ConsoleAPIErrorCause | undefined): string {
  if (cause?.kind === 'http-status' && cause.status === 403)
    return 'You do not have permission to delete this group.'
  if (cause?.kind === 'http-status' && cause.status === 409) {
    if (cause.code === 'code-owned')
      return 'This group is managed in code. Make the change there instead.'
    if (cause.code === 'stale-group-revision')
      return 'This group changed. Refresh the page and check the group before trying again.'
    if (cause.code === 'group-in-use') {
      if (cause.reason === 'agent-enrolment-history')
        return 'A retained agent enrolment record prevents deletion even when the group is empty. Keep this group to preserve enrolment history.'
      if (cause.reason === 'agent-rollout-enabled')
        return 'An automatic agent rollout adds new agents to this group. Choose another target group in that rollout or turn it off.'
      return 'This group is still in use. An assignment or a retained record may prevent deletion.'
    }
  }
  return 'The group could not be deleted. Refresh the group to see its current state.'
}

function DeleteGroupAction({
  groupId,
  currentRevision,
  onMissing,
}: {
  readonly groupId: string
  readonly currentRevision: number
  readonly onMissing: () => void
}) {
  const { state } = useLocation()
  const navigate = useNavigate()
  const [confirming, setConfirming] = useState(false)
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState('')

  async function remove() {
    setPending(true)
    setFailure('')
    try {
      await deleteGroup(groupId, { expectedRevision: currentRevision })
      void navigate('/devices/groups', { replace: true, state })
    } catch (error) {
      const cause = toConsoleAPIError(error)?.cause
      if (cause?.kind === 'http-status' && cause.status === 404) {
        onMissing()
        return
      }
      setFailure(deletionFailure(cause))
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-3">
      {confirming ? (
        <>
          <p>Delete this group? Its devices will not be deleted.</p>
          <Button
            variant="secondary"
            disabled={pending}
            onClick={() => setConfirming(false)}
          >
            Cancel
          </Button>
          <Button
            variant="destructive"
            disabled={pending}
            onClick={() => void remove()}
          >
            {pending ? 'Deleting…' : 'Confirm delete group'}
          </Button>
        </>
      ) : (
        <Button variant="destructive" onClick={() => setConfirming(true)}>
          Delete group
        </Button>
      )}
      {failure ? <p role="alert">{failure}</p> : null}
    </div>
  )
}

const historyWindow = 20
const historySortValues = {
  revision: (row: DeviceGroupRevision) => row.revision,
  createdAt: (row: DeviceGroupRevision) => Date.parse(row.createdAt),
  endpointIds: (row: DeviceGroupRevision) =>
    row.endpointIds.length + row.mdmMembers.length,
  name: (row: DeviceGroupRevision) => row.name,
}

function HistoryTab({
  groupId,
  currentRevision,
}: {
  readonly groupId: string
  readonly currentRevision: number
}) {
  // What was read belongs to the group and revision it was read for: another
  // group, or the same group at a later revision, shows loading until its own
  // revisions arrive, never the earlier rows.
  const historyKey = `${groupId}:${currentRevision}`
  const { search, sort, setSort, order } = useGroupListView<
    DeviceGroupRevision,
    keyof typeof historySortValues
  >(historySortValues, {
    key: 'revision',
    direction: 'descending',
  })
  const [loaded, setLoaded] = useState<Keyed<{
    readonly revisions: readonly DeviceGroupRevision[]
    readonly failed: boolean
  }> | null>(null)
  const current = keyedValue(loaded, historyKey)
  const revisions = current?.revisions ?? []
  const state: 'loading' | 'ready' | 'failed' =
    current === null ? 'loading' : current.failed ? 'failed' : 'ready'
  useEffect(() => {
    let active = true
    // `+ 1` reads one older revision so the oldest row can report its change.
    loadRevisionWindow(
      defaultAPI,
      groupId,
      currentRevision,
      historyWindow + 1,
    ).then(
      (value) => {
        if (active)
          setLoaded({
            key: `${groupId}:${currentRevision}`,
            value: { revisions: value, failed: false },
          })
      },
      () => {
        if (active)
          setLoaded({
            key: `${groupId}:${currentRevision}`,
            value: { revisions: [], failed: true },
          })
      },
    )
    return () => {
      active = false
    }
  }, [groupId, currentRevision])
  const [older, setOlder] = useState<'idle' | 'loading' | 'failed'>('idle')
  async function showEarlier() {
    const oldest = revisions[revisions.length - 1]?.revision ?? 1
    const requestedFor = historyKey
    setOlder('loading')
    try {
      const more = await loadRevisionWindow(
        defaultAPI,
        groupId,
        oldest - 1,
        historyWindow,
      )
      // Rows read for another group or revision are not this table's.
      setLoaded((now) =>
        now === null || now.key !== requestedFor
          ? now
          : {
              key: now.key,
              value: {
                ...now.value,
                revisions: mergeRevisions(now.value.revisions, more),
              },
            },
      )
      setOlder('idle')
    } catch {
      setOlder('failed')
    }
  }
  const exhausted = (revisions[revisions.length - 1]?.revision ?? 1) <= 1
  // Until the first revision is loaded the oldest read only serves the diff.
  const shown = exhausted ? revisions : revisions.slice(0, -1)
  const visible = shown.filter((row) =>
    [String(row.revision), row.name, row.createdByUserId].some((field) =>
      field.toLowerCase().includes(search.term),
    ),
  )
  const columns: readonly TableColumn<
    DeviceGroupRevision,
    keyof typeof historySortValues
  >[] = [
    {
      key: 'revision',
      header: 'Revision',
      sortKey: 'revision',
      initialDirection: 'descending',
      render: historySortValues.revision,
    },
    {
      key: 'createdAt',
      header: 'Saved',
      sortKey: 'createdAt',
      initialDirection: 'descending',
      render: (row) => (
        <Timestamp value={{ kind: 'rfc3339', value: row.createdAt }} />
      ),
    },
    {
      key: 'endpointIds',
      header: 'Members',
      sortKey: 'endpointIds',
      render: historySortValues.endpointIds,
    },
    {
      key: 'membershipDigest',
      header: 'Change',
      render: (row) => {
        const index = revisions.findIndex(
          (item) => item.revision === row.revision,
        )
        const previous = revisions[index + 1]
        if (previous === undefined && row.revision > 1)
          return 'Earlier revision not loaded'
        const { added, removed } = revisionChange(
          previous === undefined ? null : revisionMemberKeys(previous),
          revisionMemberKeys(row),
        )
        return added === 0 && removed === 0
          ? 'No membership change'
          : `${added} added, ${removed} removed`
      },
    },
    {
      key: 'name',
      header: 'Name',
      sortKey: 'name',
      render: historySortValues.name,
    },
    {
      key: 'createdByUserId',
      header: 'Saved by',
      render: (row) => (
        <details>
          <summary>Actor reference</summary>
          <IdentifierCopy
            label="actor identifier"
            value={row.createdByUserId}
          />
        </details>
      ),
    },
  ]
  return (
    <Panel>
      <h2>History</h2>
      <GroupListSearch
        search={search}
        id="group-history-search"
        label="Search revisions"
        subject="revisions"
        counts={
          state === 'ready'
            ? { visible: visible.length, loaded: shown.length }
            : null
        }
        actions={
          state === 'ready' && !exhausted ? (
            <Button
              variant="secondary"
              disabled={older === 'loading'}
              onClick={() => void showEarlier()}
            >
              Show earlier revisions
            </Button>
          ) : null
        }
      />
      {current !== null && older === 'failed' ? (
        <p role="alert">Earlier revisions could not be loaded.</p>
      ) : null}
      {state === 'loading' ? <p role="status">Loading revisions…</p> : null}
      {state === 'failed' ? (
        <p role="alert">
          The revision history could not be loaded. Retry by reloading the page.
        </p>
      ) : null}
      {state === 'ready' ? (
        <>
          {exhausted ? null : (
            <p role="status">Only loaded revisions are searched and sorted.</p>
          )}
          <Table
            caption="Group revisions"
            columns={columns}
            rows={order(visible)}
            rowKey={(row) => String(row.revision)}
            sort={sort}
            onSortChange={setSort}
            empty={
              shown.length === 0
                ? 'This group has no revisions.'
                : 'No loaded revisions match this search.'
            }
          />
        </>
      ) : null}
    </Panel>
  )
}
