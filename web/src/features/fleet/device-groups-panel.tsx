import { useUnsavedChanges } from '../../components/unsaved-changes'
import { Link } from 'react-router'
import {
  NativeSelect,
  NativeSelectOptGroup,
  NativeSelectOption,
  Popover,
  PopoverContent,
  PopoverTitle,
  PopoverTrigger,
  Input,
  Textarea,
} from '@m7kni/ui'
import { actionClassName } from '../../components/action-class-name'
import {
  OwnershipBadge,
  OwnershipSummary,
  type CodeOwnership,
} from '../code-ownership/ownership'
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react'
import { createOwnerApiClient } from '../../admin-api'
import {
  ListControls,
  DevicePicker,
  Dialog,
  EmptyState,
  ErrorState,
  Button,
  Field,
  Panel,
  Skeleton,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
  validateUUIDIdentifier,
  IdentifierCopy,
} from '../../components'
import { FilterBar } from '../../components/filter-bar'
import { SavedGroupPicker } from '../../components/saved-group-picker'
import { consoleHref } from '../../lib/console-links'
import { CreateDrawer } from '../../components/create-drawer'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  assignedDirectoryGroupFact,
  createDeviceGroupsAPI,
  dynamicRuleMaximumDepth,
  dynamicRuleMaximumTerms,
  parseDynamicRule,
  ruleUsesDeviceReportedFacts,
  type DeviceGroup,
  type DeviceGroupsAPI,
  type DynamicPredicate,
  type DynamicPredicateOption,
  type DynamicRule,
  type DynamicRulePreview,
} from './device-groups-api'
import { ruleLabel } from '../mdm-posture/presentation'
import { MatchingExportButton } from '../export/MatchingExportPanel'
import { someoneLeaves, useAppRemovalReview } from './group-app-removals'
import {
  groupRosterInput,
  groupRosterKeys,
  groupMemberOptions,
  groupRosterSource,
  type GroupRosterClient,
} from './group-roster'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from './fleet-surface-contracts'
import {
  assignedItemKindLabel,
  groupDetailPath,
  groupKindLabel,
  type AssignedItem,
} from '../fleet-groups/group-model'

type State = 'loading' | 'ready' | 'failed' | 'partial-failed'
type GroupRow = DeviceGroup & {
  readonly assigned?: never
  readonly diagnostics?: never
}
const defaultAPI = createDeviceGroupsAPI()

// Reached through Fleet > Groups; authority still comes from capabilities.
/** What the operator reads when the server refuses a save built on an old revision. */
export const staleGroupRevisionMessage =
  'This group changed while you were editing. Reload it and apply your change again. Nothing was saved.'

export function isStaleGroupRevision(error: unknown): boolean {
  return (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 409 &&
    error.cause.code === 'stale-group-revision'
  )
}

/** The message after a failed group revision save. */
export function groupRevisionSaveFailureMessage(error: unknown): string {
  if (isStaleGroupRevision(error)) return staleGroupRevisionMessage
  return `The group revision could not be saved. ${error instanceof ConsoleAPIError ? consoleAPIErrorMessage(error) : 'The browser could not complete the request.'}`
}

export type GroupListView = {
  readonly search: string
  readonly sort: TableSort<'name' | 'updatedAt'>
}

// Keep keystrokes local until the search is applied. Rebuilding the roster
// and the device picker for every draft character does no useful work.
function GroupSearch({
  search,
  sort,
  updateView,
}: GroupListView & { readonly updateView: (view: GroupListView) => void }) {
  const [searchDraft, setSearchDraft] = useState(search)
  useEffect(() => {
    const next = searchDraft.trim()
    if (next === search) return
    const timer = window.setTimeout(
      () => updateView({ search: next, sort }),
      250,
    )
    return () => window.clearTimeout(timer)
  }, [searchDraft, search, sort, updateView])

  return (
    <FilterBar
      label="Saved device group controls"
      activeFilters={
        search === '' ? [] : [{ key: 'search', label: `Search: ${search}` }]
      }
      onClear={
        search === ''
          ? undefined
          : () => {
              setSearchDraft('')
              updateView({ search: '', sort })
            }
      }
    >
      <Field id="device-group-search" label="Search groups">
        <Input
          placeholder="Search groups"
          value={searchDraft}
          onChange={(event) => setSearchDraft(event.target.value)}
        />
      </Field>
    </FilterBar>
  )
}

export function DeviceGroupsPanel({
  appleMDMDisabled = false,
  view,
  onViewChange,
  canReadDiagnostics = false,
  canOpenFleet = false,
  canManage = false,
  client = defaultAPI,
  refreshToken = 0,
  deviceClient,
  assignments,
  assignmentNotes,
  toolbarActions,
  refreshAction,
}: {
  readonly view?: GroupListView
  readonly onViewChange?: (view: GroupListView) => void
  readonly canReadDiagnostics?: boolean
  readonly canOpenFleet?: boolean
  readonly canManage?: boolean
  readonly client?: DeviceGroupsAPI
  readonly refreshToken?: number
  readonly deviceClient?: GroupRosterClient
  readonly appleMDMDisabled?: boolean
  /** A partial view of the items assigned to each group. */
  readonly assignments?: ReadonlyMap<string, readonly AssignedItem[]> | null
  /** Why the partial assignment view may omit items. */
  readonly assignmentNotes?: readonly string[]
  readonly toolbarActions?: ReactNode
  readonly refreshAction?: ReactNode
}) {
  const pickerClient = useMemo(
    () => deviceClient ?? createOwnerApiClient(),
    [deviceClient],
  )
  const [localView, setLocalView] = useState<GroupListView>({
    search: '',
    sort: { key: 'name', direction: 'ascending' },
  })
  const { search, sort } = view ?? localView
  const updateView = onViewChange ?? setLocalView
  const listState = { groupList: { search, sort } }
  const searchRef = useRef(search)
  searchRef.current = search
  const [items, setItems] = useState<readonly DeviceGroup[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [state, setState] = useState<State>('loading')
  const [message, setMessage] = useState('')
  const request = useRef(0)
  const revisionRequest = useRef(0)
  // The revision the open editor was read at; a save is refused if it moved.
  const [editingRevision, setEditingRevision] = useState<number | null>(null)
  const itemsRef = useRef<readonly DeviceGroup[]>([])
  const itemsSearch = useRef(search)
  const [editingID, setEditingID] = useState('')
  const [createKind, setCreateKind] = useState<DeviceGroup['kind']>('static')
  // After create succeeds, resume on this group at the first unfinished step.
  const [createStep, setCreateStep] = useState<'save-rule' | 'evaluate' | null>(
    null,
  )
  const createAttempt = useRef<{ body: string; key: string } | null>(null)
  const submitting = useRef(false)
  const creating = editingID === '' || createStep !== null
  const creatingRule = creating && createKind === 'dynamic'
  const showRuleControls = !creating || creatingRule
  // Mount the picker on first use and retain its search and selected names
  // when the drawer closes with an unfinished draft.
  const [drawer, setDrawer] = useState<'unused' | 'open' | 'closed'>('unused')
  const [switchTo, setSwitchTo] = useState<string | null>(null)
  const [revisionReadFailed, setRevisionReadFailed] = useState(false)
  const createOpen = drawer === 'open'
  const [ownershipGroupID, setOwnershipGroupID] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [roster, setRoster] = useState<readonly string[]>([])
  // The members the open group has, to know whether the draft leaves one out.
  const [savedRoster, setSavedRoster] = useState<readonly string[]>([])
  const removals = useAppRemovalReview(client)
  const [editingKind, setEditingKind] = useState<DeviceGroup['kind']>('static')
  const [hadMDMMembers, setHadMDMMembers] = useState(false)
  const pickerSource = useMemo(
    () =>
      groupRosterSource(pickerClient, {
        agentsOnly: appleMDMDisabled || editingKind === 'dynamic',
      }),
    [appleMDMDisabled, editingKind, pickerClient],
  )
  const [memberOptions, setMemberOptions] = useState<
    ReturnType<typeof groupMemberOptions>
  >([])
  const [mutationMessage, setMutationMessage] = useState('')
  const [listNotice, setListNotice] = useState('')
  const [mutationBusy, setMutationBusy] = useState(false)
  const [dynamicOptions, setDynamicOptions] = useState<
    readonly DynamicPredicateOption[]
  >([])
  const [dynamicRule, setDynamicRule] =
    useState<DynamicRule>(emptyDynamicRule())
  const [dynamicRuleEditable, setDynamicRuleEditable] = useState(false)
  const [savedDetails, setSavedDetails] = useState({
    name: '',
    description: '',
  })
  const [originalRule, setOriginalRule] = useState<DynamicRule | null>(null)
  const dirtyDraft =
    createStep !== null ||
    name !== savedDetails.name ||
    description !== savedDetails.description ||
    (originalRule !== null &&
      JSON.stringify(originalRule) !== JSON.stringify(dynamicRule)) ||
    roster.length !== savedRoster.length ||
    roster.some((id, index) => id !== savedRoster[index])
  useUnsavedChanges(canManage && dirtyDraft)
  const [dynamicMessage, setDynamicMessage] = useState('')
  const [dynamicOptionsMessage, setDynamicOptionsMessage] = useState('')
  const [dynamicBusy, setDynamicBusy] = useState(false)
  const [previewMessage, setPreviewMessage] = useState('')
  const [previewMembers, setPreviewMembers] = useState<
    ReturnType<typeof groupMemberOptions>
  >([])
  const canEditRule =
    showRuleControls &&
    (creatingRule || dynamicRuleEditable) &&
    dynamicOptions.length > 0 &&
    dynamicOptionsMessage === ''
  const validRule = useMemo(
    () =>
      canEditRule ? editableDynamicRule(dynamicRule, dynamicOptions) : null,
    [canEditRule, dynamicRule, dynamicOptions],
  )
  useEffect(() => {
    if (!canManage || !createOpen) return
    let active = true
    void client
      .ruleOptions()
      .then((options) => {
        if (!active) return
        setDynamicOptions(options)
        setDynamicOptionsMessage('')
        setDynamicRule((current) =>
          'predicate' in current && current.predicate.fact === ''
            ? emptyDynamicRule(options)
            : current,
        )
      })
      .catch(() => {
        if (active)
          setDynamicOptionsMessage(
            'Dynamic predicate options could not be loaded. Editing is unavailable.',
          )
      })
    return () => {
      active = false
    }
  }, [canManage, client, createOpen])
  const load = useCallback(
    async (append = false, next?: string, activeSearch = searchRef.current) => {
      const generation = ++request.current
      if (!append) {
        setState('loading')
        // Same-search refreshes can retain the visible rows. Neither the
        // rows nor their continuation cursor belongs to a new search.
        if (activeSearch !== itemsSearch.current) {
          itemsSearch.current = activeSearch
          itemsRef.current = []
          setItems([])
          setCursor(null)
        }
      }
      setMessage('')
      try {
        const page = await client.list({
          search: activeSearch || undefined,
          cursor: next,
        })
        if (generation !== request.current) return
        setItems((current) => {
          const nextItems = append ? [...current, ...page.items] : page.items
          itemsRef.current = nextItems
          return nextItems
        })
        setCursor(page.nextCursor)
        setState('ready')
      } catch (error) {
        if (generation !== request.current) return
        const cause =
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error)
            : 'The browser could not complete the request.'
        if (append || itemsRef.current.length > 0) {
          setState('partial-failed')
          setMessage(
            `Some saved groups remain visible. ${cause} Retry when ready.`,
          )
        } else {
          setState('failed')
          setMessage(
            `Saved groups could not be loaded. ${cause} Retry when ready.`,
          )
        }
      }
    },
    [client],
  )
  useEffect(() => {
    void load(false, undefined, search)
  }, [load, refreshToken, search])
  const [loadedOwnership, setLoadedOwnership] = useState<{
    id: string
    ownership: CodeOwnership | null
  } | null>(null)
  const managed =
    editingID !== '' &&
    (loadedOwnership?.id === editingID
      ? loadedOwnership.ownership?.state
      : items.find((group) => group.id === editingID)?.ownership?.state) ===
      'code-owned'
  const ownershipGroup = items.find((group) => group.id === ownershipGroupID)
  const visibleItems = [...items].sort((left, right) => {
    const comparison = left[sort.key].localeCompare(right[sort.key])
    return sort.direction === 'ascending' ? comparison : -comparison
  })
  const columns: readonly TableColumn<GroupRow, 'name' | 'updatedAt'>[] = [
    {
      key: 'name',
      header: 'Group',
      render: (group) => (
        <Link
          className="console-row-name"
          title={group.name}
          to={groupDetailPath(group.id)}
          state={listState}
        >
          {group.name}
        </Link>
      ),
      sortKey: 'name',
    },
    {
      key: 'kind',
      header: 'Kind',
      render: (group) => groupKindLabel(group.kind),
    },
    {
      key: 'memberCount',
      header: 'Members',
      render: (group) => group.memberCount,
    },
    {
      key: 'ownership',
      header: 'Ownership',
      render: (group) => (
        <>
          <OwnershipBadge ownership={group.ownership} />{' '}
          {group.ownership === null ? null : (
            <Button
              variant="secondary"
              onClick={() => setOwnershipGroupID(group.id)}
            >
              Ownership details
              <span className="sr-only"> for {group.name}</span>
            </Button>
          )}
        </>
      ),
    },
    {
      key: 'id',
      header: 'Group ID',
      render: (group) => (
        <details>
          <summary>Show ID</summary>
          <IdentifierCopy variant="ghost" label="group ID" value={group.id} />
        </details>
      ),
    },
    {
      key: 'assigned',
      header: 'Assigned items',
      render: (group) => (
        <AssignedItemsSummary
          groupId={group.id}
          listState={listState}
          items={assignments?.get(group.id) ?? []}
        />
      ),
    },
    ...(canReadDiagnostics || canOpenFleet || canManage
      ? [
          {
            key: 'diagnostics' as const,
            header: 'Actions',
            render: (group: DeviceGroup) => (
              <div className="fleet-actions group-row-actions">
                {canManage && group.ownership?.state !== 'code-owned' ? (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={busy || createStep !== null}
                    onClick={() => openEditor(group.id)}
                  >
                    Revise<span className="sr-only"> group {group.name}</span>
                  </Button>
                ) : null}
                {canOpenFleet ? (
                  <Link
                    to={consoleHref('fleet', undefined, { groupId: group.id })}
                  >
                    View devices
                    <span className="sr-only"> in {group.name}</span>
                  </Link>
                ) : null}
                {canReadDiagnostics ? (
                  <Link
                    to={consoleHref('diagnostics-level', undefined, {
                      scope: 'group',
                      target: group.id,
                    })}
                  >
                    Diagnostics
                    <span className="sr-only"> for {group.name}</span>
                  </Link>
                ) : null}
              </div>
            ),
          },
        ]
      : []),
    {
      key: 'description',
      header: 'Description',
      render: (group) =>
        group.description ? (
          <span title={group.description} className="console-row-name">
            {group.description}
          </span>
        ) : (
          '—'
        ),
    },
    {
      key: 'currentRevision',
      header: 'Revision',
      render: (group) => group.currentRevision,
    },
    {
      key: 'updatedAt',
      header: 'Updated',
      render: (group) => (
        <Timestamp value={{ kind: 'rfc3339', value: group.updatedAt }} />
      ),
      sortKey: 'updatedAt',
      initialDirection: 'descending',
    },
  ]
  function showEditor(groupID: string) {
    if (editingID !== groupID) void chooseGroup(groupID)
    setDrawer('open')
  }

  function openEditor(groupID: string) {
    if (groupID === '' && createStep !== null) {
      setDrawer('open')
      return
    }
    if (groupID !== editingID && dirtyDraft) setSwitchTo(groupID)
    else showEditor(groupID)
  }

  async function chooseGroup(groupID: string) {
    const generation = ++revisionRequest.current
    setOriginalRule(null)
    setEditingID(groupID)
    setEditingRevision(null)
    setLoadedOwnership(null)
    setDynamicRuleEditable(false)
    setPreviewMessage('')
    setPreviewMembers([])
    setRevisionReadFailed(false)
    setDynamicMessage('')
    setMutationMessage('')
    if (groupID === '') {
      setSavedDetails({ name: '', description: '' })
      setSavedRoster([])
      setName('')
      setDescription('')
      setRoster([])
      setCreateKind('static')
      setEditingKind('static')
      setHadMDMMembers(false)
      setDynamicRule(emptyDynamicRule(dynamicOptions))
      return
    }
    setMutationBusy(true)
    try {
      const result = await client.read(groupID)
      if (generation !== revisionRequest.current || result.group.id !== groupID)
        return
      setLoadedOwnership({ id: groupID, ownership: result.group.ownership })
      setEditingRevision(result.revision.revision)
      setSavedDetails({
        name: result.revision.name,
        description: result.revision.description ?? '',
      })
      setName(result.revision.name)
      setDescription(result.revision.description ?? '')
      setEditingKind(result.group.kind)
      setHadMDMMembers(result.revision.mdmMembers.length > 0)
      setMemberOptions(groupMemberOptions(result))
      const members =
        result.group.kind === 'dynamic'
          ? result.revision.endpointIds
          : groupRosterKeys(result.revision)
      setRoster(members)
      setSavedRoster(members)
      try {
        const savedRule = await client.readRule(groupID)
        if (generation !== revisionRequest.current) return
        // Retain the full definition, never flatten a saved composite.
        setDynamicRule(savedRule)
        setDynamicRuleEditable(true)
        setDynamicMessage(
          `Loaded the saved dynamic rule for ${result.group.name}.`,
        )
      } catch (error) {
        if (generation !== revisionRequest.current) return
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 404
        ) {
          setDynamicRule(emptyDynamicRule(dynamicOptions))
          setDynamicRuleEditable(true)
          setDynamicMessage('This group has no saved dynamic rule yet.')
        } else {
          setDynamicRuleEditable(false)
          setDynamicMessage(
            'The saved dynamic rule could not be loaded. Reload the revision before editing the rule.',
          )
        }
      }
    } catch (error) {
      if (generation !== revisionRequest.current) return
      setMutationMessage(
        `The current group revision could not be loaded. ${error instanceof ConsoleAPIError ? consoleAPIErrorMessage(error) : 'The browser could not complete the request.'}`,
      )
      setRevisionReadFailed(true)
      setSavedDetails({ name: '', description: '' })
      setSavedRoster([])
      setName('')
      setDescription('')
      setRoster([])
      setEditingKind('static')
      setHadMDMMembers(false)
    } finally {
      if (generation === revisionRequest.current) setMutationBusy(false)
    }
  }
  async function storeDynamicRule(groupID: string, rule: DynamicRule) {
    if (!(await removals.review({ id: groupID, name }, { rule }))) return false
    await client.setRule(groupID, rule)
    setOriginalRule(null)
    setEditingKind('dynamic')
    setRoster((current) => groupRosterInput(current).endpointIds)
    setSavedRoster((current) => groupRosterInput(current).endpointIds)
    return true
  }
  async function saveDynamicRule() {
    if (
      creating ||
      managed ||
      revisionReadFailed ||
      mutationBusy ||
      dynamicBusy ||
      validRule === null
    )
      return
    setDynamicBusy(true)
    setDynamicMessage('')
    try {
      if (!(await storeDynamicRule(editingID, validRule))) return
      await evaluateSavedRule(
        editingID,
        'Rule saved, but membership could not be evaluated. Use Evaluate membership to try again.',
      )
      await load()
    } catch (error) {
      setDynamicMessage(
        `The dynamic rule could not be saved. ${error instanceof ConsoleAPIError ? consoleAPIErrorMessage(error) : 'The browser could not complete the request.'}`,
      )
    } finally {
      setDynamicBusy(false)
    }
  }
  // Preview evaluates the draft without saving it or changing membership.
  async function previewDynamicRule() {
    const rule = validRule
    if (
      rule === null ||
      client.previewRule === undefined ||
      mutationBusy ||
      dynamicBusy
    )
      return
    if (hasInvalidPreviewDateTime(rule, dynamicOptions)) {
      setPreviewMessage(
        'Enter a date and time with a time zone, for example 2026-01-01T00:00:00Z, before previewing.',
      )
      return
    }
    const generation = revisionRequest.current
    setDynamicBusy(true)
    setPreviewMessage('')
    setPreviewMembers([])
    try {
      const { counts, unknownReasons, endpointIds } =
        await client.previewRule(rule)
      if (generation !== revisionRequest.current) return
      setPreviewMessage(dynamicPreviewMessage(counts, unknownReasons))
      const readOne = pickerSource.readOne
      if (!canOpenFleet || readOne === undefined) return
      const items = await Promise.all(
        endpointIds.slice(0, 8).map((id) => readOne(id).catch(() => null)),
      )
      if (generation !== revisionRequest.current) return
      setPreviewMembers(items.filter((item) => item !== null))
    } catch (error) {
      if (generation !== revisionRequest.current) return
      setPreviewMessage(
        `The rule could not be previewed. ${error instanceof ConsoleAPIError ? consoleAPIErrorMessage(error) : 'The browser could not complete the request.'}`,
      )
    } finally {
      setDynamicBusy(false)
    }
  }
  async function evaluateSavedRule(groupID: string, failure: string) {
    try {
      const result = await client.evaluateRule(groupID)
      setRoster(result.revision.endpointIds)
      setSavedRoster(result.revision.endpointIds)
      setEditingRevision(result.revision.revision)
      const count =
        result.revision.endpointIds.length + result.revision.mdmMembers.length
      const message = `${
        result.changed
          ? `Published membership revision ${result.revision.revision}.`
          : `Membership is unchanged at revision ${result.revision.revision}.`
      } Matched ${count} device${count === 1 ? '' : 's'}.`
      setDynamicMessage(message)
      return message
    } catch (error) {
      setDynamicMessage(
        `${failure} ${error instanceof ConsoleAPIError ? consoleAPIErrorMessage(error) : 'The browser could not complete the request.'}`,
      )
      return false
    }
  }
  async function evaluateDynamicRule() {
    if (
      creating ||
      managed ||
      revisionReadFailed ||
      mutationBusy ||
      dynamicBusy
    )
      return
    setDynamicBusy(true)
    setDynamicMessage('')
    try {
      if (
        await evaluateSavedRule(
          editingID,
          'The dynamic rule could not be evaluated.',
        )
      )
        await load()
    } finally {
      setDynamicBusy(false)
    }
  }
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (
      submitting.current ||
      managed ||
      revisionReadFailed ||
      mutationBusy ||
      dynamicBusy ||
      name.trim() === '' ||
      (creatingRule && createStep !== 'evaluate' && validRule === null)
    )
      return
    const { endpointIds, enrolmentIds } = groupRosterInput(roster)
    const members = {
      endpointIds,
      ...(editingKind === 'static' && (enrolmentIds.length > 0 || hadMDMMembers)
        ? { enrolmentIds }
        : {}),
    }
    const details = {
      name: name.trim(),
      ...(description.trim() === '' ? {} : { description: description.trim() }),
    }
    submitting.current = true
    setMutationBusy(true)
    setMutationMessage('')
    setDynamicMessage('')
    try {
      let groupID = editingID
      if (groupID === '') {
        const input = {
          ...details,
          ...(creatingRule ? { endpointIds: [] } : members),
        }
        // The create may have committed even if the browser lost the response.
        const body = JSON.stringify(input)
        if (createAttempt.current?.body !== body)
          createAttempt.current = { body, key: crypto.randomUUID() }
        const created = await client.create(input, createAttempt.current.key)
        createAttempt.current = null
        groupID = created.group.id
        setEditingID(groupID)
        setEditingRevision(created.revision.revision)
        setDynamicRuleEditable(true)
        if (creatingRule) {
          setCreateStep('save-rule')
          setRoster([])
          setSavedRoster([])
          setHadMDMMembers(false)
        } else {
          setSavedRoster(roster)
          setHadMDMMembers(enrolmentIds.length > 0)
          setDynamicRule(emptyDynamicRule(dynamicOptions))
          setOriginalRule(null)
          setPreviewMessage('')
        }
      }
      if (creatingRule) {
        setSavedDetails({ name, description })
        try {
          if (createStep !== 'evaluate') {
            try {
              if (validRule === null) return
              if (!(await storeDynamicRule(groupID, validRule))) {
                setDynamicMessage(
                  'Group created. Rule save cancelled. Review the draft and try again.',
                )
                return
              }
              setCreateStep('evaluate')
            } catch (error) {
              setDynamicMessage(
                `Group created, but the rule could not be saved. Review the draft and try again. ${error instanceof ConsoleAPIError ? consoleAPIErrorMessage(error) : 'The browser could not complete the request.'}`,
              )
              return
            }
          }
          const membership = await evaluateSavedRule(
            groupID,
            'Rule saved, but membership could not be evaluated. Try again to evaluate the saved rule without creating another group.',
          )
          if (membership) {
            setCreateStep(null)
            setListNotice(`Created ${name.trim()}. ${membership}`)
            setDrawer('closed')
            void chooseGroup('')
          }
        } finally {
          await load()
        }
        return
      }
      if (!creating) {
        if (
          someoneLeaves(savedRoster, roster) &&
          !(await removals.review({ id: editingID, name }, members))
        )
          return
        const revised = await client.revise(
          editingID,
          {
            ...details,
            ...members,
            ...(editingRevision === null
              ? {}
              : { expectedRevision: editingRevision }),
          },
          crypto.randomUUID(),
        )
        setEditingRevision(revised.revision.revision)
        setSavedRoster(roster)
        setHadMDMMembers(enrolmentIds.length > 0)
      }
      setSavedDetails({ name, description })
      if (creating) {
        setListNotice(`Created ${name.trim()}.`)
        setDrawer('closed')
        void chooseGroup('')
      } else {
        setMutationMessage('Saved group revision.')
      }
      await load()
    } catch (error) {
      setMutationMessage(groupRevisionSaveFailureMessage(error))
    } finally {
      submitting.current = false
      setMutationBusy(false)
    }
  }
  const busy = mutationBusy || dynamicBusy
  return (
    <Panel>
      {canManage ? (
        <>
          <CreateDrawer
            open={createOpen}
            title={creating ? 'New group' : 'Revise group'}
            busy={busy}
            onClose={() => setDrawer('closed')}
          >
            <form onSubmit={(event) => void submit(event)}>
              {creating ? null : revisionReadFailed ? (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => void chooseGroup(editingID)}
                >
                  Retry revision
                </Button>
              ) : editingRevision !== null ? (
                <div className="flex flex-wrap items-center gap-2">
                  <span>
                    Editing {savedDetails.name}, revision {editingRevision}.
                  </span>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() => {
                      if (dirtyDraft) setSwitchTo(editingID)
                      else void chooseGroup(editingID)
                    }}
                  >
                    Reload revision
                  </Button>
                </div>
              ) : null}
              {!creating ? null : (
                <Field id="device-group-kind" label="Group kind">
                  <NativeSelect
                    value={createKind}
                    disabled={busy || createStep !== null}
                    onChange={(event) =>
                      setCreateKind(
                        event.target.value === 'dynamic' ? 'dynamic' : 'static',
                      )
                    }
                  >
                    <NativeSelectOption value="static">
                      {groupKindLabel('static')}
                    </NativeSelectOption>
                    <NativeSelectOption value="dynamic">
                      {groupKindLabel('dynamic')}
                    </NativeSelectOption>
                  </NativeSelect>
                </Field>
              )}
              {managed ? (
                <p role="status">
                  This group is managed in code. Its console controls are
                  read-only.
                </p>
              ) : null}
              <Field id="device-group-name" label="Group name">
                <Input
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  required
                  disabled={managed || busy || createStep !== null}
                />
              </Field>
              <Field id="device-group-description" label="Description">
                <Input
                  value={description}
                  onChange={(event) => setDescription(event.target.value)}
                  disabled={managed || busy || createStep !== null}
                />
              </Field>
              {drawer !== 'unused' && !creatingRule ? (
                <DevicePicker
                  id="device-group-endpoints"
                  label="Group members"
                  source={pickerSource}
                  selectedIdentifiers={roster}
                  selectedOptions={memberOptions}
                  onChange={setRoster}
                  validateIdentifier={validateUUIDIdentifier}
                  disabled={managed || busy}
                  emptyMessage="No devices are available. Paste identifiers if the device list is unavailable."
                />
              ) : null}
              {editingKind === 'dynamic' ? (
                <p>
                  Only devices with the agent are listed for a rule-based group.
                </p>
              ) : null}
              {showRuleControls ? (
                <>
                  <p>
                    Dynamic rules use only facts offered by the control plane.
                    Membership is evaluated when you save a rule. Previewing
                    does not save your draft or change membership.
                  </p>
                  <DynamicRuleEditor
                    groupPicker={{ client, editingID }}
                    rule={dynamicRule}
                    options={dynamicOptions}
                    onChange={(rule) => {
                      setOriginalRule(originalRule ?? dynamicRule)
                      setDynamicRule(rule)
                      setPreviewMessage('')
                      setPreviewMembers([])
                    }}
                    disabled={
                      managed ||
                      busy ||
                      !canEditRule ||
                      createStep === 'evaluate'
                    }
                  />
                  {ruleUsesDeviceReportedFacts(
                    dynamicRule,
                    dynamicOptions,
                    items,
                  ) ? (
                    <p role="note">
                      Warning: this rule uses device-reported facts. A device
                      can change its own reported facts, so use this group for
                      access scope only when that matches your trust model.
                    </p>
                  ) : null}
                  {canEditRule &&
                  validRule === null &&
                  createStep !== 'evaluate' ? (
                    <p role="alert">
                      Complete every supported predicate and package identity
                      before saving. Rules must have at most 32 predicates and 8
                      levels; unsupported saved rules cannot be overwritten.
                    </p>
                  ) : null}
                </>
              ) : null}
              <Button
                variant="primary"
                type="submit"
                disabled={
                  managed ||
                  busy ||
                  name.trim() === '' ||
                  revisionReadFailed ||
                  (creatingRule &&
                    createStep !== 'evaluate' &&
                    validRule === null)
                }
              >
                {mutationBusy
                  ? 'Saving group…'
                  : createStep !== null
                    ? 'Try again'
                    : creating
                      ? 'Create group'
                      : 'Save new revision'}
              </Button>
              {!creating ? (
                <Button
                  variant="secondary"
                  type="button"
                  disabled={
                    managed || busy || revisionReadFailed || validRule === null
                  }
                  onClick={() => void saveDynamicRule()}
                >
                  {dynamicBusy ? 'Working…' : 'Save dynamic rule'}
                </Button>
              ) : null}
              {!creating &&
              !dynamicRuleEditable &&
              !revisionReadFailed &&
              editingRevision !== null ? (
                <Button
                  type="button"
                  variant="secondary"
                  disabled={busy || dirtyDraft}
                  onClick={() => void chooseGroup(editingID)}
                >
                  Reload rule
                </Button>
              ) : null}
              {showRuleControls && client.previewRule !== undefined ? (
                <Button
                  variant="secondary"
                  type="button"
                  disabled={busy || validRule === null}
                  onClick={() => void previewDynamicRule()}
                >
                  Preview matches
                </Button>
              ) : null}
              {creating || editingKind !== 'dynamic' ? null : (
                <Button
                  variant="secondary"
                  type="button"
                  disabled={managed || busy || revisionReadFailed}
                  onClick={() => void evaluateDynamicRule()}
                >
                  Evaluate membership
                </Button>
              )}
              {!creating && editingKind === 'dynamic' ? (
                <p>Evaluate membership uses the last saved rule.</p>
              ) : null}
              {removals.checking}
              {mutationMessage === '' ? null : (
                <p role="status">{mutationMessage}</p>
              )}
              {!showRuleControls || dynamicOptionsMessage === '' ? null : (
                <p role="status">{dynamicOptionsMessage}</p>
              )}
              {dynamicMessage === '' ? null : (
                <p role="status">{dynamicMessage}</p>
              )}
              {!showRuleControls || previewMessage === '' ? null : (
                <p role="status">{previewMessage}</p>
              )}
              {previewMembers.length === 0 ? null : (
                <section aria-label="Sample matching devices">
                  <p>Sample devices that match the draft rule</p>
                  <ul>
                    {previewMembers.map(
                      ({ identifier, name: deviceName, serialNumber }) => (
                        <li key={identifier}>
                          {deviceName} ·{' '}
                          {serialNumber ||
                            `Agent record ${identifier.slice(-8)}`}
                        </li>
                      ),
                    )}
                  </ul>
                </section>
              )}
            </form>
          </CreateDrawer>
          {switchTo === null ? null : (
            <Dialog
              open
              portal
              title="Switch group editor?"
              onClose={() => setSwitchTo(null)}
              actions={
                <>
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => setSwitchTo(null)}
                  >
                    Keep draft
                  </Button>
                  <Button
                    type="button"
                    onClick={() => {
                      if (switchTo === editingID) void chooseGroup(editingID)
                      else {
                        setCreateStep(null)
                        showEditor(switchTo)
                      }
                      setSwitchTo(null)
                    }}
                  >
                    Discard draft and switch
                  </Button>
                </>
              }
            >
              <p>
                {switchTo === editingID
                  ? 'Reloading this revision discards the unsaved draft.'
                  : 'Switching to another group editor discards the unsaved draft.'}
              </p>
            </Dialog>
          )}
          {removals.dialog}
        </>
      ) : null}
      <div className="console-list-page__toolbar">
        <div className="console-list-page__filters">
          {listNotice ? <p role="status">{listNotice}</p> : null}
          <GroupSearch search={search} sort={sort} updateView={updateView} />
        </div>
        <div className="console-list-page__actions">
          <>
            {assignmentNotes === undefined ||
            assignmentNotes.length === 0 ? null : (
              <Popover>
                <PopoverTrigger
                  className={actionClassName({
                    variant: 'outline',
                    size: 'sm',
                  })}
                >
                  Assignment coverage notes
                </PopoverTrigger>
                <PopoverContent align="start">
                  <PopoverTitle>Assignment coverage</PopoverTitle>
                  <ul className="list-disc space-y-2 pl-5">
                    {assignmentNotes.map((note) => (
                      <li key={note}>{note}</li>
                    ))}
                  </ul>
                </PopoverContent>
              </Popover>
            )}
            {toolbarActions}
            {canManage ? (
              <Button onClick={() => openEditor('')}>New group</Button>
            ) : null}
            <ListControls>
              <Button
                variant="secondary"
                size="sm"
                disabled={visibleItems.length === 0}
                onClick={() =>
                  downloadVisiblePageCSV(
                    'fleet-groups-visible.csv',
                    visiblePageCSV(
                      [
                        'Group',
                        'Group ID',
                        'Description',
                        'Revision',
                        'Updated',
                      ],
                      visibleItems.map((group) => [
                        group.name,
                        group.id,
                        group.description,
                        group.currentRevision,
                        group.updatedAt,
                      ]),
                    ),
                  )
                }
              >
                Download<span className="sr-only"> visible groups CSV</span>
              </Button>
              <MatchingExportButton
                input={{
                  model: 'groups',
                  query:
                    search === ''
                      ? ''
                      : new URLSearchParams({ search }).toString(),
                  columns: [
                    'name',
                    'id',
                    'description',
                    'currentRevision',
                    'updatedAt',
                  ],
                }}
              />
              {refreshAction}
            </ListControls>
          </>
        </div>
      </div>
      {state === 'loading' && items.length === 0 ? (
        <Skeleton label="Loading saved device groups" />
      ) : null}
      {state === 'failed' ? (
        <ErrorState
          message={'Saved groups unavailable' + '. ' + message}
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {state === 'partial-failed' ? (
        <ErrorState
          message={'Saved groups are partial' + '. ' + message}
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {state === 'ready' && items.length === 0 ? (
        <EmptyState
          title="No saved groups"
          description="Create a named group when you need to reuse the same devices."
        />
      ) : null}
      {ownershipGroup?.ownership ? (
        <CreateDrawer
          open
          title={`Ownership of ${ownershipGroup.name}`}
          onClose={() => setOwnershipGroupID(null)}
        >
          <OwnershipSummary ownership={ownershipGroup.ownership} />
          <p>
            Group ID:{' '}
            <IdentifierCopy
              variant="ghost"
              label="group ID"
              value={ownershipGroup.id}
            />
          </p>
        </CreateDrawer>
      ) : null}
      {items.length > 0 ? (
        <Table
          caption="Saved device groups"
          columns={columns}
          rows={visibleItems}
          rowKey={(group) => group.id}
          sort={sort}
          onSortChange={(sort) => updateView({ search, sort })}
          busy={state === 'loading'}
        />
      ) : null}
      {cursor === null || state === 'loading' ? null : (
        <Button variant="secondary" onClick={() => void load(true, cursor)}>
          Load more groups
        </Button>
      )}
    </Panel>
  )
}

function AssignedItemsSummary({
  groupId,
  listState,
  items,
}: {
  readonly groupId: string
  readonly listState: { readonly groupList: GroupListView }
  readonly items: readonly AssignedItem[]
}) {
  // The list sources omit layers and other assignment types. The group
  // record reads the authorised inventory for this one group.
  const shown = items
    .slice(0, 2)
    .map((item) => `${item.name} (${assignedItemKindLabel(item.kind)})`)
    .join(', ')
  return (
    <>
      <Link to={`${groupDetailPath(groupId)}/assigned`} state={listState}>
        Not counted
      </Link>
      <details className="group-assignment-note">
        <summary>Why?</summary>
        Layers are not included.
        {shown === '' ? null : ' Known assignments: ' + shown}
      </details>
    </>
  )
}

/** The preview's counts in words; nothing is saved by a preview. */
export function dynamicPreviewMessage(
  counts: DynamicRulePreview['counts'],
  reasons?: DynamicRulePreview['unknownReasons'],
): string {
  const devices = (count: number) => `${count} device${count === 1 ? '' : 's'}`
  const details = reasons
    ? ` Of the unknown devices: ${reasons.missingOrInvalid} missing or invalid, ${reasons.stale} stale, ${reasons.unsupported} unsupported. A device can have more than one reason.`
    : ''
  return `Preview: ${devices(counts.matching)} match, ${devices(counts.notMatching)} do not match and ${devices(counts.unknown)} unknown. Unknown means the rule could not be decided: a required fact may be missing, unusable or not applicable.${details} Unknown devices are not counted as matches. Nothing was saved.`
}

type PredicateParameter = NonNullable<DynamicPredicateOption['parameter']>

// The package field carries a second operand: a package for a version
// comparison, or the posture rule whose result is compared.
export function predicateParameter(
  option: DynamicPredicateOption | undefined,
  predicate: { readonly fact: string; readonly op: string },
): PredicateParameter | null {
  if (option?.parameter)
    return option.parameter.operators.includes(predicate.op)
      ? option.parameter
      : null
  if (
    predicate.fact === 'installed_package' &&
    predicate.op.startsWith('version_')
  )
    return { label: 'Package identity', operators: [], choices: [] }
  return null
}

export function valuelessOperator(
  option: DynamicPredicateOption | undefined,
  op: string,
): boolean {
  return option?.valuelessOperators?.includes(op) ?? false
}

function humanised(value: string): string {
  const words = value.replaceAll('_', ' ').replaceAll('.', ' ')
  return words === '' ? value : words[0]!.toUpperCase() + words.slice(1)
}

export function factLabel(option: DynamicPredicateOption): string {
  return option.label ?? option.fact.replaceAll('_', ' ')
}

function groupedOptions(
  options: readonly DynamicPredicateOption[],
): [string, DynamicPredicateOption[]][] {
  const groups = new Map<string, DynamicPredicateOption[]>()
  for (const option of options) {
    const category = option.category ?? ''
    groups.set(category, [...(groups.get(category) ?? []), option])
  }
  return [...groups.entries()]
}

const operatorLabels: Readonly<Record<string, string>> = {
  equals: 'is',
  not_equals: 'is not',
  contains: 'contains',
  not_contains: 'does not contain',
  starts_with: 'starts with',
  ends_with: 'ends with',
  one_of: 'is one of',
  matches: 'matches pattern',
  less_than: 'is less than',
  less_than_or_equal: 'is at most',
  greater_than: 'is more than',
  greater_than_or_equal: 'is at least',
  present: 'is installed',
  absent: 'is not installed',
  version_equals: 'version is',
  version_not_equals: 'version is not',
  contains_identifier: 'includes',
  lacks_identifier: 'does not include',
  age_less_than: 'reported less than this many seconds ago',
  age_greater_than_or_equal: 'reported at least this many seconds ago',
}
const dateOperatorLabels: Readonly<Record<string, string>> = {
  less_than: 'is before',
  less_than_or_equal: 'is on or before',
  greater_than: 'is after',
  greater_than_or_equal: 'is on or after',
}

export function operatorLabel(
  op: string,
  option: DynamicPredicateOption | undefined,
): string {
  if (
    (option?.valueKind === 'date' || option?.valueKind === 'date-time') &&
    op in dateOperatorLabels
  )
    return dateOperatorLabels[op]!
  if (op === 'present' || op === 'absent') {
    if (option?.fact === 'open_vulnerability')
      return op === 'present' ? 'has one at or above' : 'has none at or above'
    if (
      option?.fact === 'external_group' ||
      option?.fact === 'device_group' ||
      option?.fact === assignedDirectoryGroupFact
    )
      return op === 'present' ? 'is a member of' : 'is not a member of'
    if (option !== undefined && valuelessOperator(option, op))
      return op === 'present' ? 'has a value' : 'has no value'
  }
  if (option?.valueKind === 'seconds' && op in operatorLabels)
    return `${operatorLabels[op]!} (seconds)`
  return operatorLabels[op] ?? humanised(op)
}

function valueChoices(
  option: DynamicPredicateOption | undefined,
  op: string,
): readonly { readonly value: string; readonly label: string }[] {
  if (op.startsWith('age_')) return []
  return option?.choices ?? []
}

function valueInputProps(
  option: DynamicPredicateOption | undefined,
  op: string,
): {
  type?: string
  min?: number
  step?: string
  placeholder?: string
  inputMode?: 'decimal'
} {
  if (op.startsWith('age_') || option?.valueKind === 'seconds')
    return { type: 'number', min: 0, step: '1' }
  if (option?.valueKind === 'number')
    return { type: 'number', min: 0, step: 'any' }
  if (option?.valueKind === 'decimal') return { inputMode: 'decimal' }
  if (option?.valueKind === 'integer') return { type: 'number', step: '1' }
  if (option?.valueKind === 'date') return { type: 'date' }
  if (option?.valueKind === 'date-time')
    return { placeholder: '2026-01-01T00:00:00Z' }
  return {}
}

function valueLabel(
  option: DynamicPredicateOption | undefined,
  predicate: DynamicPredicate,
  hasParameter: boolean,
): string {
  if (option?.valueKind === 'package' || predicate.fact === 'installed_package')
    return hasParameter
      ? 'Version'
      : predicate.fact === 'installed_cask'
        ? 'Cask'
        : 'Package identity'
  if (option?.fact === 'open_vulnerability') return 'Severity'
  if (option?.fact === 'installed_app') return 'Bundle identifier'
  if (predicate.op === 'one_of') return 'Values (one per line)'
  if (predicate.op === 'matches') return 'Regular expression (RE2)'
  if (predicate.op.startsWith('age_')) return 'Predicate value (seconds)'
  return option?.unit ? `Predicate value (${option.unit})` : 'Predicate value'
}

function emptyDynamicRule(
  options: readonly DynamicPredicateOption[] = [],
): DynamicRule {
  const option = options[0]
  return {
    predicate: {
      fact: option?.fact ?? '',
      op: option?.operators[0] ?? '',
      value: '',
    },
  }
}

function dynamicRuleSupported(
  rule: DynamicRule,
  options: readonly DynamicPredicateOption[],
): boolean {
  if ('predicate' in rule)
    return options.some(
      (option) =>
        option.fact === rule.predicate.fact &&
        option.operators.includes(rule.predicate.op),
    )
  if ('not' in rule) return dynamicRuleSupported(rule.not, options)
  return ('all' in rule ? rule.all : rule.any).every((child) =>
    dynamicRuleSupported(child, options),
  )
}

export function editableDynamicRule(
  rule: DynamicRule,
  options: readonly DynamicPredicateOption[],
): DynamicRule | null {
  try {
    const parsed = parseDynamicRule(rule)
    function complete(node: DynamicRule): boolean {
      if ('predicate' in node) {
        const p = node.predicate
        const option = options.find((item) => item.fact === p.fact)
        const parameterRequired = predicateParameter(option, p) !== null
        return (
          (valuelessOperator(option, p.op)
            ? p.value === ''
            : p.fact === 'device_group'
              ? p.value !== '' && validateUUIDIdentifier(p.value) === null
              : p.fact === assignedDirectoryGroupFact
                ? (option?.choices ?? []).some(
                    (choice) => choice.value === p.value,
                  )
                : p.value.trim() !== '') &&
          (parameterRequired
            ? (p.package?.trim() ?? '') !== ''
            : p.package === undefined)
        )
      }
      if ('not' in node) return complete(node.not)
      return ('all' in node ? node.all : node.any).every(complete)
    }
    return dynamicRuleSupported(parsed, options) && complete(parsed)
      ? parsed
      : null
  } catch {
    return null
  }
}

// Check shape only, including the server parser's hour and fraction variants.
const previewDateTimeShape =
  /^\d{4}-\d{2}-\d{2}T\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:\d{2})$/u

function hasInvalidPreviewDateTime(
  rule: DynamicRule,
  options: readonly DynamicPredicateOption[],
): boolean {
  if ('predicate' in rule) {
    const { fact, op, value } = rule.predicate
    const option = options.find((item) => item.fact === fact)
    return (
      option?.valueKind === 'date-time' &&
      !valuelessOperator(option, op) &&
      !previewDateTimeShape.test(value)
    )
  }
  if ('not' in rule) return hasInvalidPreviewDateTime(rule.not, options)
  return ('all' in rule ? rule.all : rule.any).some((child) =>
    hasInvalidPreviewDateTime(child, options),
  )
}

function dynamicRuleSize(rule: DynamicRule): { terms: number; depth: number } {
  if ('predicate' in rule) return { terms: 1, depth: 1 }
  const children = (
    'not' in rule ? [rule.not] : 'all' in rule ? rule.all : rule.any
  ).map(dynamicRuleSize)
  return {
    terms: children.reduce((sum, child) => sum + child.terms, 0),
    depth: 1 + Math.max(0, ...children.map((child) => child.depth)),
  }
}

type DynamicRuleKind = 'predicate' | 'all' | 'any' | 'not'
function dynamicRuleKind(rule: DynamicRule): DynamicRuleKind {
  if ('predicate' in rule) return 'predicate'
  if ('all' in rule) return 'all'
  if ('any' in rule) return 'any'
  return 'not'
}

type GroupReferencePickerSource = {
  readonly client: Pick<DeviceGroupsAPI, 'list'>
  readonly editingID: string
}

function GroupReferencePicker({
  source: { client, editingID },
  id,
  selected,
  onChange,
}: {
  readonly source: GroupReferencePickerSource
  readonly id: string
  readonly selected: string
  readonly onChange: (id: string) => void
}) {
  const [search, setSearch] = useState('')
  const [cursor, setCursor] = useState<string | undefined>(undefined)
  const [retry, setRetry] = useState(0)
  const key = JSON.stringify([search, cursor, retry])
  const [result, setResult] = useState<{
    key: string
    page: Awaited<ReturnType<DeviceGroupsAPI['list']>> | null
  } | null>(null)
  useEffect(() => {
    let active = true
    void client.list({ search: search || undefined, cursor }).then(
      (page) => {
        if (active) setResult({ key, page })
      },
      () => {
        if (active) setResult({ key, page: null })
      },
    )
    return () => {
      active = false
    }
  }, [client, search, cursor, key])
  const current = result?.key === key ? result : null
  const groups = current?.page?.items.filter((group) => group.id !== editingID)
  return (
    <>
      <Field id={`${id}-group-search`} label="Search saved groups">
        <Input
          type="search"
          value={search}
          onChange={(event) => {
            setSearch(event.target.value)
            setCursor(undefined)
          }}
        />
      </Field>
      {current === null ? (
        <p role="status">Loading saved groups…</p>
      ) : current.page === null ? (
        <Button
          variant="secondary"
          type="button"
          onClick={() => setRetry((value) => value + 1)}
        >
          Retry loading saved groups
        </Button>
      ) : (
        <SavedGroupPicker
          groups={groups ?? []}
          selected={selected}
          onChange={onChange}
          label="Referenced group"
        />
      )}
      {cursor !== undefined ? (
        <Button
          variant="secondary"
          type="button"
          onClick={() => setCursor(undefined)}
        >
          First groups
        </Button>
      ) : null}
      {current?.page?.nextCursor ? (
        <Button
          variant="secondary"
          type="button"
          onClick={() => setCursor(current.page?.nextCursor ?? undefined)}
        >
          More groups
        </Button>
      ) : null}
    </>
  )
}

// Recursive controls retain all/any/not structure and saved literal values.
export function DynamicRuleEditor({
  rule,
  options,
  onChange,
  groupPicker,
  disabled = false,
}: {
  readonly rule: DynamicRule
  readonly options: readonly DynamicPredicateOption[]
  readonly onChange: (rule: DynamicRule) => void
  readonly groupPicker?: GroupReferencePickerSource
  readonly disabled?: boolean
}) {
  const size = dynamicRuleSize(rule)
  function renderNode(
    node: DynamicRule,
    path: string,
    depth: number,
    update: (next: DynamicRule) => void,
  ) {
    const kind = dynamicRuleKind(node)
    const id = `dynamic-group-${path}`
    function convert(next: DynamicRuleKind): DynamicRule {
      if (next === kind) return node
      if (next === 'predicate') return emptyDynamicRule(options)
      if (next === 'not') return { not: node }
      const children =
        'all' in node ? node.all : 'any' in node ? node.any : [node]
      return next === 'all' ? { all: children } : { any: children }
    }
    function updatePredicate(next: DynamicPredicate) {
      update({ predicate: next })
    }
    const predicate = 'predicate' in node ? node.predicate : null
    const children = 'all' in node ? node.all : 'any' in node ? node.any : null
    const option =
      predicate === null
        ? undefined
        : options.find((item) => item.fact === predicate.fact)
    const parameter =
      predicate === null ? null : predicateParameter(option, predicate)
    return (
      <fieldset
        key={path}
        disabled={disabled || !dynamicRuleSupported(rule, options)}
      >
        <legend>
          {path === 'root'
            ? 'Dynamic target rule'
            : `Rule ${path.replace('root-', '').replaceAll('-', '.')}`}
        </legend>
        <Field
          id={`${id}-kind`}
          label="Rule kind"
          hint="Switching to a predicate replaces this branch; all/any retain their children, and negate wraps the branch."
        >
          <NativeSelect
            value={kind}
            onChange={(event) =>
              update(convert(event.target.value as DynamicRuleKind))
            }
          >
            {(['predicate', 'all', 'any', 'not'] as const).map((next) => (
              <NativeSelectOption
                key={next}
                value={next}
                disabled={
                  depth - 1 + dynamicRuleSize(convert(next)).depth >
                  dynamicRuleMaximumDepth
                }
              >
                {
                  {
                    predicate: 'Predicate',
                    all: 'Match all',
                    any: 'Match any',
                    not: 'Negate',
                  }[next]
                }
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
        {predicate === null ? null : (
          <>
            <Field
              id={`${id}-fact`}
              label="Dynamic predicate"
              hint={option?.source || undefined}
            >
              <NativeSelect
                value={predicate.fact}
                onChange={(event) => {
                  const fact = event.target.value
                  const next = options.find((item) => item.fact === fact)
                  const op = next?.operators[0] ?? ''
                  updatePredicate({
                    fact,
                    op,
                    value: '',
                    ...(predicateParameter(next, { fact, op }) === null
                      ? {}
                      : { package: '' }),
                  })
                }}
              >
                {groupedOptions(options).map(([category, items]) =>
                  category === '' ? (
                    items.map((item) => (
                      <NativeSelectOption key={item.fact} value={item.fact}>
                        {factLabel(item)}
                      </NativeSelectOption>
                    ))
                  ) : (
                    <NativeSelectOptGroup key={category} label={category}>
                      {items.map((item) => (
                        <NativeSelectOption key={item.fact} value={item.fact}>
                          {factLabel(item)}
                        </NativeSelectOption>
                      ))}
                    </NativeSelectOptGroup>
                  ),
                )}
              </NativeSelect>
            </Field>
            <Field id={`${id}-op`} label="Operator">
              <NativeSelect
                value={predicate.op}
                onChange={(event) => {
                  const op = event.target.value
                  updatePredicate({
                    fact: predicate.fact,
                    op,
                    value:
                      valuelessOperator(option, op) ||
                      valuelessOperator(option, predicate.op)
                        ? ''
                        : predicate.value,
                    ...(predicateParameter(option, {
                      fact: predicate.fact,
                      op,
                    }) === null
                      ? {}
                      : { package: predicate.package ?? '' }),
                  })
                }}
              >
                {(option?.operators ?? []).map((op) => (
                  <NativeSelectOption key={op} value={op}>
                    {operatorLabel(op, option)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            {parameter === null ? null : (
              <Field id={`${id}-package`} label={parameter.label}>
                {parameter.choices.length > 0 ? (
                  <NativeSelect
                    value={predicate.package ?? ''}
                    onChange={(event) =>
                      updatePredicate({
                        ...predicate,
                        package: event.target.value,
                      })
                    }
                  >
                    <NativeSelectOption value="">
                      Choose {parameter.label.toLowerCase()}
                    </NativeSelectOption>
                    {parameter.choices.map((choice) => (
                      <NativeSelectOption
                        key={choice.value}
                        value={choice.value}
                      >
                        {predicate.fact === 'posture_rule'
                          ? ruleLabel(choice.value)
                          : choice.label}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                ) : (
                  <Input
                    value={predicate.package ?? ''}
                    onChange={(event) =>
                      updatePredicate({
                        ...predicate,
                        package: event.target.value,
                      })
                    }
                  />
                )}
              </Field>
            )}
            {predicate.fact === 'device_group' ? (
              groupPicker === undefined ? null : (
                <GroupReferencePicker
                  source={groupPicker}
                  id={id}
                  selected={predicate.value}
                  onChange={(value) => updatePredicate({ ...predicate, value })}
                />
              )
            ) : predicate.fact === assignedDirectoryGroupFact ? (
              <Field id={`${id}-value`} label="SCIM directory group">
                <NativeSelect
                  value={predicate.value}
                  disabled={(option?.choices ?? []).length === 0}
                  onChange={(event) =>
                    updatePredicate({ ...predicate, value: event.target.value })
                  }
                >
                  <NativeSelectOption value="">
                    {(option?.choices ?? []).length > 0
                      ? 'Choose a directory group'
                      : 'No SCIM groups have been pushed'}
                  </NativeSelectOption>
                  {predicate.value !== '' &&
                  !(option?.choices ?? []).some(
                    (choice) => choice.value === predicate.value,
                  ) ? (
                    <NativeSelectOption value={predicate.value} disabled>
                      Directory group no longer available
                    </NativeSelectOption>
                  ) : null}
                  {(option?.choices ?? []).map((choice) => (
                    <NativeSelectOption key={choice.value} value={choice.value}>
                      {choice.label}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </Field>
            ) : valuelessOperator(option, predicate.op) ? null : (
              <Field
                id={`${id}-value`}
                label={valueLabel(option, predicate, parameter !== null)}
              >
                {valueChoices(option, predicate.op).length > 0 ? (
                  <NativeSelect
                    value={predicate.value}
                    onChange={(event) =>
                      updatePredicate({
                        ...predicate,
                        value: event.target.value,
                      })
                    }
                  >
                    <NativeSelectOption value="">
                      Choose a value
                    </NativeSelectOption>
                    {valueChoices(option, predicate.op).map((choice) => (
                      <NativeSelectOption
                        key={choice.value}
                        value={choice.value}
                      >
                        {choice.label}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                ) : predicate.op === 'one_of' ? (
                  <Textarea
                    rows={3}
                    value={predicate.value}
                    onChange={(event) =>
                      updatePredicate({
                        ...predicate,
                        value: event.target.value,
                      })
                    }
                  />
                ) : (
                  <Input
                    {...valueInputProps(option, predicate.op)}
                    value={predicate.value}
                    onChange={(event) =>
                      updatePredicate({
                        ...predicate,
                        value: event.target.value,
                      })
                    }
                  />
                )}
              </Field>
            )}
          </>
        )}
        {'not' in node
          ? renderNode(node.not, `${path}-1`, depth + 1, (not) =>
              update({ not }),
            )
          : null}
        {children === null ? null : (
          <>
            {children.map((child, index) => (
              <div key={index}>
                {renderNode(
                  child,
                  `${path}-${index + 1}`,
                  depth + 1,
                  (next) => {
                    const updated = children.map((current, position) =>
                      position === index ? next : current,
                    )
                    update(kind === 'all' ? { all: updated } : { any: updated })
                  },
                )}
                <Button
                  type="button"
                  variant="ghost"
                  disabled={children.length === 1}
                  onClick={() => {
                    const updated = children.filter(
                      (_, position) => position !== index,
                    )
                    update(kind === 'all' ? { all: updated } : { any: updated })
                  }}
                >
                  Remove rule {index + 1}
                </Button>
              </div>
            ))}
            <Button
              type="button"
              variant="secondary"
              disabled={
                size.terms >= dynamicRuleMaximumTerms ||
                depth >= dynamicRuleMaximumDepth
              }
              onClick={() => {
                const updated = [...children, emptyDynamicRule(options)]
                update(kind === 'all' ? { all: updated } : { any: updated })
              }}
            >
              Add predicate
            </Button>
          </>
        )}
      </fieldset>
    )
  }
  return renderNode(rule, 'root', 1, onChange)
}
