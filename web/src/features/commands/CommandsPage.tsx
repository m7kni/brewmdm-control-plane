import { skippedTargetsNotice } from '../../lib/skipped-targets'
import { useEffect, useMemo, useRef, useState } from 'react'
import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import type {
  CommandCreateInput,
  CommandInvocationView,
  CommandPage,
  CommandResultView,
  OwnerApiClient,
  ReadOnlyCommand,
} from '../../admin-api'
import { useCapability } from '../../auth/CapabilityContext'
import { createOwnerApiClient } from '../../admin-api'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  DevicePicker,
  EntityPicker,
  EmptyState,
  Field,
  FilterBar,
  ListPage,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  agentDeviceSource,
  useDeviceNames,
  type EntityPickerOption,
  type TableColumn,
  type TableSort,
  IdentifierCopy,
  validateUUIDIdentifier,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { allLeftOutText, leftOutText } from '../../lib/left-out-macs'
import {
  createQueryController,
  type QueryController,
  type QueryState,
} from '../../lib/use-console-query'
import { downloadVisibleCSV } from '../operations/operations-surface-utils'
import {
  createDeviceGroupsAPI,
  type DeviceGroupsAPI,
} from '../fleet/device-groups-api'
import './commands.css'

const subcommands = [
  'config',
  'doctor',
  'info',
  'leaves',
  'list',
  'outdated',
  'search',
  'services',
  'deps',
  'uses',
] as const
const packageTargetCommands = new Set(['info', 'deps', 'uses'])

export type CommandResult = CommandResultView
export type CommandInvocation = CommandInvocationView
export type CommandsClient = Pick<
  OwnerApiClient,
  'listCommands' | 'createCommand'
>

const unwiredClient: CommandsClient = {
  async listCommands() {
    throw new Error('commands client is not wired')
  },
  async createCommand() {
    throw new Error('commands client is not wired')
  },
}

async function loadCommandPages(
  client: CommandsClient,
  count: number,
): Promise<CommandPage> {
  let page = await client.listCommands()
  const items = [...page.items]
  for (let read = 1; read < count && page.nextCursor !== undefined; read++) {
    page = await client.listCommands(page.nextCursor)
    items.push(...page.items)
  }
  return { items, nextCursor: page.nextCursor }
}

// Router wiring supplies the shared console client; the optional prop keeps this
// feature independently renderable for its focused contract tests.
export function CommandsPage({
  client = unwiredClient,
}: {
  client?: CommandsClient
}) {
  const canRun = useCapability('commands.run')
  const pickerClient = useMemo(() => createOwnerApiClient(), [])
  // The server refuses these operations on Linux.
  const deviceSource = useMemo(
    () =>
      agentDeviceSource(pickerClient, { status: 'active', platform: 'macos' }),
    [pickerClient],
  )
  const groupClient = useMemo(() => createDeviceGroupsAPI(), [])
  const listController = useRef<QueryController | null>(null)
  const [list, setList] = useState<QueryState<CommandPage>>({
    status: 'loading',
  })
  // How many pages of history are shown; a reload reads each of them again.
  const pages = useRef(1)
  const [subcommand, setSubcommand] = useState<ReadOnlyCommand>('doctor')
  const [endpointIDs, setEndpointIDs] = useState<readonly string[]>([])
  const [groupIDs, setGroupIDs] = useState<readonly string[]>([])
  const [revision, setRevision] = useState('')
  const [targetKind, setTargetKind] = useState<'formula' | 'cask'>('formula')
  const [targetIdentity, setTargetIdentity] = useState('')
  const [endpointPaste, setEndpointPaste] = useState('')
  const [groupPaste, setGroupPaste] = useState('')
  const [packagePaste, setPackagePaste] = useState('')
  const [pickerOptions, setPickerOptions] = useState<
    readonly EntityPickerOption[]
  >([])
  const [pickerError, setPickerError] = useState('')
  const [reviewOpen, setReviewOpen] = useState(false)
  const [selection, setSelection] = useState<{
    invocationID: string
    endpointID: string | null
  } | null>(null)
  const [error, setError] = useState('')
  const [leftOut, setLeftOut] = useState<string | null>(null)
  const [skippedNotice, setSkippedNotice] = useState('')
  const [searchDraft, setSearchDraft] = useState('')
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState<TableSort<'subcommand'>>({
    key: 'subcommand',
    direction: 'ascending',
  })
  const [confirmRun, setConfirmRun] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const closeCommand = () => {
    setError('')
    setCreateOpen(false)
    setSubcommand('doctor')
    setEndpointIDs([])
    setGroupIDs([])
    setRevision('')
    setTargetKind('formula')
    setTargetIdentity('')
    setEndpointPaste('')
    setGroupPaste('')
    setPackagePaste('')
  }
  const needsTarget = packageTargetCommands.has(subcommand)
  const targetMode = useMemo(
    () =>
      groupIDs.length > 0 || revision.trim() !== '' ? 'group' : 'endpoints',
    [groupIDs.length, revision],
  )
  useEffect(() => {
    if (!canRun) return
    let active = true
    void loadCommandPickerOptions(pickerClient, groupClient)
      .then((options) => {
        if (!active) return
        setPickerOptions(options)
        setPickerError('')
      })
      .catch(() => {
        if (active) setPickerError('Groups and packages could not be loaded.')
      })
    return () => {
      active = false
    }
  }, [canRun, groupClient, pickerClient])
  useEffect(() => {
    pages.current = 1
    const query = createQueryController<CommandPage>({
      load: () => loadCommandPages(client, pages.current),
      onState: setList,
      missing: 'New or updated invocations',
    })
    listController.current = query
    void query.reload()
    return () => query.stop()
  }, [client])
  useEffect(() => {
    const next = searchDraft.trim()
    if (next === search) return
    const timer = window.setTimeout(() => setSearch(next), 250)
    return () => window.clearTimeout(timer)
  }, [search, searchDraft])
  const submit = async () => {
    if (needsTarget && targetIdentity.trim() === '') {
      setError('A package target is required.')
      return false
    }
    const input: CommandCreateInput = { subcommand }
    if (needsTarget)
      input.target = { kind: targetKind, identity: targetIdentity }
    if (targetMode === 'group') {
      const parsed = Number(revision)
      if (groupIDs.length !== 1 || !Number.isInteger(parsed) || parsed < 1) {
        setError('A group ID and revision are required.')
        return false
      }
      input.targetGroup = { groupId: groupIDs[0], revision: parsed }
    } else {
      input.targetEndpointIds = [...endpointIDs]
      if (input.targetEndpointIds.length === 0) {
        setError('At least one device ID is required.')
        return false
      }
    }
    setLeftOut(null)
    setSkippedNotice('')
    try {
      const created = await client.createCommand(input)
      setSkippedNotice(skippedTargetsNotice(created.skippedTargets))
      setLeftOut(leftOutText(created.leftOut))
      await listController.current?.reload()
      return true
    } catch (caught) {
      setError(allLeftOutText(caught) ?? 'Unable to create command.')
      return false
    }
  }
  const loaded = list.status === 'ready' || list.status === 'partial'
  const items = loaded ? list.data.items : []
  const hasOlder = loaded && list.data.nextCursor !== undefined
  const reviewing = reviewOpen
    ? items.find((item) => item.id === selection?.invocationID)
    : undefined
  const deviceNames = useDeviceNames(
    pickerClient,
    [...(reviewing?.results ?? []), ...(reviewing?.failures ?? [])].map(
      (result) => result.endpointId,
    ),
  )
  const visibleItems = [...items]
    .filter((item) =>
      [item.id, item.subcommand, ...item.targetEndpointIds]
        .join(' ')
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
    )
    .sort((left, right) => {
      const compared = left.subcommand.localeCompare(right.subcommand)
      return sort.direction === 'ascending' ? compared : -compared
    })
  const columns: readonly TableColumn<CommandInvocation, 'subcommand'>[] = [
    {
      key: 'subcommand',
      header: 'Subcommand',
      sortKey: 'subcommand',
      primary: true,
      render: (item) => (
        <>
          {item.subcommand}{' '}
          <span className="ui-text-secondary">{item.id.slice(0, 8)}</span>
        </>
      ),
    },
    {
      key: 'targetEndpointIds',
      header: 'Targets',
      render: (item) => item.targetEndpointIds.length,
    },
    {
      key: 'results',
      header: 'Results',
      render: (item) => {
        const unrun = item.failures?.length ?? 0
        const failed =
          item.results.filter((result) => result.targetState === 'failed')
            .length + unrun
        return (
          <>
            {item.results.length + unrun} recorded{' '}
            {failed > 0 ? <Badge tone="danger">{failed} failed</Badge> : null}
          </>
        )
      },
    },
    {
      key: 'id',
      header: 'Details',
      hideable: false,
      render: (item) => (
        <Button
          type="button"
          variant="secondary"
          size="sm"
          onClick={() => {
            setSelection((previous) =>
              previous?.invocationID === item.id
                ? previous
                : { invocationID: item.id, endpointID: null },
            )
            setReviewOpen(true)
          }}
        >
          View results
        </Button>
      ),
    },
  ]
  return (
    <ListPage
      eyebrow="Activity"
      title="Homebrew commands"
      description="Run an allowlisted read-only command against selected devices and capture its output."
      filters={
        <FilterBar
          label="Command invocation controls"
          activeFilters={
            search.trim() === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search.trim()}`,
                    onRemove: () => {
                      setSearchDraft('')
                      setSearch('')
                    },
                  },
                ]
          }
          onClear={() => {
            setSearchDraft('')
            setSearch('')
          }}
        >
          <Field id="command-invocation-search" label="Search invocations">
            <input
              type="search"
              value={searchDraft}
              onChange={(event) => setSearchDraft(event.currentTarget.value)}
            />
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          {loaded ? (
            <RefreshButton
              disabled={list.refreshing}
              onClick={() => void listController.current?.reload()}
            />
          ) : null}
          <Button
            variant="secondary"
            disabled={visibleItems.length === 0}
            onClick={() =>
              downloadVisibleCSV(
                'commands-visible.csv',
                ['Invocation ID', 'Subcommand', 'Target endpoint IDs'],
                visibleItems.map((item) => [
                  item.id,
                  item.subcommand,
                  item.targetEndpointIds.join(' '),
                ]),
              )
            }
          >
            Download visible CSV
          </Button>
          {canRun ? (
            <Button icon="plus" onClick={() => setCreateOpen(true)}>
              New Homebrew command
            </Button>
          ) : null}
        </>
      }
    >
      {error && !createOpen ? <p role="alert">{error}</p> : null}
      {leftOut === null ? null : <p role="status">{leftOut}</p>}
      {skippedNotice ? <p role="status">{skippedNotice}</p> : null}
      <QueryBoundary
        state={list}
        subject="command invocations"
        capability="commands.read"
        unchanged="The invocation list will be shown after a successful read."
        onRetry={() => void listController.current?.reload()}
        empty={{
          when: (history) => history.items.length === 0,
          view: (
            <EmptyState
              title="No command invocations yet"
              description={
                canRun
                  ? "Choose New Homebrew command to run a read-only command on Macs and view each target's status and output."
                  : 'When someone runs a command, its status and output appear here.'
              }
            />
          ),
        }}
      >
        {() =>
          visibleItems.length === 0 ? (
            <EmptyState
              title="No command invocations match this search"
              description="Clear the search to see the loaded invocations."
            />
          ) : (
            <Table
              caption="Command invocations"
              columns={columns}
              rows={visibleItems}
              rowKey={(item) => item.id}
              sort={sort}
              onSortChange={setSort}
              density="dense"
            />
          )
        }
      </QueryBoundary>
      {hasOlder ? (
        <Button
          type="button"
          variant="secondary"
          disabled={list.refreshing}
          onClick={() => {
            pages.current += 1
            void listController.current?.reload()
          }}
        >
          Load older invocations
        </Button>
      ) : null}
      {reviewing === undefined ? null : (
        <CreateDrawer
          open
          title={`Results for ${reviewing.subcommand}`}
          onClose={() => setReviewOpen(false)}
        >
          <InvocationResults
            invocation={reviewing}
            deviceNames={deviceNames}
            endpointID={selection?.endpointID ?? null}
            onSelect={(endpointID) =>
              setSelection({ invocationID: reviewing.id, endpointID })
            }
          />
        </CreateDrawer>
      )}
      <CreateDialog
        open={canRun && createOpen}
        title="New Homebrew command"
        description="Read-only Homebrew commands run only on Macs. Choose a subcommand and its targets, then confirm."
        submitLabel="Run command"
        error={error === '' ? undefined : error}
        onSubmit={() => {
          setError('')
          setConfirmRun(true)
        }}
        dirty={
          subcommand !== 'doctor' ||
          endpointIDs.length > 0 ||
          groupIDs.length > 0 ||
          revision !== '' ||
          targetKind !== 'formula' ||
          targetIdentity !== '' ||
          endpointPaste !== '' ||
          groupPaste !== '' ||
          packagePaste !== ''
        }
        onClose={closeCommand}
      >
        <label>
          Subcommand
          <NativeSelect
            value={subcommand}
            onChange={(event) => {
              setSubcommand(event.target.value as ReadOnlyCommand)
              setTargetIdentity('')
            }}
          >
            {subcommands.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </NativeSelect>
        </label>
        <DevicePicker
          id="commands-endpoints"
          pasteDraft={{ value: endpointPaste, onChange: setEndpointPaste }}
          label="Target devices"
          source={deviceSource}
          selectedIdentifiers={endpointIDs}
          onChange={setEndpointIDs}
          validateIdentifier={validateUUIDIdentifier}
          disabled={targetMode === 'group'}
          emptyMessage="No devices are available. Paste identifiers if the device list is unavailable."
        />
        <EntityPicker
          id="commands-group"
          pasteDraft={{ value: groupPaste, onChange: setGroupPaste }}
          label="Or target group"
          entityKind="group"
          options={pickerOptions}
          selectedIdentifiers={groupIDs}
          onChange={(identifiers) => setGroupIDs(identifiers.slice(-1))}
          validateIdentifier={validateUUIDIdentifier}
          disabled={endpointIDs.length > 0}
          emptyMessage="No groups are available. Paste a group identifier if the list is unavailable."
        />
        <label>
          Group revision
          <input
            value={revision}
            inputMode="numeric"
            onChange={(event) => setRevision(event.target.value)}
          />
        </label>
        {pickerError ? <p role="alert">{pickerError}</p> : null}
        {needsTarget ? (
          <>
            <label>
              Package kind
              <NativeSelect
                value={targetKind}
                onChange={(event) => {
                  setTargetKind(event.target.value as 'formula' | 'cask')
                  setTargetIdentity('')
                }}
              >
                <option value="formula">formula</option>
                <option value="cask">cask</option>
              </NativeSelect>
            </label>
            <EntityPicker
              id="commands-package"
              pasteDraft={{ value: packagePaste, onChange: setPackagePaste }}
              label="Package target"
              entityKind="package"
              options={pickerOptions.filter(
                (option) =>
                  option.kind === 'package' &&
                  option.packageKind === targetKind,
              )}
              selectedIdentifiers={
                targetIdentity === '' ? [] : [targetIdentity]
              }
              onChange={(identifiers) =>
                setTargetIdentity(identifiers.at(-1) ?? '')
              }
              validateIdentifier={validatePackageIdentifier}
              emptyMessage="No package identities are available. Paste an identity if the package list is unavailable."
            />
          </>
        ) : (
          <p>This command does not accept a package target.</p>
        )}
      </CreateDialog>
      <ConfirmWithBlastRadius
        open={canRun && confirmRun}
        title="Run read-only command"
        actionLabel="Run command"
        object={{ kind: 'Command', name: subcommand }}
        blastRadius={
          targetMode === 'group'
            ? `Every device in group ${groupIDs[0] || 'not selected'}.`
            : `${endpointIDs.length} selected device(s).`
        }
        impact={{
          kind: 'fleet-change',
          description:
            'The command is read-only, but it starts a recorded remote operation on every selected device.',
        }}
        onCancel={() => setConfirmRun(false)}
        onConfirm={() => {
          void submit().then((submitted) => {
            setConfirmRun(false)
            if (submitted) closeCommand()
          })
        }}
      />
    </ListPage>
  )
}

function InvocationResults({
  invocation,
  deviceNames,
  endpointID,
  onSelect,
}: {
  readonly invocation: CommandInvocation
  readonly deviceNames: ReadonlyMap<string, string>
  readonly endpointID: string | null
  readonly onSelect: (endpointID: string) => void
}) {
  const selected =
    invocation.results.find((result) => result.endpointId === endpointID) ??
    invocation.results[0]
  return (
    <div className="commands-page__details">
      <p>
        <IdentifierCopy
          variant="ghost"
          label="invocation ID"
          value={invocation.id}
        />
      </p>
      {invocation.failures?.map((failure) => (
        <p key={failure.endpointId}>
          <Badge tone="danger">Failed</Badge>{' '}
          {deviceNames.get(failure.endpointId) || (
            <IdentifierCopy
              variant="ghost"
              label="device ID"
              value={failure.endpointId}
            />
          )}
          {': '}
          {failure.reason === 'requester-ended'
            ? 'Closed because the requester no longer has access.'
            : failure.reason === 'attempts-exhausted'
              ? 'Ended after 5 attempts with no report from the Mac.'
              : `Not run (${failure.reason}).`}
        </p>
      ))}
      {selected === undefined ? (
        invocation.failures === undefined ? (
          <p>No results recorded yet.</p>
        ) : null
      ) : (
        <>
          <Field id="command-result-device" label="Device result">
            <NativeSelect
              value={selected.endpointId}
              onChange={(event) => onSelect(event.currentTarget.value)}
            >
              {invocation.results.map((result, index) => (
                <NativeSelectOption
                  key={result.endpointId}
                  value={result.endpointId}
                >
                  {deviceNames.get(result.endpointId) || `Device ${index + 1}`}{' '}
                  - {result.targetState}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <section>
            <h3>Captured output</h3>
            <p>
              {selected.truncated
                ? 'Output was truncated; it is not the complete command output.'
                : 'Output capture completed.'}
            </p>
            <p>
              Device{' '}
              <IdentifierCopy
                variant="ghost"
                label="device ID"
                value={selected.endpointId}
              />{' '}
              completed{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: selected.completedAt }}
              />
            </p>
            <dl>
              <dt>Operation verdict</dt>
              <dd>
                <Badge
                  dot
                  tone={
                    selected.targetState === 'succeeded' ? 'success' : 'danger'
                  }
                >
                  Target: {selected.targetState}
                </Badge>
              </dd>
              <dt>Process exit status</dt>
              <dd>{selected.exitStatus}</dd>
              <dt>Derived summary</dt>
              <dd>{JSON.stringify(selected.outputSummary ?? {})}</dd>
            </dl>
            <pre>
              <code>{selected.output ?? ''}</code>
            </pre>
          </section>
        </>
      )}
    </div>
  )
}

async function loadCommandPickerOptions(
  owner: Pick<OwnerApiClient, 'getFleetPackages'>,
  groups: DeviceGroupsAPI,
): Promise<readonly EntityPickerOption[]> {
  const [groupRecords, formulae, casks] = await Promise.all([
    loadAllGroups(groups),
    owner.getFleetPackages('formula'),
    owner.getFleetPackages('cask'),
  ])
  const groupOptions = groupRecords.map((group) => ({
    kind: 'group' as const,
    identifier: group.id,
    name: group.name,
    memberCount: group.endpointCount,
    context: `Revision ${group.currentRevision}`,
  }))
  const packageOptions = new Map<string, EntityPickerOption>()
  for (const packageItem of [...formulae.items, ...casks.items]) {
    packageOptions.set(`${packageItem.kind}:${packageItem.identity}`, {
      kind: 'package',
      identifier: packageItem.identity,
      identity: packageItem.identity,
      packageKind: packageItem.kind,
      context: `${packageItem.devicesInstalled} device${
        packageItem.devicesInstalled === 1 ? '' : 's'
      }`,
    })
  }
  return [...groupOptions, ...packageOptions.values()]
}

async function loadAllGroups(groups: DeviceGroupsAPI) {
  const records = []
  let cursor: string | null = null
  do {
    const page = await groups.list(cursor === null ? undefined : { cursor })
    records.push(...page.items)
    cursor = page.nextCursor
  } while (cursor !== null)
  return records
}

function validatePackageIdentifier(identifier: string): string | null {
  return identifier.trim() === '' ? 'Enter a package identity.' : null
}
