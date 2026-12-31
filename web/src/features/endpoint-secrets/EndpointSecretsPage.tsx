import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  DevicePicker,
  EntityPicker,
  EmptyState,
  FactList,
  Field,
  FilterBar,
  ListPage,
  QueryBoundary,
  Table,
  Timestamp,
  agentDeviceSource,
  type EntityPickerOption,
  type TableColumn,
  type TableSort,
  validateUUIDIdentifier,
} from '../../components'
import { skippedTargetsNotice } from '../../lib/skipped-targets'
import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import { deviceCountText } from '../../lib/device-count-text'
import type { QueryState } from '../../lib/use-console-query'
import {
  deleteEndpointSecret,
  listEndpointSecrets,
  rotateEndpointSecret,
  setEndpointSecret,
  type EndpointSecretView,
} from './endpoint-secrets-api'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from '../fleet/fleet-surface-contracts'
import {
  createDeviceGroupsAPI,
  type DeviceGroupsAPI,
} from '../fleet/device-groups-api'

type SecretSort =
  'displayName' | 'environmentVariableName' | 'state' | 'createdAt'
type SecretStatus = 'all' | 'active' | 'deleted'
type SecretRow = EndpointSecretView & { readonly actions: string }

/** The row's targets, and the group members its platform rule leaves out. */
export const secretTargetsColumn = {
  key: 'targets',
  header: 'Blast radius',
  render: (item: EndpointSecretView) =>
    `${secretTargetsText(item.targets, ' · ')}${skippedSuffix(item)}`,
} as const

function skippedSuffix(item: EndpointSecretView): string {
  const notice = skippedTargetsNotice(item.skippedTargets)
  return notice === '' ? '' : ` · ${notice}`
}

function secretTargetsText(
  targets: EndpointSecretView['targets'],
  separator: string,
): string {
  const groups = targets.groupIds.length
  return `${deviceCountText(targets.endpointIds.length)}${separator}${groups} ${groups === 1 ? 'group' : 'groups'}`
}

/**
 * The list read as a query state for the shared boundary. A failed refresh
 * keeps the rows already shown and says so; a failed first read shows no rows.
 */
export function endpointSecretsQueryState(
  items: readonly EndpointSecretView[] | null,
  failure: ConsoleAPIError | null,
): QueryState<readonly EndpointSecretView[]> {
  if (items === null) {
    return failure === null
      ? { status: 'loading' }
      : { status: 'error', failure }
  }
  if (failure === null)
    return { status: 'ready', data: items, refreshing: false }
  return {
    status: 'partial',
    data: items,
    failure,
    missing: 'The latest secret metadata',
    retainedCount: items.length,
    refreshing: false,
  }
}

/** The name an operator types to permanently delete a secret. */
export function endpointSecretDeletionPhrase(
  item: Pick<EndpointSecretView, 'displayName'>,
): string {
  return item.displayName
}

export function endpointSecretVisibleCSV(
  items: readonly EndpointSecretView[],
): string {
  return visiblePageCSV(
    [
      'Secret ID',
      'Display name',
      'Environment variable',
      'Status',
      'Endpoints',
      'Groups',
      'Created',
      'Rotated',
      'Deleted',
    ],
    items.map((item) => [
      item.id,
      item.displayName,
      item.environmentVariableName,
      item.deletedAt === null ? 'active' : 'deleted',
      item.targets.endpointIds.length,
      item.targets.groupIds.length,
      item.createdAt,
      item.rotatedAt ?? '',
      item.deletedAt ?? '',
    ]),
  )
}

function downloadVisibleCSV(items: readonly EndpointSecretView[]) {
  downloadVisiblePageCSV(
    'endpoint-secrets-visible.csv',
    endpointSecretVisibleCSV(items),
  )
}

function compareSecrets(
  left: EndpointSecretView,
  right: EndpointSecretView,
  key: SecretSort,
): number {
  const value = (item: EndpointSecretView) =>
    key === 'state'
      ? item.deletedAt === null
        ? 'active'
        : 'deleted'
      : item[key]
  return String(value(left)).localeCompare(String(value(right)))
}

export function EndpointSecretsPage() {
  // The server refuses a secret on a Linux device.
  const deviceSource = useMemo(
    () =>
      agentDeviceSource(createOwnerApiClient(), {
        status: 'active',
        platform: 'macos',
      }),
    [],
  )
  const groupClient = useMemo(() => createDeviceGroupsAPI(), [])
  const [items, setItems] = useState<readonly EndpointSecretView[] | null>(null)
  const [displayName, setDisplayName] = useState('')
  const [environmentName, setEnvironmentName] = useState('')
  const [value, setValue] = useState('')
  const [endpointIds, setEndpointIds] = useState<readonly string[]>([])
  const [groupIds, setGroupIds] = useState<readonly string[]>([])
  const [endpointPaste, setEndpointPaste] = useState('')
  const [groupPaste, setGroupPaste] = useState('')
  const [pickerOptions, setPickerOptions] = useState<
    readonly EntityPickerOption[]
  >([])
  const [pickerError, setPickerError] = useState('')
  const [rotating, setRotating] = useState<{
    readonly item: EndpointSecretView
    readonly value: string
  } | null>(null)
  const [loadFailure, setLoadFailure] = useState<ConsoleAPIError | null>(null)
  const [setError, setSetError] = useState('')
  const [rotateError, setRotateError] = useState('')
  const [actionError, setActionError] = useState('')
  const [busy, setBusy] = useState(false)
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState<SecretStatus>('all')
  const [sort, setSort] = useState<TableSort<SecretSort>>({
    key: 'displayName',
    direction: 'ascending',
  })
  const [pendingDeletion, setPendingDeletion] =
    useState<EndpointSecretView | null>(null)

  useEffect(() => {
    let active = true
    void loadEndpointSecretGroupOptions(groupClient)
      .then((options) => {
        if (!active) return
        setPickerOptions(options)
        setPickerError('')
      })
      .catch(() => {
        if (active) setPickerError('Groups could not be loaded.')
      })
    return () => {
      active = false
    }
  }, [groupClient])

  const load = useCallback(async () => {
    try {
      setItems(await listEndpointSecrets())
      setLoadFailure(null)
    } catch (caught) {
      setLoadFailure(
        toConsoleAPIError(caught) ?? ConsoleAPIError.invalidResponse(),
      )
    }
  }, [])
  useEffect(() => {
    void load()
  }, [load])

  const visibleItems = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase()
    return [...(items ?? [])]
      .filter(
        (item) =>
          status === 'all' ||
          (status === 'active') === (item.deletedAt === null),
      )
      .filter(
        (item) =>
          needle === '' ||
          `${item.displayName} ${item.environmentVariableName} ${item.id}`
            .toLocaleLowerCase()
            .includes(needle),
      )
      .sort(
        (left, right) =>
          compareSecrets(left, right, sort.key) *
          (sort.direction === 'ascending' ? 1 : -1),
      )
  }, [items, query, sort, status])

  const submit = async (close: () => void) => {
    if (
      displayName.trim() === '' ||
      environmentName === '' ||
      value === '' ||
      endpointIds.length + groupIds.length === 0
    ) {
      setSetError(
        'Enter a display name, an environment variable, a value and at least one target.',
      )
      return
    }
    setBusy(true)
    setSetError('')
    try {
      await setEndpointSecret({
        displayName: displayName.trim(),
        environmentVariableName: environmentName,
        value,
        targets: { endpointIds: [...endpointIds], groupIds: [...groupIds] },
      })
      setValue('')
      setDisplayName('')
      setEnvironmentName('')
      setEndpointIds([])
      setGroupPaste('')
      setEndpointPaste('')
      setGroupIds([])
      close()
      await load()
    } catch (caught) {
      setValue('')
      setSetError(
        caught instanceof ConsoleAPIError
          ? caught.message
          : 'The secret could not be set.',
      )
    } finally {
      setBusy(false)
    }
  }

  const rotate = async () => {
    if (rotating === null || rotating.value === '') return
    const { item, value: next } = rotating
    setBusy(true)
    setRotateError('')
    try {
      await rotateEndpointSecret(item.id, next)
      setRotating(null)
      await load()
    } catch (caught) {
      // The value never stays in the field after an attempt.
      setRotating({ item, value: '' })
      setRotateError(
        caught instanceof ConsoleAPIError
          ? caught.message
          : 'The secret could not be rotated.',
      )
    } finally {
      setBusy(false)
    }
  }

  const remove = async (item: EndpointSecretView) => {
    setBusy(true)
    setActionError('')
    try {
      await deleteEndpointSecret(item.id)
      setPendingDeletion(null)
      await load()
    } catch (caught) {
      setPendingDeletion(null)
      setActionError(
        caught instanceof ConsoleAPIError
          ? caught.message
          : 'The secret could not be deleted.',
      )
    } finally {
      setBusy(false)
    }
  }

  const columns: readonly TableColumn<SecretRow, SecretSort>[] = [
    {
      key: 'displayName',
      header: 'Secret',
      sortKey: 'displayName',
      primary: true,
      render: (item) => <strong>{item.displayName}</strong>,
    },
    {
      key: 'environmentVariableName',
      header: 'Environment variable',
      sortKey: 'environmentVariableName',
      render: (item) => (
        <code className="ui-machine-value">{item.environmentVariableName}</code>
      ),
    },
    {
      key: 'id',
      header: 'Identifier',
      render: (item) => (
        <span className="ui-machine-value">
          <code>{item.id}</code>{' '}
          <Button
            variant="ghost"
            size="sm"
            onClick={() => void navigator.clipboard.writeText(item.id)}
          >
            Copy
          </Button>
        </span>
      ),
    },
    secretTargetsColumn,
    {
      key: 'createdAt',
      header: 'Created',
      sortKey: 'createdAt',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.createdAt }} />
      ),
    },
    {
      key: 'deletedAt',
      header: 'Status',
      sortKey: 'state',
      render: (item) =>
        item.deletedAt === null ? (
          <Badge tone="success" dot>
            Secret: active
          </Badge>
        ) : (
          <Badge tone="neutral" dot>
            Secret: deleted
          </Badge>
        ),
    },
    {
      key: 'actions',
      header: 'Actions',
      hideable: false,
      render: (item) =>
        item.deletedAt !== null ? null : (
          <div className="ui-panel__actions">
            <Button
              variant="secondary"
              size="sm"
              disabled={busy}
              onClick={() => {
                setRotateError('')
                setRotating({ item, value: '' })
              }}
            >
              Rotate
            </Button>
            <Button
              variant="destructive"
              size="sm"
              disabled={busy}
              onClick={() => setPendingDeletion(item)}
            >
              Delete
            </Button>
          </div>
        ),
    },
  ]
  const state = endpointSecretsQueryState(items, loadFailure)

  return (
    <>
      <ListPage
        eyebrow="Settings"
        title="Secrets"
        description="Values are write-only. The console can set or rotate a value, but it can never read one back."
        filters={
          <FilterBar
            label="Filter configured secrets"
            activeFilters={[
              ...(query === ''
                ? []
                : [
                    {
                      key: 'query',
                      label: `Search: ${query}`,
                      onRemove: () => setQuery(''),
                    },
                  ]),
              ...(status === 'all'
                ? []
                : [
                    {
                      key: 'status',
                      label: `Status: ${status}`,
                      onRemove: () => setStatus('all'),
                    },
                  ]),
            ]}
            onClear={() => {
              setQuery('')
              setStatus('all')
            }}
          >
            <Field id="secret-search" label="Search">
              <input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.currentTarget.value)}
              />
            </Field>
            <Field id="secret-status" label="Status">
              <NativeSelect
                value={status}
                onChange={(event) =>
                  setStatus(event.currentTarget.value as SecretStatus)
                }
              >
                <option value="all">All</option>
                <option value="active">Active</option>
                <option value="deleted">Deleted</option>
              </NativeSelect>
            </Field>
          </FilterBar>
        }
        toolbarActions={
          <Button
            variant="secondary"
            disabled={visibleItems.length === 0}
            onClick={() => downloadVisibleCSV(visibleItems)}
          >
            Download visible CSV
          </Button>
        }
        create={{
          label: 'Set secret',
          dialog: ({ open, close }) => (
            <CreateDialog
              open={open}
              title="Set secret"
              dirty={
                displayName !== '' ||
                environmentName !== '' ||
                value !== '' ||
                endpointIds.length > 0 ||
                groupIds.length > 0 ||
                endpointPaste !== '' ||
                groupPaste !== ''
              }
              description="Targeted devices can use this secret in an operation that expects the named environment variable. The value is write-only and has no automatic expiry. Rotate it to replace the value or delete it to withdraw access."
              submitLabel="Set secret"
              busy={busy}
              error={setError === '' ? undefined : setError}
              onClose={() => {
                setSetError('')
                setDisplayName('')
                setEnvironmentName('')
                setValue('')
                setEndpointIds([])
                setGroupPaste('')
                setEndpointPaste('')
                setGroupIds([])
                close()
              }}
              onSubmit={() => void submit(close)}
            >
              <Field id="secret-display-name" label="Display name">
                <input
                  value={displayName}
                  onChange={(event) =>
                    setDisplayName(event.currentTarget.value)
                  }
                />
              </Field>
              <Field id="secret-environment" label="Environment variable">
                <input
                  className="ui-machine-value"
                  value={environmentName}
                  pattern="[A-Za-z_][A-Za-z0-9_]*"
                  onChange={(event) =>
                    setEnvironmentName(event.currentTarget.value)
                  }
                />
              </Field>
              <Field id="secret-value" label="Value">
                <input
                  type="password"
                  autoComplete="new-password"
                  value={value}
                  onChange={(event) => setValue(event.currentTarget.value)}
                />
              </Field>
              <DevicePicker
                id="secret-endpoints"
                pasteDraft={{
                  value: endpointPaste,
                  onChange: setEndpointPaste,
                }}
                label="Target devices"
                source={deviceSource}
                selectedIdentifiers={endpointIds}
                onChange={setEndpointIds}
                validateIdentifier={validateUUIDIdentifier}
                emptyMessage="No devices are available. Paste identifiers if the device list is unavailable."
              />
              <EntityPicker
                id="secret-groups"
                pasteDraft={{ value: groupPaste, onChange: setGroupPaste }}
                label="Target groups"
                entityKind="group"
                options={pickerOptions}
                selectedIdentifiers={groupIds}
                onChange={setGroupIds}
                validateIdentifier={validateUUIDIdentifier}
                emptyMessage="No groups are available. Paste identifiers if the group list is unavailable."
              />
              <FactList
                label="Endpoint secret scope"
                items={[
                  {
                    key: 'devices',
                    label: 'Direct device targets',
                    value: endpointIds.length,
                  },
                  {
                    key: 'groups',
                    label: 'Device group targets',
                    value: groupIds.length,
                  },
                ]}
              />
            </CreateDialog>
          ),
        }}
      >
        {pickerError ? <p role="alert">{pickerError}</p> : null}
        {actionError ? <p role="alert">{actionError}</p> : null}
        <QueryBoundary
          state={state}
          subject="secret metadata"
          empty={{
            when: (data) => data.length === 0,
            view: (
              <EmptyState
                title="No secrets configured"
                description="Set a write-only secret to make it available to targeted operations."
              />
            ),
          }}
          capability="endpoint-secrets.manage"
          onRetry={() => void load()}
        >
          {() => (
            <Table
              caption="Configured secrets"
              columns={columns}
              rows={visibleItems.map((item) => ({ ...item, actions: item.id }))}
              rowKey={(item) => item.id}
              sort={sort}
              onSortChange={setSort}
              layout="cards"
              empty="No secrets match the active filters."
            />
          )}
        </QueryBoundary>
      </ListPage>
      <CreateDialog
        open={rotating !== null}
        title="Rotate secret"
        description={
          rotating === null
            ? undefined
            : `Replace the stored value of ${rotating.item.displayName}. The new value is write-only.`
        }
        submitLabel="Rotate secret"
        busy={busy}
        submitDisabled={rotating === null || rotating.value === ''}
        error={rotateError === '' ? undefined : rotateError}
        onClose={() => {
          setRotateError('')
          setRotating(null)
        }}
        onSubmit={() => void rotate()}
      >
        <Field id="rotate-secret-value" label="New value">
          <input
            type="password"
            autoComplete="new-password"
            value={rotating?.value ?? ''}
            onChange={(event) => {
              const next = event.currentTarget.value
              setRotating((current) =>
                current === null ? null : { ...current, value: next },
              )
            }}
          />
        </Field>
      </CreateDialog>
      {pendingDeletion === null ? null : (
        <ConfirmWithBlastRadius
          open
          title="Delete secret?"
          actionLabel="Delete secret"
          object={{ kind: 'Secret', name: pendingDeletion.displayName }}
          blastRadius={`${secretTargetsText(pendingDeletion.targets, ' and ')} lose future access`}
          impact={{
            kind: 'irreversible',
            description:
              'The write-only value and its target assignments will no longer be available to future operations. Deleting a secret is permanent.',
            notUndone:
              'Commands, installs, and other actions already completed with this secret remain completed.',
          }}
          typedConfirmation={endpointSecretDeletionPhrase(pendingDeletion)}
          busy={busy}
          onCancel={() => setPendingDeletion(null)}
          onConfirm={() => void remove(pendingDeletion)}
        />
      )}
    </>
  )
}

async function loadEndpointSecretGroupOptions(
  groups: DeviceGroupsAPI,
): Promise<readonly EntityPickerOption[]> {
  return (await loadEndpointSecretGroups(groups)).map((group) => ({
    kind: 'group' as const,
    identifier: group.id,
    name: group.name,
    memberCount: group.endpointCount,
    context: `Revision ${group.currentRevision}`,
  }))
}

async function loadEndpointSecretGroups(groups: DeviceGroupsAPI) {
  const records = []
  let cursor: string | null = null
  do {
    const page = await groups.list(cursor === null ? undefined : { cursor })
    records.push(...page.items)
    cursor = page.nextCursor
  } while (cursor !== null)
  return records
}
