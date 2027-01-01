import { Input } from '@m7kni/ui'
import { useMemo, useState } from 'react'
import { useLocation, useNavigate } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  CreateDialog,
  DataEmptyState,
  Field,
  FilterBar,
  ListPage,
  PermissionState,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createManagedScriptsApiClient,
  defaultScriptDraft,
  executionContextLabel,
  managedScriptLimits,
  createScriptIssue,
  type ManagedScriptDraftInput,
  type ManagedScriptSummary,
  type ManagedScriptsApiClient,
} from './managed-scripts-api'
import { ScriptDraftFields } from './ScriptDraftFields'

const defaultClient = createManagedScriptsApiClient()

type ScriptSortKey = 'name' | 'createdAt' | 'assignments' | 'failedRuns'
type ScriptListView = {
  search: string
  sort: TableSort<ScriptSortKey>
}

function scriptListView(saved?: Partial<ScriptListView>): ScriptListView {
  const sort = saved?.sort
  return {
    search: typeof saved?.search === 'string' ? saved.search : '',
    sort:
      sort &&
      (sort.key === 'name' ||
        sort.key === 'createdAt' ||
        sort.key === 'assignments' ||
        sort.key === 'failedRuns') &&
      (sort.direction === 'ascending' || sort.direction === 'descending')
        ? sort
        : { key: 'createdAt', direction: 'descending' },
  }
}

export function ManagedScriptsPage({
  client = defaultClient,
}: {
  readonly client?: Pick<ManagedScriptsApiClient, 'list' | 'create'>
} = {}) {
  const { hasCapability, hasFleetCapability } = useCapabilities()
  const canRead = hasCapability('scripts.run')
  const deviceGroupScoped = !hasFleetCapability('scripts.run')
  const canManage = hasFleetCapability('scripts.manage')
  const navigate = useNavigate()
  const location = useLocation()
  const [{ search, sort }, setView] = useState(() =>
    scriptListView(location.state?.scriptList),
  )
  function updateView(next: ScriptListView) {
    setView(next)
    // Keep the controls on this history entry. A fresh visit starts unfiltered.
    void navigate(
      {
        pathname: location.pathname,
        search: location.search,
        hash: location.hash,
      },
      {
        replace: true,
        preventScrollReset: true,
        state: { ...location.state, scriptList: next },
      },
    )
  }
  const setSearch = (value: string) => updateView({ search: value, sort })

  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [draft, setDraft] =
    useState<ManagedScriptDraftInput>(defaultScriptDraft)
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState('')
  const [validationAttempt, setValidationAttempt] = useState(false)

  const { state, reload } = useConsoleQuery<readonly ManagedScriptSummary[]>({
    key: `managed-scripts:${canRead}`,
    load: async (signal) => {
      if (!canRead) return []
      return (await client.list(signal)).items
    },
    missing: 'The script library',
  })

  const columns = useMemo<
    readonly TableColumn<ManagedScriptSummary, ScriptSortKey>[]
  >(
    () => [
      {
        key: 'name',
        header: 'Script',
        primary: true,
        sortKey: 'name',
        render: (row) => (
          <div>
            <strong>{row.name}</strong>
            {row.description === '' ? null : (
              <p className="ui-text-secondary" style={{ margin: 0 }}>
                {row.description}
              </p>
            )}
          </div>
        ),
      },
      {
        key: 'latestRevision',
        header: 'Revision',
        render: (row) => (
          <span style={{ display: 'inline-flex', gap: 'var(--space-1-5)' }}>
            <span className="ui-machine-value">r{row.latestRevision}</span>
            {row.latestRevisionApproved ? (
              <Badge tone="success">Approved</Badge>
            ) : null}
          </span>
        ),
      },
      {
        key: 'interpreter',
        header: 'Interpreter',
        render: (row) => <code>{row.interpreter}</code>,
      },
      {
        key: 'executionContext',
        header: 'Runs as',
        visibleFrom: 'tablet',
        render: (row) => executionContextLabel(row.executionContext),
      },
      {
        key: 'assignments',
        header: 'Groups',
        sortKey: 'assignments',
        render: (row) => row.assignments,
      },
      {
        key: 'failedRuns',
        header: 'Runs',
        sortKey: 'failedRuns',
        render: (row) => (
          <span style={{ display: 'inline-flex', gap: 'var(--space-1-5)' }}>
            <span>{row.runs}</span>
            {row.failedRuns > 0 ? (
              <Badge tone="danger">{row.failedRuns} failed</Badge>
            ) : null}
          </span>
        ),
      },
      {
        key: 'createdAt',
        header: 'Created',
        sortKey: 'createdAt',
        visibleFrom: 'desktop',
        render: (row) => (
          <Timestamp value={{ kind: 'rfc3339', value: row.createdAt }} />
        ),
      },
    ],
    [],
  )

  if (!canRead) {
    return <PermissionState capability="scripts.run" />
  }

  const trimmedQuery = search.trim().toLowerCase()

  function filterAndSort(items: readonly ManagedScriptSummary[]) {
    const filtered =
      trimmedQuery === ''
        ? [...items]
        : items.filter(
            (item) =>
              item.name.toLowerCase().includes(trimmedQuery) ||
              item.description.toLowerCase().includes(trimmedQuery) ||
              item.interpreter.toLowerCase().includes(trimmedQuery),
          )
    const factor = sort.direction === 'ascending' ? 1 : -1
    filtered.sort((left, right) => {
      switch (sort.key) {
        case 'name':
          return left.name.localeCompare(right.name) * factor
        case 'assignments':
          return (left.assignments - right.assignments) * factor
        case 'failedRuns':
          return (left.failedRuns - right.failedRuns) * factor
        case 'createdAt':
          return left.createdAt.localeCompare(right.createdAt) * factor
      }
    })
    return filtered
  }

  const fieldIssue = validationAttempt
    ? createScriptIssue({ name: name.trim(), description, ...draft })
    : null

  async function submitCreate(close: () => void) {
    const input = {
      name: name.trim(),
      description,
      ...draft,
    }
    setValidationAttempt(true)
    setSaveError('')
    if (createScriptIssue(input) !== null) return
    setSaving(true)
    try {
      const created = await client.create(input)
      setValidationAttempt(false)
      setName('')
      setDescription('')
      setDraft(defaultScriptDraft())
      close()
      void navigate(`/library/scripts/${encodeURIComponent(created.id)}`)
    } catch (error: unknown) {
      setSaveError(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'The script could not be created.',
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <ListPage
      title="Scripts"
      description={
        canManage
          ? 'Executable scripts run on Macs as root or as the signed-in user. Publishing creates a revision. Approve it separately for its targets.'
          : deviceGroupScoped
            ? 'Open an approved script to see its runs and run it on Macs in your scope.'
            : 'Open a script to read it, see its runs and run an approved revision on Macs.'
      }
      filters={
        <FilterBar
          label="Filter scripts"
          activeFilters={
            trimmedQuery === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${trimmedQuery}`,
                    onRemove: () => setSearch(''),
                  },
                ]
          }
          onClear={trimmedQuery === '' ? undefined : () => setSearch('')}
        >
          <Field id="managed-scripts-search" label="Search">
            <Input
              type="search"
              placeholder="Search scripts"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <RefreshButton
          disabled={state.status === 'loading'}
          onClick={() => void reload()}
        />
      }
      create={
        !canManage
          ? undefined
          : {
              label: 'Upload script',
              dialog: ({ open, close }) => (
                <CreateDialog
                  open={open}
                  title="Upload script"
                  description="Create revision 1 without running it. Review and approve group assignments separately. Every revision is immutable and audited."
                  submitLabel="Create script"
                  busy={saving}
                  error={saveError || undefined}
                  onClose={() => {
                    setSaveError('')
                    setValidationAttempt(false)
                    setName('')
                    setDescription('')
                    setDraft(defaultScriptDraft())
                    close()
                  }}
                  onSubmit={() => void submitCreate(close)}
                >
                  <div className="ui-form-grid">
                    <Field
                      id="new-script-name"
                      label="Name"
                      error={
                        fieldIssue?.field === 'name'
                          ? fieldIssue.message
                          : undefined
                      }
                    >
                      <Input
                        type="text"
                        value={name}
                        disabled={saving}
                        maxLength={managedScriptLimits.nameBytes}
                        placeholder="Check disk space"
                        onChange={(event) => setName(event.target.value)}
                      />
                    </Field>
                    <Field
                      id="new-script-description"
                      label="Description (optional)"
                      error={
                        fieldIssue?.field === 'description'
                          ? fieldIssue.message
                          : undefined
                      }
                    >
                      <Input
                        type="text"
                        value={description}
                        disabled={saving}
                        maxLength={managedScriptLimits.descriptionBytes}
                        placeholder="Reports free space on the data volume"
                        onChange={(event) => setDescription(event.target.value)}
                      />
                    </Field>
                    <ScriptDraftFields
                      draft={draft}
                      issue={fieldIssue}
                      busy={saving}
                      onChange={setDraft}
                    />
                  </div>
                </CreateDialog>
              ),
            }
      }
    >
      <QueryBoundary
        state={state}
        subject="scripts"
        capability="scripts.run"
        onRetry={() => void reload()}
        empty={{
          when: (items) => items.length === 0,
          view: (
            <DataEmptyState
              kind="no-data"
              subject="scripts"
              description={
                canManage
                  ? 'Upload a script to create its first immutable revision.'
                  : 'An Owner or Admin uploads scripts.'
              }
            />
          ),
        }}
      >
        {(items) => {
          const visible = filterAndSort(items)
          return (
            <Table
              caption="Managed scripts"
              columns={columns}
              rows={visible}
              rowKey={(row) => row.id}
              rowHref={(row) =>
                `/library/scripts/${encodeURIComponent(row.id)}`
              }
              sort={sort}
              onSortChange={(sort) => updateView({ search, sort })}
              empty={
                <DataEmptyState
                  kind="no-matches"
                  subject="scripts"
                  description="No scripts match this search."
                  clearFiltersAction={
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => setSearch('')}
                    >
                      Clear search
                    </Button>
                  }
                />
              }
            />
          )
        }}
      </QueryBoundary>
    </ListPage>
  )
}
