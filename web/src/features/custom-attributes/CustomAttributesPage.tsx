import { useUnsavedChanges } from '../../components/unsaved-changes'
import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataLoadingState,
  DataRefreshState,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  ListPage,
  Panel,
  IdentifierCopy,
  Table,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from '../fleet/fleet-surface-contracts'
import { CustomAttributeImport } from './CustomAttributeImport'
import {
  ConfirmScriptPublish,
  CustomAttributeScriptEditor,
  followsSettingsSchedule,
  ScriptScheduleNote,
} from './CustomAttributeScriptEditor'
import {
  interpreterHint,
  type ScriptRunAs,
} from '../managed-scripts/managed-scripts-api'
import { HomebrewPathWarning } from '../managed-scripts/RootScriptWarnings'
import {
  chooseRunAsLabel,
  ScriptRunAsField,
} from '../managed-scripts/ScriptRunAsField'
import { CustomAttributeValueEditor } from './CustomAttributeValueEditor'
import scriptLimits from '../../../../internal/customattribute/script-limits.v1.json' with { type: 'json' }
import {
  createCustomAttributes,
  listCustomAttributes,
  type CustomAttributeDefinition,
  type CustomAttributeInterpreter,
  type CustomAttributeType,
  type CustomAttributeValue,
} from './custom-attributes-api'
import {
  skippedTargetsNotice,
  type SkippedTarget,
} from '../../lib/skipped-targets'
import { useValueDeviceNames } from './value-device-names'
import {
  customAttributeValueState,
  observationColumns,
} from './observation-columns'
export { customAttributeValueState }

type DefinitionSort = TableSort<'name' | 'valueType'>
type ValueSort = TableSort<'deviceId' | 'definitionId' | 'collectedAt'>

// Returning from a linked record should restore the operator's list controls.
const listControls = new WeakMap<
  object,
  { search: string; definitionSort: DefinitionSort; valueSort: ValueSort }
>()

export function customAttributeValuesCSV(
  values: readonly CustomAttributeValue[],
): string {
  return visiblePageCSV(
    ['Device ID', 'Definition ID', 'Value', 'State', 'Collected'],
    values.map((value) => [
      value.deviceId,
      value.definitionId,
      value.stale ? null : value.value,
      customAttributeValueState(value),
      value.collectedAt,
    ]),
  )
}

// A failed attempt updates the revision and error, not the observation time
// of the retained value. Never attribute that value to the failed revision.
export function scriptObservationsCSV(
  values: readonly CustomAttributeValue[],
  names: ReadonlyMap<string, string>,
): string {
  return visiblePageCSV(
    [
      'Device ID',
      'Definition ID',
      'Current name',
      'Type',
      'Current value',
      'Stale last good',
      'Observed',
      'State',
      'Last attempt revision',
      'Last attempt',
      'Error',
    ],
    values
      .filter((value) => value.source === 'script')
      .map((value) => [
        value.deviceId,
        value.definitionId,
        names.get(value.definitionId),
        value.valueType,
        value.stale ? null : value.value,
        value.stale ? value.value : null,
        value.value === null ? null : value.collectedAt,
        customAttributeValueState(value),
        value.scriptRevision,
        value.lastAttemptAt,
        value.lastError,
      ]),
  )
}

export function customAttributeSourceLabel(
  definition: Pick<CustomAttributeDefinition, 'script' | 'adminSet'>,
): string {
  if (definition.adminSet) return 'Admin-set'
  const script = definition.script
  if (!script) return 'Reported by the agent'
  const hours =
    (script.intervalSeconds ?? scriptLimits.intervalDefaultSeconds) / 3600
  const schedule = followsSettingsSchedule(script)
    ? 'on the Settings schedule'
    : `every ${Number.isInteger(hours) ? hours : hours.toFixed(1)} h`
  const source = `Script (${script.interpreter}, revision ${script.revision ?? 1}, ${schedule})`
  return script.runAs === undefined
    ? `${chooseRunAsLabel}. ${source}`
    : `${source}, runs as ${script.runAs === 'root' ? 'root' : 'the signed-in user'}`
}
function publishWasRefused(error: unknown): boolean {
  return (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    (error.cause.status === 401 || error.cause.status === 403)
  )
}

function failureCause(error: unknown): string {
  return error instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(error)
    : 'The browser could not complete the request.'
}

export function customAttributePublishFailure(error: unknown): string {
  if (publishWasRefused(error)) {
    return 'Publishing was refused. Choose Publish definition again and confirm with your identity provider when asked. Nothing was changed.'
  }
  return `Publishing could not be confirmed. ${failureCause(error)}`
}

// Whether the server refused the publish because the set changed after this
// page read it. The server writes nothing in that case.
export function customAttributePublishConflict(error: unknown): boolean {
  return (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 409
  )
}

export const customAttributeConflictMessage =
  'The custom attributes changed after this page loaded, so nothing was published. Reload the definitions, review them, then publish again.'

// Whether the server may have committed a publish that reported this failure.
// Publishing replaces the whole set, so until a re-read settles the outcome
// another publish could remove the definition this one committed.
export function customAttributePublishNeedsReread(error: unknown): boolean {
  return !publishWasRefused(error)
}

type PublishState =
  | { readonly kind: 'idle' }
  | { readonly kind: 'publishing' }
  | { readonly kind: 'checking'; readonly message: string }
  | { readonly kind: 'unconfirmed'; readonly message: string }
  | { readonly kind: 'conflict'; readonly message: string }
  | { readonly kind: 'reloaded'; readonly message: string }
  | { readonly kind: 'failed'; readonly message: string }
  | { readonly kind: 'published'; readonly message: string }

export function CustomAttributesPage() {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const mayManage = hasCapability('custom-attributes.manage')
  // The server also asks for scripts.manage to add, change or remove a script.
  const mayAuthorScripts = mayManage && hasCapability('scripts.manage')
  const saved = listControls.get(sessionIdentity)
  const [adminSet, setAdminSet] = useState(false)
  const [definitions, setDefinitions] = useState<
    readonly CustomAttributeDefinition[] | null
  >(null)
  // The revision of the set this page last read or published. A publish sends
  // it so the server can refuse a replacement built from an older set.
  const [revision, setRevision] = useState<number | null>(null)
  const [values, setValues] = useState<readonly CustomAttributeValue[] | null>(
    null,
  )
  // Closing the editor only hides it. The page keeps the draft and owns the
  // publish and recovery work even while the tables are being reviewed.
  const [editorOpen, setEditorOpen] = useState(false)
  const [confirmingScript, setConfirmingScript] = useState(false)
  const [scriptEditId, setScriptEditId] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [valueType, setValueType] = useState<CustomAttributeType>('string')
  const [scripted, setScripted] = useState(false)
  const [runAs, setRunAs] = useState<ScriptRunAs>('root')
  const [interpreter, setInterpreter] =
    useState<CustomAttributeInterpreter>('bash')
  const [scriptBody, setScriptBody] = useState('')
  const [lastOptions, setLastOptions] = useState({ valueType, interpreter })
  useUnsavedChanges(
    name !== '' ||
      adminSet ||
      scripted ||
      runAs !== 'root' ||
      scriptBody !== '' ||
      valueType !== lastOptions.valueType ||
      interpreter !== lastOptions.interpreter,
  )
  const [searchDraft, setSearchDraft] = useState(saved?.search ?? '')
  const [search, setSearch] = useState(saved?.search.trim() ?? '')
  const [definitionSort, setDefinitionSort] = useState<DefinitionSort>(
    saved?.definitionSort ?? { key: 'name', direction: 'ascending' },
  )
  const [valueSort, setValueSort] = useState<ValueSort>(
    saved?.valueSort ?? { key: 'collectedAt', direction: 'descending' },
  )
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [publishState, setPublishState] = useState<PublishState>({
    kind: 'idle',
  })
  // One identifier per draft, replaced only once that draft is known to be
  // committed, so a retry can never publish it under a second identifier.
  const [draftId, setDraftId] = useState(() => crypto.randomUUID())
  const publishBusy = useRef(false)
  const readBusy = useRef(false)
  const [linuxSkipped, setSkipped] = useState<readonly SkippedTarget[]>()
  const load = useCallback(async () => {
    if (readBusy.current || publishBusy.current) return
    readBusy.current = true
    setLoading(true)
    try {
      const result = await listCustomAttributes()
      setDefinitions(result.definitions.definitions)
      setRevision(result.definitions.revision)
      setValues(result.values)
      setSkipped(result.skippedTargets)
      setError(null)
    } catch (caught) {
      if (
        caught instanceof ConsoleAPIError &&
        consoleAPIErrorIsPermission(caught)
      ) {
        setDefinitions(null)
        setRevision(null)
        setValues(null)
      }
      setError(
        caught instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(caught)
          : 'Custom attributes unavailable',
      )
    } finally {
      readBusy.current = false
      setLoading(false)
    }
  }, [setDefinitions, setRevision, setValues])
  useEffect(() => {
    void load()
  }, [load])
  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(searchDraft.trim()), 250)
    return () => window.clearTimeout(timer)
  }, [searchDraft])
  useEffect(() => {
    listControls.set(sessionIdentity, {
      search: searchDraft,
      definitionSort,
      valueSort,
    })
  }, [sessionIdentity, searchDraft, definitionSort, valueSort])
  const deviceNames = useValueDeviceNames(
    hasCapability('fleet.read') ? values : null,
    sessionIdentity,
  )
  const hasRead = definitions !== null && values !== null && revision !== null
  const canEdit = mayManage && hasRead && error === null && !loading
  const normalizedSearch = search.trim().toLocaleLowerCase()
  const visibleDefinitions = [...(definitions ?? [])]
    .filter((definition: CustomAttributeDefinition) =>
      [definition.name, definition.definitionId, definition.valueType]
        .join(' ')
        .toLocaleLowerCase()
        .includes(normalizedSearch),
    )
    .sort((left, right) => {
      const comparison = left[definitionSort.key].localeCompare(
        right[definitionSort.key],
      )
      return definitionSort.direction === 'ascending' ? comparison : -comparison
    })
  const names = new Map(
    (definitions ?? []).map((definition) => [
      definition.definitionId,
      definition.name,
    ]),
  )
  const visibleValues = [...(values ?? [])]
    .filter((value: CustomAttributeValue) =>
      [
        value.deviceId,
        deviceNames.get(value.deviceId),
        value.definitionId,
        names.get(value.definitionId),
        String(value.value ?? ''),
        value.lastError,
      ]
        .join(' ')
        .toLocaleLowerCase()
        .includes(normalizedSearch),
    )
    .sort((left, right) => {
      const comparison = left[valueSort.key].localeCompare(right[valueSort.key])
      return valueSort.direction === 'ascending' ? comparison : -comparison
    })
  const publishNeedsAttention =
    publishState.kind === 'publishing' ||
    publishState.kind === 'checking' ||
    publishState.kind === 'unconfirmed' ||
    publishState.kind === 'conflict'
  const editedDefinition = definitions?.find(
    (definition) => definition.definitionId === scriptEditId,
  )
  const definitionColumns: readonly TableColumn<
    CustomAttributeDefinition,
    'name' | 'valueType'
  >[] = [
    {
      key: 'name',
      header: 'Name',
      render: (definition) => definition.name,
      sortKey: 'name',
    },
    {
      key: 'valueType',
      header: 'Type',
      render: (definition) => definition.valueType,
      sortKey: 'valueType',
    },
    {
      key: 'adminSet',
      header: 'Collected by',
      render: (definition) => (
        <>
          {customAttributeSourceLabel(definition)}
          {definition.readOnly && ' (read-only)'}
        </>
      ),
    },
    {
      key: 'definitionId',
      header: 'Definition ID',
      render: (definition) => (
        <IdentifierCopy
          variant="ghost"
          label="definition ID"
          value={definition.definitionId}
        />
      ),
    },
    ...(mayAuthorScripts
      ? [
          {
            key: 'script' as const,
            header: 'Script',
            render: (definition: CustomAttributeDefinition) =>
              definition.script === undefined ? null : (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={
                    !canEdit || publishNeedsAttention || definition.readOnly
                  }
                  onClick={() => setScriptEditId(definition.definitionId)}
                >
                  Edit script
                </Button>
              ),
          },
        ]
      : []),
  ]
  const valueColumns: readonly TableColumn<
    CustomAttributeValue,
    'deviceId' | 'definitionId' | 'collectedAt'
  >[] = [
    {
      key: 'deviceId',
      header: 'Device / ID',
      render: (value) => {
        const name = deviceNames.get(value.deviceId)
        return (
          <>
            {name === undefined ? null : (
              <div>
                <Link
                  to={deviceRecordHref('agent', value.deviceId, 'overview')}
                >
                  {name}
                </Link>
              </div>
            )}
            <IdentifierCopy
              variant="ghost"
              label="device ID"
              value={value.deviceId}
            />
          </>
        )
      },
      sortKey: 'deviceId',
    },
    {
      key: 'definitionId',
      header: 'Definition ID',
      render: (value) => (
        <>
          {names.get(value.definitionId)} ({value.valueType})
          <IdentifierCopy
            variant="ghost"
            label="definition ID"
            value={value.definitionId}
          />
        </>
      ),
      sortKey: 'definitionId',
    },
    ...observationColumns,
  ]
  const publishLocked = !canEdit || publishNeedsAttention
  const finishDraft = (publishedName: string) => {
    setLastOptions({ valueType, interpreter })
    setName('')
    setAdminSet(false)
    setScripted(false)
    setRunAs('root')
    setScriptBody('')
    setDraftId(crypto.randomUUID())
    setPublishState({
      kind: 'published',
      message: `Published ${publishedName}.`,
    })
  }
  // Settles an unknown outcome from the server's current set. Until this
  // succeeds the page holds the draft and refuses another publish.
  const reconcile = async (
    definitionId: string,
    draftName: string,
    message: string,
  ) => {
    setPublishState({ kind: 'checking', message })
    try {
      const result = await listCustomAttributes()
      setDefinitions(result.definitions.definitions)
      setRevision(result.definitions.revision)
      setValues(result.values)
      setSkipped(result.skippedTargets)
      if (
        result.definitions.definitions.some(
          (definition) => definition.definitionId === definitionId,
        )
      ) {
        finishDraft(draftName)
      } else {
        setPublishState({
          kind: 'failed',
          message: `${message} The saved definitions do not include ${draftName}, so you can publish it again.`,
        })
      }
    } catch (caught) {
      setPublishState({
        kind: 'unconfirmed',
        message: `${message} The saved definitions could not be checked either: ${failureCause(caught)} Check them again before publishing.`,
      })
    }
  }
  // A stale publish wrote nothing. Reloading takes the current set and its
  // revision, keeps the draft, and counts the draft as published when the
  // current set already holds it (a delayed earlier attempt that landed).
  const reloadAfterConflict = async () => {
    if (publishBusy.current || publishState.kind !== 'conflict') return
    publishBusy.current = true
    const draftName = name.trim()
    try {
      setPublishState({
        kind: 'checking',
        message: customAttributeConflictMessage,
      })
      try {
        const result = await listCustomAttributes()
        setDefinitions(result.definitions.definitions)
        setRevision(result.definitions.revision)
        setValues(result.values)
        setSkipped(result.skippedTargets)
        if (
          result.definitions.definitions.some(
            (definition) => definition.definitionId === draftId,
          )
        ) {
          finishDraft(draftName)
        } else {
          setPublishState({
            kind: 'reloaded',
            message: `Definitions reloaded. Review them, then publish ${draftName} again.`,
          })
        }
      } catch (caught) {
        setPublishState({
          kind: 'conflict',
          message: `${customAttributeConflictMessage} The reload failed: ${failureCause(caught)}`,
        })
      }
    } finally {
      publishBusy.current = false
    }
  }
  const checkAgain = async () => {
    if (publishBusy.current || publishState.kind !== 'unconfirmed') return
    publishBusy.current = true
    try {
      await reconcile(
        draftId,
        name.trim(),
        'Publishing could not be confirmed.',
      )
    } finally {
      publishBusy.current = false
    }
  }
  const publish = async () => {
    const draftName = name.trim()
    if (
      draftName === '' ||
      readBusy.current ||
      publishBusy.current ||
      publishLocked ||
      definitions === null ||
      revision === null
    )
      return
    const expectedRevision = revision
    publishBusy.current = true
    setPublishState({ kind: 'publishing' })
    const next = [
      ...definitions,
      {
        definitionId: draftId,
        name: draftName,
        valueType,
        adminSet,
        ...(scripted && !adminSet
          ? {
              script: { runAs, interpreter, body: scriptBody },
            }
          : {}),
      },
    ]
    try {
      let published: Awaited<ReturnType<typeof createCustomAttributes>>
      try {
        published = await createCustomAttributes(expectedRevision, next)
      } catch (caught) {
        if (customAttributePublishConflict(caught)) {
          setPublishState({
            kind: 'conflict',
            message: customAttributeConflictMessage,
          })
          return
        }
        const message = customAttributePublishFailure(caught)
        if (customAttributePublishNeedsReread(caught)) {
          await reconcile(draftId, draftName, message)
        } else {
          setPublishState({ kind: 'failed', message })
        }
        return
      }
      // The commit is confirmed, so the set just sent is the current one even
      // if the refresh below fails.
      setDefinitions(next)
      setRevision(published.revision)
      try {
        const result = await listCustomAttributes()
        setDefinitions(result.definitions.definitions)
        setRevision(result.definitions.revision)
        setValues(result.values)
        setSkipped(result.skippedTargets)
        finishDraft(draftName)
      } catch {
        finishDraft(draftName)
        setPublishState({
          kind: 'published',
          message: `Published ${draftName}. Reported values could not be refreshed.`,
        })
      }
    } finally {
      publishBusy.current = false
    }
  }
  const publishFeedback =
    publishState.kind === 'checking' ||
    publishState.kind === 'unconfirmed' ||
    publishState.kind === 'conflict' ||
    publishState.kind === 'failed' ? (
      <p role="alert">{publishState.message}</p>
    ) : publishState.kind === 'published' ||
      publishState.kind === 'reloaded' ? (
      <p role="status">{publishState.message}</p>
    ) : null
  const adminSetDefinitions = canEdit
    ? (definitions ?? []).filter((item) => item.adminSet)
    : []
  const definitionsFiltered =
    normalizedSearch !== '' && (definitions?.length ?? 0) > 0
  const valuesFiltered = normalizedSearch !== '' && (values?.length ?? 0) > 0
  return (
    <ListPage
      eyebrow="Devices"
      title="Custom attributes"
      description="Publish attributes to use in device group rules."
      about="Attributes can be reported by an agent or set by an admin."
      toolbarActions={
        <Button
          variant="secondary"
          onClick={() => void load()}
          disabled={loading || publishNeedsAttention}
        >
          {error === null ? 'Refresh attributes' : 'Try again'}
        </Button>
      }
      filters={
        <FilterBar
          label="Custom attribute list controls"
          activeFilters={
            searchDraft.trim() === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${searchDraft.trim()}`,
                    onRemove: () => setSearchDraft(''),
                  },
                ]
          }
          onClear={
            searchDraft.trim() === '' ? undefined : () => setSearchDraft('')
          }
        >
          <Field id="custom-attribute-search" label="Search">
            <input
              id="custom-attribute-search"
              type="search"
              value={searchDraft}
              onChange={(event) => setSearchDraft(event.target.value)}
            />
          </Field>
          {mayManage ? (
            <>
              <Button disabled={!canEdit} onClick={() => setEditorOpen(true)}>
                Create definition
              </Button>
              <CustomAttributeValueEditor definitions={adminSetDefinitions} />
              <CustomAttributeImport
                enabled={adminSetDefinitions.some((item) => !item.readOnly)}
              />
              {canEdit && adminSetDefinitions.length === 0 ? (
                <span className="ui-text-secondary">
                  Publish an admin-set definition first.
                </span>
              ) : null}
            </>
          ) : null}
        </FilterBar>
      }
    >
      {error !== null ? (
        <ErrorState
          title="Custom attributes could not be loaded"
          message={
            hasRead
              ? `${error} Showing the last read of custom attributes.`
              : error
          }
        />
      ) : null}
      {hasRead ? (
        <DataRefreshState
          refreshing={loading}
          label="Refreshing custom attributes"
        >
          <nav
            className="console-navigation__tabs"
            aria-label="Attribute sections"
          >
            <ul className="console-navigation__tab-list">
              <li>
                <a
                  className="console-navigation__tab-link"
                  href="#attribute-definitions"
                >
                  Definitions
                </a>
              </li>
              <li>
                <a
                  className="console-navigation__tab-link"
                  href="#attribute-observations"
                >
                  Reported values
                </a>
              </li>
            </ul>
          </nav>
          <Panel>
            {editorOpen ? null : publishFeedback}
            <h2 id="attribute-definitions">Definitions</h2>
            {linuxSkipped ? <p>{skippedTargetsNotice(linuxSkipped)}</p> : null}
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                downloadVisiblePageCSV(
                  'custom-attribute-definitions-visible.csv',
                  visiblePageCSV(
                    ['Name', 'Type', 'Collected by', 'Definition ID'],
                    visibleDefinitions.map((definition) => [
                      definition.name,
                      definition.valueType,
                      customAttributeSourceLabel(definition),
                      definition.definitionId,
                    ]),
                  ),
                )
              }
            >
              Download visible definitions CSV
            </Button>
            <Table
              caption="Custom attribute definitions"
              columns={definitionColumns}
              rows={visibleDefinitions}
              rowKey={(definition) => definition.definitionId}
              sort={definitionSort}
              onSortChange={setDefinitionSort}
              empty={
                <EmptyState
                  title={
                    definitionsFiltered
                      ? 'No definitions match this search'
                      : 'No custom attribute definitions'
                  }
                  description={
                    definitionsFiltered
                      ? 'Clear the search to show all custom attribute definitions.'
                      : canEdit
                        ? 'Publish a definition to start collecting a typed custom attribute.'
                        : 'Definitions appear after an administrator publishes them.'
                  }
                  action={
                    definitionsFiltered ? (
                      <Button
                        variant="secondary"
                        onClick={() => setSearchDraft('')}
                      >
                        Clear search
                      </Button>
                    ) : canEdit ? (
                      <Button
                        variant="secondary"
                        onClick={() => setEditorOpen(true)}
                      >
                        Publish a definition
                      </Button>
                    ) : undefined
                  }
                />
              }
            />
          </Panel>
          <Panel>
            <h2 id="attribute-observations">Agent-reported values</h2>
            <p>
              Observed values include their source and collection time. Manage
              what gets collected in Definitions.
            </p>
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                downloadVisiblePageCSV(
                  'custom-attribute-values-visible.csv',
                  customAttributeValuesCSV(visibleValues),
                )
              }
            >
              Download visible values CSV
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={
                !visibleValues.some((value) => value.source === 'script')
              }
              onClick={() =>
                downloadVisiblePageCSV(
                  'script-observations-visible.csv',
                  scriptObservationsCSV(visibleValues, names),
                )
              }
            >
              Download visible script observations CSV
            </Button>
            <Table
              caption="Reported custom attribute values"
              columns={valueColumns}
              rows={visibleValues}
              rowKey={(value) => `${value.deviceId}:${value.definitionId}`}
              sort={valueSort}
              onSortChange={setValueSort}
              empty={
                <EmptyState
                  title={
                    valuesFiltered
                      ? 'No reported values match this search'
                      : 'No custom attribute values reported'
                  }
                  description={
                    valuesFiltered
                      ? 'Clear the search to show all reported custom attribute values.'
                      : 'Values appear after managed devices report a published definition.'
                  }
                  action={
                    valuesFiltered ? (
                      <Button
                        variant="secondary"
                        onClick={() => setSearchDraft('')}
                      >
                        Clear search
                      </Button>
                    ) : undefined
                  }
                />
              }
            />
          </Panel>
        </DataRefreshState>
      ) : loading ? (
        <DataLoadingState label="Loading custom attributes" />
      ) : null}
      {editedDefinition?.script !== undefined && revision !== null ? (
        <CustomAttributeScriptEditor
          key={editedDefinition.definitionId}
          definition={{
            ...editedDefinition,
            script: editedDefinition.script,
          }}
          definitions={definitions ?? []}
          revision={revision}
          disabled={publishLocked}
          onClose={() => setScriptEditId(null)}
          onPublished={(message) => {
            setScriptEditId(null)
            setPublishState({ kind: 'published', message })
            void load()
          }}
          onReload={() => void load()}
        />
      ) : null}
      <Dialog
        open={editorOpen}
        title="Publish a definition"
        dirty={false}
        onClose={() => setEditorOpen(false)}
        backdropClassName="console-create-dialog"
        actions={
          <Button
            onClick={() => {
              if (scripted && !adminSet) setConfirmingScript(true)
              else void publish()
            }}
            disabled={
              publishLocked ||
              name.trim() === '' ||
              (scripted && !adminSet && scriptBody.trim() === '')
            }
            disabledReason={
              !canEdit
                ? 'Read the current definitions before publishing.'
                : publishLocked
                  ? 'Wait until the outcome of the last publish is known.'
                  : name.trim() === ''
                    ? 'Enter a definition name to publish it.'
                    : 'Enter the script, or turn the script off.'
            }
          >
            Publish definition
          </Button>
        }
      >
        <div className="console-create-dialog__form">
          {publishFeedback}
          {publishState.kind === 'unconfirmed' ? (
            <Button variant="secondary" onClick={() => void checkAgain()}>
              Check saved definitions
            </Button>
          ) : null}
          {publishState.kind === 'conflict' ? (
            <Button
              variant="secondary"
              onClick={() => void reloadAfterConflict()}
            >
              Reload definitions
            </Button>
          ) : null}
          <Field id="custom-attribute-name" label="Name">
            <input
              maxLength={128}
              disabled={publishLocked}
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          </Field>
          <Field id="custom-attribute-source" label="Source">
            <NativeSelect
              id="custom-attribute-source"
              value={adminSet ? 'authored' : 'reported'}
              disabled={publishLocked}
              onChange={(event) =>
                setAdminSet(event.target.value === 'authored')
              }
            >
              <option value="reported">Agent-reported</option>
              <option value="authored">Admin-set</option>
            </NativeSelect>
          </Field>
          <Field id="custom-attribute-value-type" label="Value type">
            <NativeSelect
              disabled={publishLocked}
              value={valueType}
              onChange={(event) =>
                setValueType(event.target.value as CustomAttributeType)
              }
            >
              <option value="string">String</option>
              <option value="integer">Integer</option>
              <option value="boolean">Boolean</option>
              <option value="date-time">Date and time</option>
            </NativeSelect>
          </Field>
          {mayAuthorScripts ? (
            <Field
              id="custom-attribute-scripted"
              label="Attach a script definition"
            >
              <input
                type="checkbox"
                disabled={publishLocked || adminSet}
                checked={scripted}
                onChange={(event) => setScripted(event.target.checked)}
              />
            </Field>
          ) : null}
          {scripted && !adminSet ? (
            <>
              <ScriptRunAsField
                id="custom-attribute-run-as"
                value={runAs}
                disabled={publishLocked}
                onChange={setRunAs}
              />
              <Field
                id="custom-attribute-interpreter"
                label="Interpreter"
                hint={interpreterHint(interpreter)}
              >
                <NativeSelect
                  disabled={publishLocked}
                  value={interpreter}
                  onChange={(event) =>
                    setInterpreter(
                      event.target.value as CustomAttributeInterpreter,
                    )
                  }
                >
                  {scriptLimits.interpreters.map((name) => (
                    <option key={name} value={name}>
                      {name}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
              <Field id="custom-attribute-script" label="Script">
                <textarea
                  rows={6}
                  maxLength={scriptLimits.bodyMaximumBytes}
                  disabled={publishLocked}
                  value={scriptBody}
                  onChange={(event) => setScriptBody(event.target.value)}
                />
              </Field>
              <HomebrewPathWarning runAs={runAs} texts={[scriptBody]} />
              <ScriptScheduleNote />
            </>
          ) : null}
        </div>
      </Dialog>
      {confirmingScript ? (
        <ConfirmScriptPublish
          name={name.trim()}
          runAs={runAs}
          confirmDisabled={publishLocked}
          onCancel={() => setConfirmingScript(false)}
          onConfirm={() => {
            setConfirmingScript(false)
            void publish()
          }}
        />
      ) : null}
    </ListPage>
  )
}
