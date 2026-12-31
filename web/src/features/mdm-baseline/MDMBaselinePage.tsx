import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useState } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import { useCapability } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ErrorState,
  Field,
  FilterBar,
  ListPage,
  Panel,
  Skeleton,
  Table,
  Timestamp,
  CreateDialog,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { downloadBlob } from '../../lib/download'
import { changedParameters } from '../../lib/url-parameters'
import { BaselineControlsPanel } from '../compliance/CompliancePage'
import {
  baselinePlaceholders,
  baselineTemplates,
  diffBaseline,
  diffText,
  exportBaseline,
  latestBindingRevision,
  listPublishedRevisions,
  saveBinding,
  type BaselineBindingInput,
  type BaselineBindingSummary,
  type BaselineFile,
  type BaselinePublishedRevision,
  type BaselineTemplate,
} from './mdm-baseline-api'

interface ValueDraft {
  readonly key: number
  readonly row: string
  readonly placeholder: string
  readonly value: string
}

interface GrantDraft {
  readonly key: number
  readonly row: string
  readonly service: string
  readonly authorization: string
  readonly identifier: string
  readonly identifierType: string
  readonly codeRequirement: string
  readonly receiverIdentifier: string
  readonly receiverIdentifierType: string
  readonly receiverCodeRequirement: string
}

export type BindingState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'not-set' }
  | { readonly kind: 'set'; readonly summary: BaselineBindingSummary }

export function bindingStateFor(
  summary: BaselineBindingSummary | null,
): BindingState {
  return summary === null ? { kind: 'not-set' } : { kind: 'set', summary }
}

// bindingInputFrom builds the save body from the drafts. Rows left wholly
// empty are dropped; nothing else is altered, so the server decides validity.
export function bindingInputFrom(
  values: readonly Omit<ValueDraft, 'key'>[],
  grants: readonly Omit<GrantDraft, 'key'>[],
): BaselineBindingInput {
  return {
    values: values
      .filter((draft) => draft.row !== '' || draft.value !== '')
      .map(({ row, placeholder, value }) => ({ row, placeholder, value })),
    pppc: grants
      .filter(
        (draft) =>
          draft.row !== '' || draft.service !== '' || draft.identifier !== '',
      )
      .map((draft) => {
        const grant = {
          row: draft.row,
          service: draft.service,
          authorization: draft.authorization,
          identity: {
            identifier: draft.identifier,
            identifierType: draft.identifierType,
            codeRequirement: draft.codeRequirement,
          },
        }
        // A receiver is sent only when any receiver field was entered; the
        // server decides whether the service needs (AppleEvents) or forbids it.
        return draft.receiverIdentifier === '' &&
          draft.receiverIdentifierType === '' &&
          draft.receiverCodeRequirement === ''
          ? grant
          : {
              ...grant,
              receiver: {
                identifier: draft.receiverIdentifier,
                identifierType: draft.receiverIdentifierType,
                codeRequirement: draft.receiverCodeRequirement,
              },
            }
      }),
  }
}

let nextDraftKey = 1
const draftKey = () => nextDraftKey++

function emptyValue(): ValueDraft {
  return {
    key: draftKey(),
    row: '',
    placeholder: baselinePlaceholders[0],
    value: '',
  }
}

function emptyGrant(): GrantDraft {
  return {
    key: draftKey(),
    row: '',
    service: '',
    authorization: '',
    identifier: '',
    identifierType: '',
    codeRequirement: '',
    receiverIdentifier: '',
    receiverIdentifierType: '',
    receiverCodeRequirement: '',
  }
}

// errorMessage states the cause: a permission refusal reads differently from
// an outage. The shared message never carries request content.
export function errorMessage(caught: unknown, fallback: string): string {
  return caught instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(caught)
    : fallback
}

export const revisionsForbiddenMessage =
  'This session is not permitted to export or compare baseline revisions.'

// revisionsFailureMessage keeps a refusal distinct from an outage: a 401 or
// 403 says the session lacks the export capability, never that nothing exists.
export function revisionsFailureMessage(
  caught: unknown,
  fallback: string,
): string {
  if (caught instanceof ConsoleAPIError && consoleAPIErrorIsPermission(caught))
    return revisionsForbiddenMessage
  return errorMessage(caught, fallback)
}

type RevisionsState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly message: string }
  | {
      readonly kind: 'ready'
      readonly revisions: readonly BaselinePublishedRevision[]
    }

function saveFile(file: BaselineFile) {
  downloadBlob(
    new Blob([file.bytes], { type: 'application/json' }),
    file.filename,
  )
}

function BaselineRevisionsPanel() {
  const [state, setState] = useState<RevisionsState>({ kind: 'loading' })
  const [exportRevision, setExportRevision] = useState('')
  const [template, setTemplate] = useState<BaselineTemplate>('laptop')
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [diff, setDiff] = useState<{
    readonly file: BaselineFile
    readonly text: string
  } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [revisionSort, setRevisionSort] = useState<TableSort<'revision'>>({
    key: 'revision',
    direction: 'descending',
  })

  useEffect(() => {
    let active = true
    listPublishedRevisions()
      .then((revisions) => {
        if (!active) return
        setState({ kind: 'ready', revisions })
        const newest = revisions[revisions.length - 1]?.revision ?? ''
        const previous = revisions[revisions.length - 2]?.revision ?? newest
        setExportRevision(newest)
        setFrom(previous)
        setTo(newest)
      })
      .catch((caught: unknown) => {
        if (!active) return
        setState({
          kind: 'failed',
          message: revisionsFailureMessage(
            caught,
            'Published baseline revisions could not be loaded.',
          ),
        })
      })
    return () => {
      active = false
    }
  }, [])

  const run = async (action: () => Promise<void>, fallback: string) => {
    setBusy(true)
    setError('')
    try {
      await action()
    } catch (caught) {
      setError(revisionsFailureMessage(caught, fallback))
    } finally {
      setBusy(false)
    }
  }

  const revisions = state.kind === 'ready' ? state.revisions : []
  const sortedRevisions = [...revisions].sort((left, right) => {
    const compared = left.revision.localeCompare(right.revision, undefined, {
      numeric: true,
    })
    return revisionSort.direction === 'ascending' ? compared : -compared
  })
  const revisionColumns: readonly TableColumn<
    BaselinePublishedRevision,
    'revision'
  >[] = [
    {
      key: 'revision',
      header: 'Revision',
      sortKey: 'revision',
      primary: true,
      render: (item) => item.revision,
    },
    {
      key: 'digest',
      header: 'Digest',
      render: (item) => <code>{item.digest}</code>,
    },
  ]
  const revisionOptions = revisions.map((item) => (
    <option key={item.revision} value={item.revision}>
      {item.revision}
    </option>
  ))

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <h2 className="ui-panel__title" id="baseline-revisions">
            Published baseline
          </h2>
        </div>
      </header>
      {state.kind === 'loading' ? <Skeleton /> : null}
      {state.kind === 'failed' ? (
        <p role="alert" data-testid="baseline-revisions-error">
          {state.message}
        </p>
      ) : null}
      {state.kind === 'ready' && revisions.length === 0 ? (
        <p>No baseline revision is published.</p>
      ) : null}
      {state.kind === 'ready' && revisions.length > 0 ? (
        <>
          <Table
            caption="Published revisions"
            columns={revisionColumns}
            rows={sortedRevisions}
            rowKey={(item) => item.revision}
            sort={revisionSort}
            onSortChange={setRevisionSort}
          />
          {error ? (
            <p role="alert" data-testid="baseline-revisions-error">
              {error}
            </p>
          ) : null}
          <form
            aria-label="Export a baseline revision"
            onSubmit={(event) => {
              event.preventDefault()
              void run(async () => {
                saveFile(await exportBaseline(exportRevision, template))
              }, 'The baseline export could not be downloaded.')
            }}
          >
            <div className="ui-panel__actions">
              <Field id="baseline-export-revision" label="Revision">
                <NativeSelect
                  value={exportRevision}
                  onChange={(event) =>
                    setExportRevision(event.currentTarget.value)
                  }
                >
                  {revisionOptions}
                </NativeSelect>
              </Field>
              <Field id="baseline-export-template" label="Template">
                <NativeSelect
                  value={template}
                  onChange={(event) =>
                    setTemplate(event.currentTarget.value as BaselineTemplate)
                  }
                >
                  {baselineTemplates.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
              <Button type="submit" variant="secondary" disabled={busy}>
                Download export
              </Button>
            </div>
          </form>
          <form
            aria-label="Compare baseline revisions"
            onSubmit={(event) => {
              event.preventDefault()
              setDiff(null)
              void run(async () => {
                const file = await diffBaseline(from, to)
                setDiff({ file, text: diffText(file) })
              }, 'The baseline diff could not be loaded.')
            }}
          >
            <div className="ui-panel__actions">
              <Field id="baseline-diff-from" label="From revision">
                <NativeSelect
                  value={from}
                  disabled={busy}
                  onChange={(event) => {
                    setFrom(event.currentTarget.value)
                    setDiff(null)
                  }}
                >
                  {revisionOptions}
                </NativeSelect>
              </Field>
              <Field id="baseline-diff-to" label="To revision">
                <NativeSelect
                  value={to}
                  disabled={busy}
                  onChange={(event) => {
                    setTo(event.currentTarget.value)
                    setDiff(null)
                  }}
                >
                  {revisionOptions}
                </NativeSelect>
              </Field>
              <Button type="submit" variant="secondary" disabled={busy}>
                Show diff
              </Button>
            </div>
          </form>
          {diff ? (
            <>
              <p>
                Changes from revision {from} to {to}
              </p>
              <pre
                className="max-w-full overflow-auto"
                data-testid="baseline-diff"
                tabIndex={0}
              >
                {diff.text}
              </pre>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => saveFile(diff.file)}
              >
                Download diff
              </Button>
            </>
          ) : null}
        </>
      ) : null}
    </Panel>
  )
}

export function MDMBaselinePage() {
  const mayReadControls = useCapability('fleet.read')
  const { pathname, search, hash } = useLocation()
  useEffect(() => {
    if (hash === '#baseline-revisions')
      document.getElementById('baseline-revisions')?.scrollIntoView()
  }, [hash])
  const [parameters, setParameters] = useSearchParams()
  const controlSearch = parameters.get('control') ?? ''
  const [controlSearchDraft, writeControlSearch] =
    useAddressDraft(controlSearch)
  const [state, setState] = useState<BindingState>({ kind: 'loading' })
  const [values, setValues] = useState<readonly ValueDraft[]>(() => [
    emptyValue(),
  ])
  const [grants, setGrants] = useState<readonly GrantDraft[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState<BaselineBindingSummary | null>(null)
  const [bindingsOpen, setBindingsOpen] = useState(false)

  const load = useCallback(async () => {
    try {
      setState(bindingStateFor(await latestBindingRevision()))
      setError('')
    } catch (caught) {
      setState({ kind: 'failed' })
      setError(
        errorMessage(caught, 'Tenant binding state could not be loaded.'),
      )
    }
  }, [])
  useEffect(() => {
    let active = true
    latestBindingRevision()
      .then((summary) => {
        if (active) setState(bindingStateFor(summary))
      })
      .catch((caught: unknown) => {
        if (!active) return
        setState({ kind: 'failed' })
        setError(
          errorMessage(caught, 'Tenant binding state could not be loaded.'),
        )
      })
    return () => {
      active = false
    }
  }, [])

  const updateValue = (key: number, change: Partial<Omit<ValueDraft, 'key'>>) =>
    setValues((current) =>
      current.map((draft) =>
        draft.key === key ? { ...draft, ...change } : draft,
      ),
    )
  const updateGrant = (key: number, change: Partial<Omit<GrantDraft, 'key'>>) =>
    setGrants((current) =>
      current.map((draft) =>
        draft.key === key ? { ...draft, ...change } : draft,
      ),
    )

  const submit = async () => {
    setBusy(true)
    setError('')
    setSaved(null)
    try {
      const summary = await saveBinding(bindingInputFrom(values, grants))
      // Entered values are dropped once stored; nothing is kept or shown.
      setValues([emptyValue()])
      setGrants([])
      setSaved(summary)
      setBindingsOpen(false)
      await load()
    } catch (caught) {
      // Drafts stay in component state until a save succeeds or the Owner
      // leaves the page, so a refusal or a correction does not lose them.
      setError(errorMessage(caught, 'The tenant bindings could not be saved.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <ListPage
      eyebrow="Compliance"
      title="macOS baseline"
      description="Investigate baseline control results and review published revisions."
      actions={
        <>
          <Link
            to={`/compliance?rules=failing&q=${encodeURIComponent('declaration drift')}`}
          >
            Declaration drift
          </Link>
          <Link to={`${pathname}${search}#baseline-revisions`}>
            Published revisions
          </Link>
        </>
      }
      about="Control counts come from Macs reporting back. Each count opens All devices filtered to that outcome. Below the controls, the portable baseline is published as immutable revisions you can export and compare, and tenant bindings supply the private values it refers to by placeholder."
      filters={
        mayReadControls ? (
          <FilterBar label="Baseline control filters">
            <Field
              id="baseline-control-search"
              label="Search supported controls"
            >
              <input
                type="search"
                placeholder="Name or rule ID"
                value={controlSearchDraft}
                onChange={(event) => {
                  const next = event.currentTarget.value
                  setParameters(
                    changedParameters(parameters, { control: next }),
                    { replace: true, ...writeControlSearch(next) },
                  )
                }}
              />
            </Field>
          </FilterBar>
        ) : undefined
      }
      toolbarActions={
        <Button type="button" icon="plus" onClick={() => setBindingsOpen(true)}>
          Set tenant bindings
        </Button>
      }
    >
      <BaselineControlsPanel search={controlSearch} />
      {error ? (
        <ErrorState
          message={error}
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Write-only values</p>
            <h2 className="ui-panel__title">Tenant bindings</h2>
          </div>
        </header>
        <div data-testid="baseline-binding-state">
          {state.kind === 'loading' ? <Skeleton /> : null}
          {state.kind === 'not-set' ? (
            <Badge tone="neutral" dot>
              Tenant bindings: not set
            </Badge>
          ) : null}
          {state.kind === 'set' ? (
            <p>
              <Badge tone="success" dot>
                Tenant bindings: set
              </Badge>{' '}
              Revision {state.summary.revision}, {state.summary.values} values,{' '}
              {state.summary.grants} grants, saved{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: state.summary.createdAt }}
              />
            </p>
          ) : null}
        </div>
        <p>
          Stored values are never shown. Saving stores a complete new revision
          from what you enter here, so enter every value and grant the baseline
          needs. Entries are cleared once saved.
        </p>
        {saved ? (
          <p role="status">Saved as revision {saved.revision}.</p>
        ) : null}
        <CreateDialog
          open={bindingsOpen}
          title="Tenant bindings"
          submitLabel="Save tenant bindings"
          busy={busy}
          error={error === '' ? undefined : error}
          onClose={() => {
            setValues([emptyValue()])
            setGrants([])
            setError('')
            setBindingsOpen(false)
          }}
          onSubmit={() => void submit()}
        >
          <fieldset>
            <legend>Bound values</legend>
            {values.map((draft, index) => (
              <div key={draft.key} className="ui-panel__actions">
                <Field
                  id={`binding-value-row-${draft.key}`}
                  label={`Row ${index + 1}`}
                  hint="For example laptop/firewall"
                >
                  <input
                    value={draft.row}
                    spellCheck={false}
                    onChange={(event) =>
                      updateValue(draft.key, { row: event.currentTarget.value })
                    }
                  />
                </Field>
                <Field
                  id={`binding-value-placeholder-${draft.key}`}
                  label={`Placeholder ${index + 1}`}
                >
                  <NativeSelect
                    value={draft.placeholder}
                    onChange={(event) =>
                      updateValue(draft.key, {
                        placeholder: event.currentTarget.value,
                      })
                    }
                  >
                    {baselinePlaceholders.map((placeholder) => (
                      <option key={placeholder} value={placeholder}>
                        {placeholder}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                <Field
                  id={`binding-value-${draft.key}`}
                  label={`Value ${index + 1}`}
                >
                  <input
                    type="password"
                    autoComplete="new-password"
                    spellCheck={false}
                    value={draft.value}
                    onChange={(event) =>
                      updateValue(draft.key, {
                        value: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() =>
                    setValues((current) =>
                      current.filter((item) => item.key !== draft.key),
                    )
                  }
                >
                  Remove value {index + 1}
                </Button>
              </div>
            ))}
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => setValues((current) => [...current, emptyValue()])}
            >
              Add value
            </Button>
          </fieldset>
          <fieldset>
            <legend>Privacy grants</legend>
            {grants.map((draft, index) => (
              <div key={draft.key} className="ui-panel__actions">
                <Field
                  id={`binding-grant-row-${draft.key}`}
                  label={`Grant ${index + 1} row`}
                >
                  <input
                    value={draft.row}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, { row: event.currentTarget.value })
                    }
                  />
                </Field>
                <Field
                  id={`binding-grant-service-${draft.key}`}
                  label={`Grant ${index + 1} service`}
                >
                  <input
                    value={draft.service}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, {
                        service: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Field
                  id={`binding-grant-authorization-${draft.key}`}
                  label={`Grant ${index + 1} authorization`}
                >
                  <input
                    value={draft.authorization}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, {
                        authorization: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Field
                  id={`binding-grant-identifier-${draft.key}`}
                  label={`Grant ${index + 1} identifier`}
                >
                  <input
                    value={draft.identifier}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, {
                        identifier: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Field
                  id={`binding-grant-identifier-type-${draft.key}`}
                  label={`Grant ${index + 1} identifier type`}
                >
                  <input
                    value={draft.identifierType}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, {
                        identifierType: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Field
                  id={`binding-grant-requirement-${draft.key}`}
                  label={`Grant ${index + 1} code requirement`}
                >
                  <input
                    value={draft.codeRequirement}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, {
                        codeRequirement: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Field
                  id={`binding-grant-receiver-identifier-${draft.key}`}
                  label={`Grant ${index + 1} receiver identifier`}
                  hint="AppleEvents grants only"
                >
                  <input
                    value={draft.receiverIdentifier}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, {
                        receiverIdentifier: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Field
                  id={`binding-grant-receiver-identifier-type-${draft.key}`}
                  label={`Grant ${index + 1} receiver identifier type`}
                >
                  <input
                    value={draft.receiverIdentifierType}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, {
                        receiverIdentifierType: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Field
                  id={`binding-grant-receiver-requirement-${draft.key}`}
                  label={`Grant ${index + 1} receiver code requirement`}
                >
                  <input
                    value={draft.receiverCodeRequirement}
                    spellCheck={false}
                    onChange={(event) =>
                      updateGrant(draft.key, {
                        receiverCodeRequirement: event.currentTarget.value,
                      })
                    }
                  />
                </Field>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() =>
                    setGrants((current) =>
                      current.filter((item) => item.key !== draft.key),
                    )
                  }
                >
                  Remove grant {index + 1}
                </Button>
              </div>
            ))}
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => setGrants((current) => [...current, emptyGrant()])}
            >
              Add grant
            </Button>
          </fieldset>
        </CreateDialog>
      </Panel>
      <BaselineRevisionsPanel />
    </ListPage>
  )
}
