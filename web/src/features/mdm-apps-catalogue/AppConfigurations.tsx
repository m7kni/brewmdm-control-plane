import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import {
  Button,
  Field,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { useBusyOverlay } from '../../components/unsaved-changes'
import { CreateDrawer } from '../../components/create-drawer'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import './apps-catalogue.css'
import {
  appConfigurationChannelLabels,
  appConfigurationStateLabels,
  type AppsCatalogueAPI,
  type AppConfiguration,
  type AppConfigurationTarget,
  type AppConfigurationTargetKind,
  type AppConfigurationView,
} from './apps-catalogue-api'

/** Compare independent Library assignments without displaying configuration values. */
export function SavedGroupConfigurationCoverage({
  api,
  bundle,
  savedGroupIds,
}: {
  readonly api: AppsCatalogueAPI
  readonly bundle: string
  readonly savedGroupIds: readonly string[] | null
}) {
  const heading = useId()
  return (
    <section aria-labelledby={heading}>
      <h3 id={heading}>Managed configuration coverage</h3>
      <p>
        Only saved app groups are compared here. A match does not confirm
        delivery. Library coverage changes only when you make an explicit
        configuration choice, here or in App configurations.
      </p>
      {savedGroupIds === null ? (
        <p role="status">Waiting for current saved group assignments.</p>
      ) : savedGroupIds.length === 0 ? (
        <p>No saved groups to compare.</p>
      ) : (
        <ConfigurationCoveragePage
          key={bundle}
          api={api}
          bundle={bundle}
          savedGroupIds={savedGroupIds}
        />
      )}
    </section>
  )
}

function ConfigurationCoveragePage({
  api,
  bundle,
  savedGroupIds,
}: {
  readonly api: AppsCatalogueAPI
  readonly bundle: string
  readonly savedGroupIds: readonly string[]
}) {
  const [after, setAfter] = useState('')
  const saved = new Set(savedGroupIds)
  const matches = (row: AppConfigurationTarget) =>
    row.targetKind === 'group' && saved.has(row.targetId)
  const query = useConsoleQuery({
    key: JSON.stringify([bundle, after]),
    load: () => api.readConfigurationTargets(bundle, 'assignments', after),
    missing: 'The latest matching configuration assignments',
    count: (page) => page.items.filter(matches).length,
  })
  return (
    <>
      <Button variant="outline" size="sm" onClick={query.reload}>
        Refresh configuration coverage
      </Button>
      <QueryBoundary
        state={query.state}
        subject="configuration assignments"
        capability="operations.create"
        onRetry={query.reload}
        empty={{ when: () => false, view: null }}
      >
        {(page) => {
          const covered = page.items.filter(matches)
          return (
            <>
              {covered.length === 0 ? (
                <p>
                  {after === '' && page.next === undefined
                    ? 'No matching group configuration assignments.'
                    : 'No matching group configuration assignments on this page.'}
                </p>
              ) : (
                <ul>
                  {covered.map(({ id, label }) => (
                    <li key={id}>{label}</li>
                  ))}
                </ul>
              )}
              {after === '' ? null : (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setAfter('')}
                >
                  First configuration assignments
                </Button>
              )}
              {page.next === undefined ? null : (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setAfter(page.next ?? '')}
                >
                  Next configuration assignments
                </Button>
              )}
            </>
          )
        }}
      </QueryBoundary>
    </>
  )
}

type ListFocusTarget =
  | { readonly kind: 'refresh' }
  | { readonly kind: 'assignments'; readonly bundle: string }
  | { readonly kind: 'revise'; readonly bundle: string }
  | { readonly kind: 'new' }

const xmlInstructions =
  'Values are write-only. Paste an Apple XML plist or a dictionary starting with <dict>. Template variables stay as written.'

const configurationTargetViews: readonly {
  readonly id: AppConfigurationView
  readonly label: string
}[] = [
  { id: 'assignments', label: 'Assignments' },
  { id: 'deliveries', label: 'Delivery status' },
  { id: 'groups', label: 'Choose a group' },
  { id: 'enrolments', label: 'Choose a device' },
]

export function AppConfigurations({
  api,
  onClose,
}: {
  readonly api: AppsCatalogueAPI
  readonly onClose: () => void
}) {
  const [after, setAfter] = useState('')
  const [selected, setSelected] = useState<AppConfiguration | null>(null)
  const [draft, setDraft] = useState<{
    bundleIdentifier: string
    revision: number
  } | null>(null)
  const [plist, setPlist] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState<AppConfiguration | null>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const bundleInputRef = useRef<HTMLInputElement>(null)
  const xmlInputRef = useRef<HTMLTextAreaElement>(null)
  const pendingListFocus = useRef<ListFocusTarget | null>(null)
  const pendingSaveRefocus = useRef(false)
  const subView =
    selected !== null ? 'targets' : draft !== null ? 'form' : 'list'
  const previousSubView = useRef(subView)
  const previousAfter = useRef(after)
  const query = useConsoleQuery({
    key: `app-configurations:${after}`,
    load: () => api.readConfigurations(after),
    missing: 'The latest app configuration revisions',
    count: (page) => page.configurations.length,
  })
  const editable = query.state.status === 'ready' && !query.state.refreshing
  function focusListButton(target: ListFocusTarget) {
    const container = listRef.current
    if (!container) return
    const candidates: string[] = []
    if (target.kind === 'assignments' || target.kind === 'revise') {
      candidates.push(`${target.kind}:${target.bundle}`)
    }
    if (target.kind === 'new' || target.kind === 'revise') {
      candidates.push('new')
    }
    candidates.push('refresh')
    const wrappers = Array.from(
      container.querySelectorAll<HTMLElement>('[data-config-action]'),
    )
    for (const action of candidates) {
      const wrapper = wrappers.find(
        (element) => element.dataset.configAction === action,
      )
      const button = wrapper?.querySelector<HTMLButtonElement>(
        'button:not([disabled])',
      )
      if (button) {
        button.focus()
        return
      }
    }
  }
  useEffect(() => {
    const previous = previousSubView.current
    previousSubView.current = subView
    if (previous === subView) return
    if (subView === 'form') {
      if (draft?.revision === 0) bundleInputRef.current?.focus()
      else xmlInputRef.current?.focus()
      return
    }
    if (subView === 'list') {
      const target = pendingListFocus.current ?? { kind: 'refresh' }
      pendingListFocus.current = null
      focusListButton(target)
    }
  }, [subView, draft?.revision])
  useEffect(() => {
    if (previousAfter.current === after) return
    previousAfter.current = after
    if (subView === 'list') focusListButton({ kind: 'refresh' })
  }, [after, subView])
  useEffect(() => {
    if (subView !== 'form' || busy || !pendingSaveRefocus.current) return
    pendingSaveRefocus.current = false
    xmlInputRef.current?.focus()
  }, [busy, subView])
  function edit(row: typeof draft) {
    setDraft(row)
    setPlist('')
    setError(null)
    setSaved(null)
  }
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!draft || busy) return
    setBusy(true)
    pendingSaveRefocus.current = true
    setError(null)
    try {
      const result = await api.saveConfiguration(
        draft.bundleIdentifier.trim(),
        draft.revision,
        plist,
      )
      pendingSaveRefocus.current = false
      pendingListFocus.current = {
        kind: 'assignments',
        bundle: result.bundleIdentifier,
      }
      edit(null)
      setSaved(result)
      query.reload()
    } catch (failure) {
      const cause = toConsoleAPIError(failure)?.cause
      const status = cause?.kind === 'http-status' ? cause.status : null
      setError(
        status === 409
          ? 'This bundle already has a newer revision. Return to the list and review the latest revision before trying again.'
          : status === 400
            ? 'Check the bundle identifier and Apple XML dictionary, including its size.'
            : 'Could not confirm the save. Check the latest revision before retrying.',
      )
    } finally {
      setBusy(false)
    }
  }
  const xmlHint =
    draft && draft.revision !== 0
      ? `Replacing revision ${draft.revision}. Paste the complete replacement dictionary. Existing assignments will receive the new revision. ${xmlInstructions}`
      : xmlInstructions
  return (
    <CreateDrawer
      open
      title="App configurations"
      onClose={onClose}
      busy={busy}
      dirty={
        draft !== null &&
        (plist !== '' ||
          (draft.revision === 0 && draft.bundleIdentifier !== ''))
      }
    >
      {selected ? (
        <ConfigurationTargets
          key={selected.bundleIdentifier}
          api={api}
          bundle={selected.bundleIdentifier}
          onBack={() => {
            pendingListFocus.current = {
              kind: 'assignments',
              bundle: selected.bundleIdentifier,
            }
            setSelected(null)
          }}
        />
      ) : draft === null ? (
        <div ref={listRef}>
          <div className="ui-panel__actions apps-catalogue__config-views">
            <span data-config-action="refresh">
              <RefreshButton onClick={query.reload} />
            </span>
            <span data-config-action="new">
              <Button
                disabled={!editable}
                onClick={() => edit({ bundleIdentifier: '', revision: 0 })}
              >
                New configuration
              </Button>
            </span>
          </div>
          {saved && (
            <p role="status">
              Saved revision {saved.revision} for {saved.bundleIdentifier}.
            </p>
          )}
          <QueryBoundary
            state={query.state}
            subject="App configurations"
            capability="operations.create"
            onRetry={() => {
              focusListButton({ kind: 'refresh' })
              query.reload()
            }}
            empty={{ when: () => false, view: null }}
          >
            {(page) => (
              <>
                <Table
                  caption="Latest saved revisions"
                  rows={page.configurations}
                  rowKey={(row) => row.bundleIdentifier}
                  empty="No saved configurations."
                  columns={[
                    {
                      key: 'bundleIdentifier',
                      header: 'Bundle identifier',
                      primary: true,
                      render: (row) => (
                        <span
                          data-config-action={`assignments:${row.bundleIdentifier}`}
                        >
                          <Button
                            variant="secondary"
                            onClick={() => {
                              pendingListFocus.current = {
                                kind: 'assignments',
                                bundle: row.bundleIdentifier,
                              }
                              setSelected(row)
                            }}
                          >
                            Assignments for {row.bundleIdentifier}
                          </Button>
                        </span>
                      ),
                    },
                    {
                      key: 'revision',
                      header: 'Revision',
                      render: (row) => (
                        <>
                          {row.revision}{' '}
                          <span
                            data-config-action={`revise:${row.bundleIdentifier}`}
                          >
                            <Button
                              variant="secondary"
                              disabled={!editable}
                              onClick={() => edit(row)}
                            >
                              Revise {row.bundleIdentifier}
                            </Button>
                          </span>
                        </>
                      ),
                    },
                    {
                      key: 'createdAt',
                      header: 'Saved',
                      render: (row) => (
                        <Timestamp
                          value={{ kind: 'rfc3339', value: row.createdAt }}
                        />
                      ),
                    },
                  ]}
                />
                {page.next && (
                  <Button
                    variant="secondary"
                    onClick={() => setAfter(page.next ?? '')}
                  >
                    Next page
                  </Button>
                )}
              </>
            )}
          </QueryBoundary>
          {after !== '' && (
            <Button variant="secondary" onClick={() => setAfter('')}>
              First page
            </Button>
          )}
        </div>
      ) : (
        <form autoComplete="off" onSubmit={(event) => void save(event)}>
          <Field id="app-config-bundle" label="Bundle identifier">
            <input
              ref={bundleInputRef}
              required
              readOnly={draft.revision !== 0}
              disabled={busy}
              value={draft.bundleIdentifier}
              onChange={(event) =>
                setDraft({ ...draft, bundleIdentifier: event.target.value })
              }
            />
          </Field>
          <Field id="app-config-xml" label="Configuration XML" hint={xmlHint}>
            <textarea
              ref={xmlInputRef}
              rows={12}
              autoComplete="off"
              spellCheck={false}
              required
              disabled={busy}
              value={plist}
              onChange={(event) => setPlist(event.target.value)}
            />
          </Field>
          {error && <p role="alert">{error}</p>}
          <Button
            type="submit"
            disabled={busy || !draft.bundleIdentifier.trim() || !plist.trim()}
          >
            Save revision
          </Button>
          <Button
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={() => {
              pendingListFocus.current =
                draft.revision !== 0
                  ? { kind: 'revise', bundle: draft.bundleIdentifier }
                  : { kind: 'new' }
              edit(null)
              query.reload()
            }}
          >
            Back to list
          </Button>
        </form>
      )}
    </CreateDrawer>
  )
}

function ConfigurationTargets({
  api,
  bundle,
  onBack,
}: {
  readonly api: AppsCatalogueAPI
  readonly bundle: string
  readonly onBack: () => void
}) {
  const [view, setView] = useState<AppConfigurationView>('assignments')
  const [after, setAfter] = useState('')
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const headingRef = useRef<HTMLHeadingElement>(null)
  const assignmentsRef = useRef<HTMLSpanElement>(null)
  const pendingAssignFocus = useRef<'assignments' | 'heading' | null>(null)
  const paginated = useRef(false)
  useEffect(() => {
    headingRef.current?.focus()
  }, [])
  useEffect(() => {
    if (!paginated.current) return
    paginated.current = false
    headingRef.current?.focus()
  }, [after])
  useEffect(() => {
    if (busy || pendingAssignFocus.current === null) return
    const target = pendingAssignFocus.current
    pendingAssignFocus.current = null
    if (target === 'assignments') {
      const button = assignmentsRef.current?.querySelector<HTMLButtonElement>(
        'button:not([disabled])',
      )
      if (button) {
        button.focus()
        return
      }
    }
    headingRef.current?.focus()
  }, [busy, view])
  const query = useConsoleQuery({
    key: `app-configuration:${bundle}:${view}:${after}`,
    load: () => api.readConfigurationTargets(bundle, view, after),
    missing: 'The latest app configuration targets',
    count: (page) => page.items.length,
  })
  const ready = query.state.status === 'ready' && !query.state.refreshing
  const picker = view === 'groups' || view === 'enrolments'
  function change(next: AppConfigurationView) {
    setView(next)
    setAfter('')
    setNotice(null)
    setError(null)
  }
  async function assign(
    kind: AppConfigurationTargetKind,
    id: string,
    assigned: boolean,
  ) {
    if (!ready || busy) return
    setBusy(true)
    headingRef.current?.focus()
    setError(null)
    setNotice(null)
    try {
      await api.assignConfiguration(bundle, kind, id, assigned)
      change('assignments')
      pendingAssignFocus.current = 'assignments'
      setNotice(
        assigned
          ? 'Assignment saved. See delivery status for device results.'
          : 'Assignment removed. Devices still covered by another assignment keep their configuration.',
      )
    } catch (failure) {
      pendingAssignFocus.current = 'heading'
      const cause = toConsoleAPIError(failure)?.cause
      setError(
        cause?.kind === 'http-status' && cause.status === 409 && cause.detail
          ? cause.detail
          : 'Could not confirm the assignment change. Refresh before retrying.',
      )
    } finally {
      query.reload()
      setBusy(false)
    }
  }
  const detailColumns: TableColumn<AppConfigurationTarget>[] =
    view === 'deliveries'
      ? [
          {
            key: 'deliveryChannel',
            header: 'Channel',
            render: (row) =>
              row.deliveryChannel === null
                ? 'Not available'
                : appConfigurationChannelLabels[row.deliveryChannel],
          },
          {
            key: 'desiredRevision',
            header: 'Desired revision',
            render: (row) => row.desiredRevision ?? 'None',
          },
          {
            key: 'acknowledgedRevision',
            header: 'Acknowledged revision',
            render: (row) =>
              row.deliveryChannel === 'declarative'
                ? 'Not applicable'
                : (row.acknowledgedRevision ?? 'None'),
          },
          {
            key: 'state',
            header: 'State',
            render: (row) => appConfigurationStateLabels[row.state],
          },
        ]
      : [
          {
            key: 'targetId',
            header: 'Action',
            render: (row) => (
              <Button
                variant="secondary"
                disabled={!ready || busy}
                onClick={() =>
                  void assign(row.targetKind, row.targetId, picker)
                }
              >
                {picker ? 'Assign' : 'Unassign'} {row.label}
              </Button>
            ),
          },
        ]
  return (
    <>
      <h3
        ref={headingRef}
        tabIndex={-1}
        className="apps-catalogue__config-heading"
      >
        {bundle}
      </h3>
      <div className="ui-panel__actions apps-catalogue__config-views">
        <Button variant="secondary" disabled={busy} onClick={onBack}>
          Back to configurations
        </Button>
        <div
          role="group"
          aria-label="Configuration target views"
          className="apps-catalogue__config-views"
        >
          {configurationTargetViews.map((option) => {
            const button = (
              <Button
                key={option.id}
                variant="secondary"
                disabled={busy}
                aria-current={view === option.id ? 'true' : undefined}
                onClick={() => {
                  if (view !== option.id) change(option.id)
                }}
              >
                {option.label}
              </Button>
            )
            return option.id === 'assignments' ? (
              <span key={option.id} ref={assignmentsRef}>
                {button}
              </span>
            ) : (
              button
            )
          })}
        </div>
        <RefreshButton onClick={query.reload} />
      </div>
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
      {view === 'deliveries' && (
        <p>
          Publication does not confirm that the app is installed or that the
          configuration is applied.
        </p>
      )}
      <QueryBoundary
        state={query.state}
        subject="App configuration targets"
        capability="operations.create"
        onRetry={() => {
          headingRef.current?.focus()
          query.reload()
        }}
        empty={{ when: () => false, view: null }}
      >
        {(page) => (
          <>
            <Table
              caption={
                picker
                  ? 'Available targets'
                  : view === 'assignments'
                    ? 'Assigned targets'
                    : 'Configuration delivery status'
              }
              rows={page.items}
              rowKey={(row) => row.id}
              empty={
                picker
                  ? 'No targets available.'
                  : view === 'assignments'
                    ? 'No assignments.'
                    : 'No device delivery recorded yet.'
              }
              columns={[
                {
                  key: 'label',
                  header: 'Target',
                  primary: true,
                  render: (row) => row.label,
                },
                {
                  key: 'targetKind',
                  header: 'Type',
                  render: (row) =>
                    row.targetKind === 'group' ? 'Group' : 'Device',
                },
                ...detailColumns,
              ]}
            />
            {page.next && (
              <Button
                variant="secondary"
                disabled={!ready || busy}
                onClick={() => {
                  paginated.current = true
                  setAfter(page.next ?? '')
                }}
              >
                Next page
              </Button>
            )}
          </>
        )}
      </QueryBoundary>
      {after !== '' && (
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => {
            paginated.current = true
            setAfter('')
          }}
        >
          First page
        </Button>
      )}
    </>
  )
}
