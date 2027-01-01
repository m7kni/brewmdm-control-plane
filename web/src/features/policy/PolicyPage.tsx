import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import {
  Alert,
  AlertAction,
  AlertDescription,
  AlertTitle,
  Input,
  NativeSelect,
  NativeSelectOption,
  Textarea,
} from '@m7kni/ui'
import {
  createOwnerApiClient,
  OwnerApiError,
  type OwnerApiClient,
  type PolicyActivationRequest,
  type PolicyDocument,
  type PolicySection,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  EmptyState,
  ErrorState,
  FactList,
  Field,
  Icon,
  IdentifierCopy,
  PageHeader,
  PartialFailureState,
  Panel,
  RefreshButton,
  Table,
  Timestamp,
  type TableSort,
} from '../../components'
import { FilterBar } from '../../components/filter-bar'
import {
  createCatalogueRequestsApiClient,
  type CatalogueEntry,
  type CataloguePackageKind,
  type CatalogueRequestsApiClient,
} from '../requests/requests-api'
import {
  createPolicyHistoryApiClient,
  policyRevisionFiltersFromSearchParams,
  policyRevisionFiltersToSearchParams,
  type PolicyChanges,
  type PolicyHistoryApiClient,
  type PolicyRevision,
  type PolicyRevisionListQuery,
  type PolicyRevisionSort,
} from './policy-api'
import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import {
  canonicalPolicyValues,
  firstInvalidPolicyField,
  invalidPolicyValues,
  policyActivationMode,
  policyChangesEmpty,
  policyDraftChangeCount,
  policyDraftChanges,
  policyFieldMarker,
  policyValuesFromText,
  unknownPolicyValues,
  type PolicyActivationMode,
} from './policy-presentation'
import { PolicyProposalView } from './PolicyProposalView'
import {
  UnsavedQuery,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import './policy.css'

type LoadState = 'loading' | 'ready' | 'partial' | 'failed' | 'denied'
type ActivationState = 'idle' | 'loading' | 'ready' | 'failed'

const defaultPolicyApi = createOwnerApiClient()
const defaultHistoryApi = createPolicyHistoryApiClient()
const defaultCatalogueApi = createCatalogueRequestsApiClient()

export interface PolicyPageProps {
  readonly api?: Pick<OwnerApiClient, 'getPolicy' | 'activatePolicy'>
  readonly historyApi?: PolicyHistoryApiClient
  readonly catalogueApi?: Pick<CatalogueRequestsApiClient, 'listCatalogue'>
  readonly proposalApi?: Pick<
    CatalogueRequestsApiClient,
    'getPolicyProposal' | 'rebaseRequest'
  >
}

// Any query change opens a proposal or reloads the policy, remounting the editor.
const allParameters = (query: URLSearchParams) => query.toString()

export function PolicyPage(props: PolicyPageProps) {
  const [parameters] = useSearchParams()
  const proposal = parameters.get('proposal')
  if (proposal !== null) {
    return (
      <PolicyProposalView
        proposalId={proposal}
        requestView={parameters.get('requestView') ?? ''}
        api={props.proposalApi ?? defaultCatalogueApi}
      />
    )
  }
  return <PolicyWorkbench {...props} />
}

function PolicyWorkbench({
  api = defaultPolicyApi,
  historyApi = defaultHistoryApi,
  catalogueApi = defaultCatalogueApi,
}: PolicyPageProps) {
  const { role, administrativeAuthority, hasCapability } = useCapabilities()
  const [policy, setPolicy] = useState<PolicyDocument | null>(null)
  const [history, setHistory] = useState<readonly PolicyRevision[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [historyAvailable, setHistoryAvailable] = useState(false)
  const [parameters, setParameters] = useSearchParams()
  const { search: historySearch } = useLocation()
  const queryKey = parameters.toString()
  const historyQuery = useMemo(
    () => policyRevisionFiltersFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const [historyFilterDraft, setHistoryFilterDraft] = useState(historyQuery)
  useEffect(() => {
    setHistoryFilterDraft(historyQuery)
  }, [historyQuery])
  const [loadState, setLoadState] = useState<LoadState>(() =>
    hasCapability('policy.read') ? 'loading' : 'denied',
  )
  const [historyLoading, setHistoryLoading] = useState(false)
  const [historyMoreFailure, setHistoryMoreFailure] =
    useState<ConsoleAPIError | null>(null)
  const [loadFailure, setLoadFailure] = useState<ConsoleAPIError | null>(null)
  const [policyFailure, setPolicyFailure] = useState<ConsoleAPIError | null>(
    null,
  )
  const [historyFailure, setHistoryFailure] = useState<ConsoleAPIError | null>(
    null,
  )
  const [activationState, setActivationState] =
    useState<ActivationState>('idle')
  const loadRequestGuard = useRef(createPolicyHistoryRequestGuard())
  const historyRequestGuard = useRef(createPolicyHistoryRequestGuard())

  async function load(preserveCurrent = false): Promise<boolean> {
    if (!hasCapability('policy.read')) {
      setLoadState('denied')
      return false
    }
    const loadRequest = loadRequestGuard.current.begin()
    const historyRequest = historyRequestGuard.current.begin()
    const retainExisting =
      preserveCurrent && (policy !== null || historyAvailable)
    if (!retainExisting) setLoadState('loading')
    setLoadFailure(null)
    setPolicyFailure(null)
    setHistoryFailure(null)
    setHistoryMoreFailure(null)
    setHistoryLoading(false)
    if (!retainExisting) {
      setPolicy(null)
      setHistory([])
      setNextCursor(null)
      setHistoryAvailable(false)
    }
    setActivationState('idle')
    try {
      const [current, revisions] = await Promise.allSettled([
        api.getPolicy(),
        historyApi.listRevisions(historyQuery),
      ])
      if (
        !loadRequestGuard.current.isCurrent(loadRequest) ||
        !historyRequestGuard.current.isCurrent(historyRequest)
      )
        return false
      const failures = [current, revisions].flatMap((result) =>
        result.status === 'rejected' ? [result.reason] : [],
      )
      if (failures.some(isForbidden)) {
        setLoadFailure(policyFailureOf(failures.find(isForbidden)))
        setLoadState('denied')
        return false
      }
      setPolicyFailure(
        current.status === 'rejected' ? policyFailureOf(current.reason) : null,
      )
      setHistoryFailure(
        revisions.status === 'rejected'
          ? policyFailureOf(revisions.reason)
          : null,
      )
      if (current.status === 'fulfilled') setPolicy(current.value.policy)
      if (revisions.status === 'fulfilled') {
        setHistory(revisions.value.items)
        setNextCursor(revisions.value.nextCursor)
        setHistoryAvailable(true)
      }
      if (failures.length === 2) {
        setLoadFailure(policyFailureOf(failures[0]))
        setLoadState(retainExisting ? 'partial' : 'failed')
      } else if (failures.length > 0) {
        setLoadFailure(policyFailureOf(failures[0]))
        setLoadState('partial')
      } else {
        setLoadState('ready')
      }
      return failures.length === 0
    } catch (error) {
      if (!loadRequestGuard.current.isCurrent(loadRequest)) return false
      setLoadFailure(policyFailureOf(error))
      setLoadState(
        isForbidden(error) ? 'denied' : retainExisting ? 'partial' : 'failed',
      )
      return false
    }
  }

  const loadRef = useRef(load)
  loadRef.current = load

  useEffect(() => {
    void load()
    return () => {
      loadRequestGuard.current.begin()
      historyRequestGuard.current.begin()
    }
  }, [api, historyApi, historyQuery])

  async function loadMore() {
    if (nextCursor === null) return
    const request = historyRequestGuard.current.begin()
    setHistoryLoading(true)
    try {
      const revisions = await historyApi.listRevisions({
        ...historyQuery,
        cursor: nextCursor,
      })
      if (!historyRequestGuard.current.isCurrent(request)) return
      setHistory((current) => [...current, ...revisions.items])
      setNextCursor(revisions.nextCursor)
      setHistoryMoreFailure(null)
    } catch (error) {
      if (!historyRequestGuard.current.isCurrent(request)) return
      if (isForbidden(error)) setLoadState('denied')
      else setHistoryMoreFailure(policyFailureOf(error))
    } finally {
      if (historyRequestGuard.current.isCurrent(request))
        setHistoryLoading(false)
    }
  }

  function applyHistoryFilters(next: PolicyRevisionListQuery) {
    setHistoryFilterDraft(next)
    setParameters(
      policyRevisionFiltersToSearchParams({
        ...next,
        cursor: undefined,
      }),
    )
  }

  async function activate(request: PolicyActivationRequest) {
    setActivationState('loading')
    try {
      await api.activatePolicy(request)
      const reloaded = await reloadCurrentPolicyQuery(loadRef.current)
      setActivationState(reloaded ? 'ready' : 'failed')
    } catch {
      setActivationState('failed')
    }
  }

  const header = (
    <PageHeader
      eyebrow="Admission"
      title="Homebrew admission"
      description="What the fleet is allowed to install."
      about={
        <p>
          Activating a revision changes what a future operation may admit; it
          does not change a device on its own.
        </p>
      }
      actions={<RefreshButton onClick={() => void load(true)} />}
    />
  )
  if (loadState === 'denied') {
    return (
      <ErrorState
        title="Policy access denied"
        message={
          loadFailure === null
            ? 'This session is not permitted to read policy.'
            : ''
        }
        failure={loadFailure ?? undefined}
        capability="policy.read"
      />
    )
  }
  if (loadState === 'loading')
    return (
      <div className="console-page">
        {header}
        <DataLoadingState label="Loading policy" />
      </div>
    )
  if (loadState === 'failed') {
    return (
      <div className="console-page">
        {header}
        <DataErrorState
          subject="policy"
          failure={loadFailure ?? ConsoleAPIError.invalidResponse()}
          capability="policy.read"
          unchanged="Nothing on the server was changed."
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      </div>
    )
  }

  const activationMode = policyActivationMode(
    role,
    hasCapability('policy.activate', 'fleet'),
    administrativeAuthority,
  )
  const hasHistoryFilters =
    historyQuery.search !== undefined ||
    historyQuery.formulaeAdmission !== undefined ||
    historyQuery.casksAdmission !== undefined
  const body = (
    <>
      <Panel>
        <header className="ui-panel__header">
          <h2 className="ui-panel__title">Policy revisions</h2>
          {policy === null ? null : (
            <Button href="#fleet-baseline" variant="secondary" size="sm">
              View current fleet baseline
            </Button>
          )}
        </header>
        {historyAvailable ? (
          <div className="policy-history">
            <FilterBar
              label="Policy revision filters"
              activeFilters={[
                ...(historyQuery.search === undefined
                  ? []
                  : [
                      {
                        key: 'search',
                        label: `Search: ${historyQuery.search}`,
                        onRemove: () =>
                          applyHistoryFilters({
                            ...historyQuery,
                            search: undefined,
                          }),
                      },
                    ]),
                ...(historyQuery.formulaeAdmission === undefined
                  ? []
                  : [
                      {
                        key: 'formulae',
                        label: `Formulae: ${historyQuery.formulaeAdmission}`,
                        onRemove: () =>
                          applyHistoryFilters({
                            ...historyQuery,
                            formulaeAdmission: undefined,
                          }),
                      },
                    ]),
                ...(historyQuery.casksAdmission === undefined
                  ? []
                  : [
                      {
                        key: 'casks',
                        label: `Casks: ${historyQuery.casksAdmission}`,
                        onRemove: () =>
                          applyHistoryFilters({
                            ...historyQuery,
                            casksAdmission: undefined,
                          }),
                      },
                    ]),
              ]}
              onClear={() =>
                applyHistoryFilters({
                  sort: historyQuery.sort,
                  direction: historyQuery.direction,
                })
              }
            >
              <Field id="policy-history-search" label="Search revisions">
                <input
                  value={historyFilterDraft.search ?? ''}
                  onChange={(event) =>
                    setHistoryFilterDraft({
                      ...historyFilterDraft,
                      search: event.target.value || undefined,
                    })
                  }
                  placeholder="Revision or package"
                />
              </Field>
              <Field
                id="policy-history-formulae-admission"
                label="Formulae admission"
              >
                <NativeSelect
                  value={historyFilterDraft.formulaeAdmission ?? ''}
                  onChange={(event) =>
                    applyHistoryFilters({
                      ...historyQuery,
                      formulaeAdmission:
                        event.target.value === ''
                          ? undefined
                          : (event.target.value as 'open' | 'allowlist'),
                    })
                  }
                >
                  <option value="">All</option>
                  <option value="open">Open</option>
                  <option value="allowlist">Allowlist</option>
                </NativeSelect>
              </Field>
              <Field
                id="policy-history-casks-admission"
                label="Casks admission"
              >
                <NativeSelect
                  value={historyFilterDraft.casksAdmission ?? ''}
                  onChange={(event) =>
                    applyHistoryFilters({
                      ...historyQuery,
                      casksAdmission:
                        event.target.value === ''
                          ? undefined
                          : (event.target.value as 'open' | 'allowlist'),
                    })
                  }
                >
                  <option value="">All</option>
                  <option value="open">Open</option>
                  <option value="allowlist">Allowlist</option>
                </NativeSelect>
              </Field>
              <Button
                type="button"
                variant="secondary"
                onClick={() => applyHistoryFilters(historyFilterDraft)}
              >
                Apply filters
              </Button>
            </FilterBar>
            {history.length === 0 ? (
              <EmptyState
                title={
                  hasHistoryFilters
                    ? 'No matching policy revisions'
                    : 'No policy revisions yet'
                }
                description={
                  hasHistoryFilters
                    ? 'Change or clear the filters to see more revisions.'
                    : 'The history did not return any revisions.'
                }
              />
            ) : (
              <PolicyHistoryTable
                items={history}
                query={historyQuery}
                historySearch={historySearch}
                onSortChange={(sort) =>
                  setParameters(
                    policyRevisionFiltersToSearchParams({
                      ...historyQuery,
                      sort: sort.key,
                      direction:
                        sort.direction === 'ascending' ? 'asc' : 'desc',
                    }),
                  )
                }
              />
            )}
            {nextCursor === null ? null : (
              <div className="policy-history__load-more">
                <Button
                  variant="secondary"
                  onClick={() => void loadMore()}
                  disabled={historyLoading}
                >
                  {historyLoading
                    ? 'Loading revisions…'
                    : 'Load more revisions'}
                </Button>
              </div>
            )}
            {historyMoreFailure === null ? null : (
              <DataErrorState
                subject="more policy revisions"
                failure={historyMoreFailure}
                capability="policy.read"
                unchanged="The loaded revisions remain available; retry when ready."
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void loadMore()}
                  >
                    Try again
                  </Button>
                }
              />
            )}
          </div>
        ) : (
          <PolicyUnavailable
            subject="policy history"
            failure={historyFailure}
            onRetry={() => void load(true)}
          />
        )}
      </Panel>

      {policy === null ? (
        <PolicyUnavailable
          subject="current policy"
          failure={policyFailure}
          onRetry={() => void load(true)}
        />
      ) : (
        <Panel>
          <FleetBaselineHeading policy={policy} />
          <FactList
            label="Fleet baseline"
            items={[
              {
                label: 'Fleet baseline',
                value: <PolicyStatusBadge policy={policy} />,
              },
              {
                label: 'Activated',
                value:
                  policy.activatedAt === null ? (
                    'Not activated'
                  ) : (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: policy.activatedAt }}
                    />
                  ),
              },
              {
                label: 'Activated by',
                value:
                  policy.activatedByOwnerUserId === null ? (
                    'Not recorded'
                  ) : (
                    <IdentifierCopy
                      value={policy.activatedByOwnerUserId}
                      label="activating user ID"
                    />
                  ),
              },
            ]}
          />
          {activationMode === 'read-only' ? (
            <PolicyReadOnly policy={policy} />
          ) : (
            <UnsavedQuery value={allParameters}>
              <PolicyEditor
                key={policy.revision}
                policy={policy}
                mode={activationMode}
                activationState={activationState}
                catalogueApi={catalogueApi}
                onActivate={activate}
              />
            </UnsavedQuery>
          )}
        </Panel>
      )}
    </>
  )
  return (
    <DetailPage
      eyebrow="Admission"
      title="Homebrew admission"
      description="What the fleet is allowed to install."
      about={
        <>
          <p>
            Historical revisions may have been activated for specific devices or
            groups. The list does not identify the current fleet baseline.
          </p>
          <p>
            Activating a revision changes what a future operation may admit; it
            does not change a device on its own.
          </p>
        </>
      }
      actions={<RefreshButton onClick={() => void load(true)} />}
    >
      {/* The notice stays beside the body: wrapping the body
          would change its ancestors on a failed refresh and remount the
          editor, discarding an unsaved draft. */}
      {loadState === 'partial' &&
      loadFailure !== null &&
      ((policyFailure !== null && policy !== null) ||
        (historyFailure !== null && historyAvailable)) ? (
        <PartialFailureState
          missing="Some policy information"
          failure={loadFailure}
          capability="policy.read"
          retainedCount={(policy === null ? 0 : 1) + history.length}
          action={
            <Button variant="outline" size="sm" onClick={() => void load(true)}>
              Try again
            </Button>
          }
        >
          {null}
        </PartialFailureState>
      ) : null}
      {body}
    </DetailPage>
  )
}

function PolicyUnavailable({
  subject,
  failure,
  onRetry,
}: {
  readonly subject: string
  readonly failure: ConsoleAPIError | null
  readonly onRetry: () => void
}) {
  return (
    <DataErrorState
      subject={subject}
      failure={failure ?? ConsoleAPIError.invalidResponse()}
      capability="policy.read"
      unchanged="The available policy information remains visible; retry when ready."
      action={
        <Button variant="outline" size="sm" onClick={onRetry}>
          Try again
        </Button>
      }
    />
  )
}

export function createPolicyHistoryRequestGuard() {
  let current = 0
  return {
    begin: () => ++current,
    isCurrent: (request: number) => request === current,
  }
}

export async function reloadCurrentPolicyQuery(
  load: (preserveCurrent?: boolean) => Promise<boolean>,
): Promise<boolean> {
  return load(true)
}

interface PolicyEditorProps {
  readonly policy: PolicyDocument
  readonly mode: Exclude<PolicyActivationMode, 'read-only'>
  readonly activationState: ActivationState
  readonly catalogueApi?: Pick<CatalogueRequestsApiClient, 'listCatalogue'>
  readonly onActivate: (request: PolicyActivationRequest) => Promise<void>
}

export function PolicyEditor({
  policy,
  mode,
  activationState,
  catalogueApi = defaultCatalogueApi,
  onActivate,
}: PolicyEditorProps) {
  const [draft, setDraft] = useState(policy)
  const [pendingActivation, setPendingActivation] =
    useState<PolicyDocument | null>(null)
  const [knownCatalogue, setKnownCatalogue] = useState<
    readonly CatalogueEntry[] | null
  >(null)
  const [catalogueUnavailable, setCatalogueUnavailable] = useState(false)
  const invalidIdentities = policyDraftInvalidIdentities(draft)
  const changeCount = policyDraftChangeCount(policy, draft)
  useUnsavedChanges(mode === 'editable' && changeCount > 0)
  const firstInvalidField = firstInvalidPolicyField(draft)
  const editorDisabled = mode !== 'editable' || activationState === 'loading'
  const activationDisabled = editorDisabled || invalidIdentities.length > 0

  useEffect(() => {
    let active = true
    void (async () => {
      await Promise.resolve()
      if (!active) return
      setKnownCatalogue(null)
      setCatalogueUnavailable(false)
      try {
        const entries = await loadPolicyCatalogue(catalogueApi)
        if (active) setKnownCatalogue(entries)
      } catch {
        if (active) setCatalogueUnavailable(true)
      }
    })()
    return () => {
      active = false
    }
  }, [catalogueApi])

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (mode !== 'editable') return
    setPendingActivation(draft)
  }

  return (
    <form className="policy-editor" onSubmit={submit}>
      {policy.activatedAt === null ? (
        <p className="policy-editor__notice">
          No fleet baseline activated. The server will validate and assign a
          revision when these changes are activated.
        </p>
      ) : null}
      {changeCount === 0 || mode !== 'editable' ? null : (
        <PolicyUnsavedStrip
          changeCount={changeCount}
          baseline={policyBaselineLabel(policy)}
          invalid={invalidIdentities.length > 0}
          firstInvalidField={firstInvalidField}
          disabled={editorDisabled}
          onDiscard={() => setDraft(policy)}
        />
      )}
      <PolicySectionEditor
        label="Formulae"
        section={draft.formulae}
        baseline={policy.formulae}
        kind="formula"
        suggestions={knownCatalogue ?? []}
        disabled={editorDisabled}
        onChange={(formulae) => setDraft({ ...draft, formulae })}
      />
      <PolicySectionEditor
        label="Casks"
        section={draft.casks}
        baseline={policy.casks}
        kind="cask"
        suggestions={knownCatalogue ?? []}
        disabled={editorDisabled}
        onChange={(casks) => setDraft({ ...draft, casks })}
      />
      <fieldset className="policy-editor__section" disabled={editorDisabled}>
        <legend>Administrator contact</legend>
        <Field
          id="administrator-contact-email"
          label="Email"
          hint="Leave blank to clear the administrator contact. The server validates the address."
        >
          <Input
            className="policy-editor__input"
            type="email"
            value={draft.administratorContact?.email ?? ''}
            onChange={(event) =>
              setDraft({
                ...draft,
                administratorContact: { email: event.target.value },
              })
            }
          />
        </Field>
        {(policy.administratorContact?.email ?? '') !==
        (draft.administratorContact?.email ?? '') ? (
          <FieldMarker>
            changed from {policy.administratorContact?.email || 'no contact'}
          </FieldMarker>
        ) : null}
      </fieldset>
      <PolicyDraftPreview
        active={policy}
        draft={draft}
        knownCatalogue={knownCatalogue}
        catalogueUnavailable={catalogueUnavailable}
      />
      <div className="policy-editor__activation">
        <Button variant="primary" type="submit" disabled={activationDisabled}>
          {activationState === 'loading'
            ? 'Activating policy…'
            : 'Activate policy'}
        </Button>
        {mode === 'owner-approval-required' ? (
          <p className="policy-editor__notice">
            Owner or Admin approval required
          </p>
        ) : null}
        {activationState === 'ready' ? (
          <p className="policy-editor__status" role="status">
            Policy activation recorded.
          </p>
        ) : null}
        {activationState === 'failed' ? (
          <p
            className="policy-editor__status policy-editor__status--failure"
            role="alert"
          >
            Policy activation could not be completed.
          </p>
        ) : null}
      </div>
      <PolicyActivationConfirmation
        open={pendingActivation !== null}
        policy={policy}
        draft={pendingActivation ?? draft}
        busy={activationState === 'loading'}
        onCancel={() => setPendingActivation(null)}
        onConfirm={() => {
          if (pendingActivation === null) return
          const request = policyActivationRequest(pendingActivation)
          setPendingActivation(null)
          void onActivate(request)
        }}
      />
    </form>
  )
}

function policyBaselineLabel(policy: PolicyDocument): string {
  return policy.revision === 0
    ? 'the open default'
    : `fleet baseline revision ${policy.revision}`
}

export function PolicyActivationConfirmation({
  open,
  policy,
  draft,
  busy = false,
  onCancel,
  onConfirm,
}: {
  readonly open: boolean
  readonly policy: PolicyDocument
  readonly draft: PolicyDocument
  readonly busy?: boolean
  readonly onCancel: () => void
  readonly onConfirm: () => void
}) {
  return (
    <ConfirmWithBlastRadius
      open={open}
      title="Confirm policy activation"
      actionLabel="Activate policy"
      object={{
        kind: 'Admission policy',
        name: `Draft from ${policyBaselineLabel(policy)}`,
      }}
      blastRadius="all devices at their next package-admission decision"
      impact={{
        kind: 'fleet-change',
        description:
          'This changes future admission decisions only; activating the policy does not start an install, upgrade, or removal.',
      }}
      busy={busy}
      onCancel={onCancel}
      onConfirm={onConfirm}
    >
      <p>
        Review the draft before activating it against{' '}
        {policyBaselineLabel(policy)}.
      </p>
      <PolicyChangesView
        changes={policyDraftChanges(policy, draft)}
        emptyMessage={`No policy values differ from ${policyBaselineLabel(policy)}.`}
      />
    </ConfirmWithBlastRadius>
  )
}

export function policyActivationRequest(
  draft: PolicyDocument,
): PolicyActivationRequest {
  const email = draft.administratorContact?.email ?? ''
  return {
    expectedRevision: draft.revision,
    formulae: draft.formulae,
    casks: draft.casks,
    administratorContact: email === '' ? null : { email },
  }
}

function PolicyDraftPreview({
  active,
  draft,
  knownCatalogue,
  catalogueUnavailable,
}: {
  readonly active: PolicyDocument
  readonly draft: Pick<PolicyDocument, 'formulae' | 'casks'>
  readonly knownCatalogue: readonly CatalogueEntry[] | null
  readonly catalogueUnavailable: boolean
}) {
  const changes = policyDraftChanges(active, draft)
  const formulaeKnown = new Set(
    (knownCatalogue ?? [])
      .filter((entry) => entry.kind === 'formula')
      .map((entry) => entry.identity),
  )
  const casksKnown = new Set(
    (knownCatalogue ?? [])
      .filter((entry) => entry.kind === 'cask')
      .map((entry) => entry.identity),
  )
  const unknown = canonicalPolicyValues([
    ...unknownPolicyValues(
      [
        ...draft.formulae.allowed,
        ...draft.formulae.required,
        ...draft.formulae.prohibited,
      ],
      formulaeKnown,
    ),
    ...unknownPolicyValues(
      [
        ...draft.casks.allowed,
        ...draft.casks.required,
        ...draft.casks.prohibited,
      ],
      casksKnown,
    ),
  ])
  return (
    <section
      className="policy-draft-preview"
      aria-live="polite"
      aria-label="Draft activation effect"
    >
      <h3 className="policy-draft-preview__title">Draft activation effect</h3>
      <p className="policy-draft-preview__notice">
        This compares the entered draft with {policyBaselineLabel(active)}. The
        server will canonicalise, validate, authorise, and apply only an
        accepted activation request.
      </p>
      <PolicyChangesView
        changes={changes}
        emptyMessage={`No policy values differ from ${policyBaselineLabel(active)}.`}
      />
      {knownCatalogue !== null && unknown.length > 0 ? (
        <div role="status">
          <strong>Not observed in the catalogue:</strong> {unknown.join(', ')}.
          Unknown identities are allowed because the fleet may not have observed
          them yet.
        </div>
      ) : null}
      {catalogueUnavailable ? (
        <p className="policy-draft-preview__notice" role="status">
          Catalogue comparison is unavailable. Syntax is still checked here; the
          server remains the activation authority.
        </p>
      ) : null}
    </section>
  )
}

function PolicySectionEditor({
  label,
  section,
  baseline,
  kind,
  suggestions,
  disabled,
  onChange,
}: {
  readonly label: string
  readonly section: PolicySection
  readonly baseline: PolicySection
  readonly kind: CataloguePackageKind
  readonly suggestions: readonly CatalogueEntry[]
  readonly disabled: boolean
  readonly onChange: (section: PolicySection) => void
}) {
  const identifier = label.toLowerCase()
  return (
    <fieldset className="policy-editor__section" disabled={disabled}>
      <legend>{label}</legend>
      <div className="policy-editor__fields">
        <Field id={`${identifier}-admission`} label="Admission">
          <NativeSelect
            selectClassName="policy-editor__select"
            value={section.admission}
            onChange={(event) =>
              onChange({
                ...section,
                admission: event.target.value as PolicySection['admission'],
              })
            }
          >
            <NativeSelectOption value="open">Open</NativeSelectOption>
            <NativeSelectOption value="allowlist">Allowlist</NativeSelectOption>
          </NativeSelect>
        </Field>
        {section.admission === baseline.admission ? null : (
          <FieldMarker>changed from {baseline.admission}</FieldMarker>
        )}
        <PolicyListInput
          id={`${identifier}-allowed`}
          label="Allowed"
          values={section.allowed}
          baseline={baseline.allowed}
          suggestions={suggestions.filter((entry) => entry.kind === kind)}
          onChange={(allowed) => onChange({ ...section, allowed })}
        />
        <PolicyListInput
          id={`${identifier}-required`}
          label="Required"
          values={section.required}
          baseline={baseline.required}
          suggestions={suggestions.filter((entry) => entry.kind === kind)}
          onChange={(required) => onChange({ ...section, required })}
        />
        <PolicyListInput
          id={`${identifier}-prohibited`}
          label="Prohibited"
          values={section.prohibited}
          baseline={baseline.prohibited}
          suggestions={suggestions.filter((entry) => entry.kind === kind)}
          onChange={(prohibited) => onChange({ ...section, prohibited })}
        />
      </div>
    </fieldset>
  )
}

export function PolicyUnsavedStrip({
  changeCount,
  baseline,
  invalid,
  firstInvalidField,
  disabled = false,
  onDiscard,
}: {
  readonly changeCount: number
  readonly baseline: string
  readonly invalid: boolean
  readonly firstInvalidField: string | null
  readonly disabled?: boolean
  readonly onDiscard: () => void
}) {
  return (
    <Alert variant={invalid ? 'destructive' : 'warn'} role="status">
      <Icon name="triangle-alert" size={16} />
      <AlertTitle role="heading" aria-level={3}>
        Unsaved changes
      </AlertTitle>
      <AlertDescription>
        <p>
          {changeCount} {changeCount === 1 ? 'field' : 'fields'} changed from{' '}
          {baseline}.{' '}
          {invalid
            ? 'Activation is disabled until every package identity is valid.'
            : 'Nothing applies until the policy is activated.'}
        </p>
        {firstInvalidField === null ? null : (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => document.getElementById(firstInvalidField)?.focus()}
          >
            Go to the first error
          </Button>
        )}
      </AlertDescription>
      <AlertAction>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled}
          onClick={onDiscard}
        >
          Discard draft
        </Button>
      </AlertAction>
    </Alert>
  )
}

function FieldMarker({ children }: { readonly children: ReactNode }) {
  return <p className="policy-field-marker">{children}</p>
}

function PolicyListInput({
  id,
  label,
  values,
  baseline,
  suggestions,
  onChange,
}: {
  readonly id: string
  readonly label: string
  readonly values: readonly string[]
  readonly baseline: readonly string[]
  readonly suggestions: readonly CatalogueEntry[]
  readonly onChange: (values: readonly string[]) => void
}) {
  const [suggestion, setSuggestion] = useState('')
  const [text, setText] = useState(() => values.join('\n'))
  const editing = useRef(false)
  const valuesText = values.join('\n')
  useEffect(() => {
    if (!editing.current) setText(valuesText)
  }, [valuesText])
  const invalid = invalidPolicyValues(values)
  const suggestionList = `${id}-catalogue-identities`
  return (
    <div className="policy-editor__identity-field">
      <Field
        id={id}
        label={label}
        hint="Paste one canonical package identity per line. Values are deduplicated and sorted on blur."
      >
        <Textarea
          className="policy-editor__textarea"
          value={text}
          aria-invalid={invalid.length > 0 || undefined}
          aria-describedby={invalid.length > 0 ? `${id}-errors` : undefined}
          onFocus={() => {
            editing.current = true
          }}
          onChange={(event) => {
            setText(event.target.value)
            onChange(policyValuesFromText(event.target.value))
          }}
          onBlur={() => {
            const canonical = canonicalPolicyValues(policyValuesFromText(text))
            editing.current = false
            setText(canonical.join('\n'))
            onChange(canonical)
          }}
        />
      </Field>
      {policyFieldMarker(baseline, values) === null ? null : (
        <FieldMarker>{policyFieldMarker(baseline, values)}</FieldMarker>
      )}
      {invalid.length > 0 ? (
        <p
          id={`${id}-errors`}
          className="policy-editor__status--failure"
          role="alert"
        >
          Invalid package {invalid.length === 1 ? 'identity' : 'identities'}:{' '}
          {invalid.join(', ')}
        </p>
      ) : null}
      <div className="policy-editor__autocomplete">
        <label htmlFor={`${id}-catalogue`}>Add from known catalogue</label>
        <input
          id={`${id}-catalogue`}
          list={suggestionList}
          value={suggestion}
          onChange={(event) => setSuggestion(event.target.value)}
        />
        <datalist id={suggestionList}>
          {suggestions.map((entry) => (
            <option
              key={`${entry.kind}:${entry.identity}`}
              value={entry.identity}
            >
              {entry.displayName}
            </option>
          ))}
        </datalist>
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={suggestion === ''}
          onClick={() => {
            onChange(canonicalPolicyValues([...values, suggestion]))
            setSuggestion('')
          }}
        >
          Add identity
        </Button>
      </div>
    </div>
  )
}

export function policyDraftInvalidIdentities(
  draft: Pick<PolicyDocument, 'formulae' | 'casks'>,
): readonly string[] {
  return invalidPolicyValues([
    ...draft.formulae.allowed,
    ...draft.formulae.required,
    ...draft.formulae.prohibited,
    ...draft.casks.allowed,
    ...draft.casks.required,
    ...draft.casks.prohibited,
  ])
}

export async function loadPolicyCatalogue(
  api: Pick<CatalogueRequestsApiClient, 'listCatalogue'>,
): Promise<readonly CatalogueEntry[]> {
  const entries: CatalogueEntry[] = []
  const seenCursors = new Set<string>()
  let cursor: string | undefined
  let hasMore = true
  while (hasMore) {
    const page = await api.listCatalogue({
      sort: 'identity',
      direction: 'asc',
      cursor,
    })
    entries.push(...page.items)
    if (page.nextCursor === null) {
      hasMore = false
      continue
    }
    if (seenCursors.has(page.nextCursor))
      throw new Error('catalogue cursor repeated')
    seenCursors.add(page.nextCursor)
    cursor = page.nextCursor
  }
  return [
    ...new Map(
      entries.map((entry) => [`${entry.kind}\0${entry.identity}`, entry]),
    ).values(),
  ]
}

export function PolicyReadOnly({
  policy,
}: {
  readonly policy: PolicyDocument
}) {
  return (
    <div className="policy-read-only">
      <p className="policy-lock-note">
        <Icon name="lock" size={14} />
        This role can review policy but cannot change it. Only an Owner or Admin
        can activate a policy change.
      </p>
      <section
        className="policy-read-only__section"
        aria-label="Administrator contact"
      >
        <h3 className="policy-read-only__section-title">
          Administrator contact
        </h3>
        <p className="policy-read-only__empty">
          {policy.administratorContact?.email ?? 'No administrator contact'}
        </p>
      </section>
      <PolicySectionReadOnly label="Formulae" section={policy.formulae} />
      <PolicySectionReadOnly label="Casks" section={policy.casks} />
    </div>
  )
}

function PolicySectionReadOnly({
  label,
  section,
}: {
  readonly label: string
  readonly section: PolicySection
}) {
  return (
    <section className="policy-read-only__section" aria-label={label}>
      <h3 className="policy-read-only__section-title">{label}</h3>
      <dl className="policy-read-only__list">
        <dt>Admission</dt>
        <dd>{section.admission === 'open' ? 'Open' : 'Allowlist'}</dd>
        <dt>Allowed</dt>
        <dd>
          <PolicyValues values={section.allowed} />
        </dd>
        <dt>Required</dt>
        <dd>
          <PolicyValues values={section.required} />
        </dd>
        <dt>Prohibited</dt>
        <dd>
          <PolicyValues values={section.prohibited} />
        </dd>
      </dl>
    </section>
  )
}

function PolicyValues({ values }: { readonly values: readonly string[] }) {
  return values.length === 0 ? (
    'None'
  ) : (
    <span className="policy-values">
      {values.map((value) => (
        <IdentifierCopy key={value} value={value} label="package identity" />
      ))}
    </span>
  )
}

export function PolicyStatusBadge({
  policy,
}: {
  readonly policy: PolicyDocument | null
}) {
  if (policy === null) return null
  if (policy.revision === 0)
    return <Badge tone="neutral">No fleet baseline activated</Badge>
  return (
    <Badge tone="success">
      Fleet baseline revision{' '}
      <span className="ui-machine-value">{policy.revision}</span>
    </Badge>
  )
}

export function FleetBaselineHeading({
  policy,
}: {
  readonly policy: PolicyDocument
}) {
  return (
    <header className="ui-panel__header">
      <div className="ui-panel__heading">
        <p className="ui-panel__eyebrow">Current fleet baseline</p>
        <h2 className="ui-panel__title" id="fleet-baseline">
          {policy.revision === 0 ? (
            'No fleet baseline activated'
          ) : (
            <>
              Fleet baseline revision{' '}
              <span className="ui-machine-value">{policy.revision}</span>
            </>
          )}
        </h2>
      </div>
    </header>
  )
}

export function PolicyHistoryTable({
  items,
  query,
  historySearch = '',
  onSortChange,
}: {
  readonly items: readonly PolicyRevision[]
  readonly query: PolicyRevisionListQuery
  readonly historySearch?: string
  readonly onSortChange: (sort: TableSort<PolicyRevisionSort>) => void
}) {
  return (
    <Table
      caption="Historical revisions, newest first"
      rows={items}
      rowKey={(item) => item.id ?? `revision-${item.revision}`}
      columns={[
        {
          key: 'revision',
          header: 'Revision',
          render: (item) => (
            <Link
              to={{
                pathname: `/software/admission/revisions/${item.revision}`,
                search: historySearch,
              }}
            >
              Revision <span className="ui-machine-value">{item.revision}</span>
            </Link>
          ),
          sortKey: 'revision',
          initialDirection: 'descending',
        },
        {
          key: 'id',
          header: 'State',
          render: (item) =>
            item.activatedAt === null ? (
              <Badge tone="outline">Revision: not activated</Badge>
            ) : (
              <Badge tone="success">Revision: activated</Badge>
            ),
        },
        {
          key: 'activatedAt',
          header: 'Activated',
          render: (item) =>
            item.activatedAt === null ? (
              'Not activated'
            ) : (
              <Timestamp value={{ kind: 'rfc3339', value: item.activatedAt }} />
            ),
          sortKey: 'activatedAt',
          initialDirection: 'descending',
        },
        {
          key: 'activatedByOwnerUserId',
          header: 'Activated by',
          render: (item) =>
            item.activatedByOwnerUserId === null ? (
              'Not recorded'
            ) : (
              <IdentifierCopy
                value={item.activatedByOwnerUserId}
                label="activating user ID"
              />
            ),
        },
        {
          key: 'formulae',
          header: 'Formulae',
          render: (item) =>
            item.formulae.admission === 'open' ? 'Open' : 'Allowlist',
        },
        {
          key: 'casks',
          header: 'Casks',
          render: (item) =>
            item.casks.admission === 'open' ? 'Open' : 'Allowlist',
        },
        {
          key: 'changes',
          header: 'Server-calculated changes',
          render: (item) => (
            <PolicyChangesView
              changes={item.changes}
              emptyMessage={`No changes from revision ${item.comparedToRevision}.`}
              comparedToRevision={item.comparedToRevision}
            />
          ),
        },
      ]}
      sort={
        query.sort === undefined || query.direction === undefined
          ? null
          : {
              key: query.sort,
              direction: query.direction === 'asc' ? 'ascending' : 'descending',
            }
      }
      onSortChange={onSortChange}
    />
  )
}

function isForbidden(error: unknown): boolean {
  return (
    (error instanceof OwnerApiError && error.status === 403) ||
    (error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 403)
  )
}

function policyFailureOf(error: unknown): ConsoleAPIError {
  return toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
}

function PolicyChangesView({
  changes,
  emptyMessage,
  comparedToRevision,
}: {
  readonly changes: PolicyChanges
  readonly emptyMessage: string
  readonly comparedToRevision?: number
}) {
  if (policyChangesEmpty(changes))
    return <p className="policy-changes__empty">{emptyMessage}</p>
  return (
    <div className="policy-changes">
      {comparedToRevision === undefined ? null : (
        <p className="policy-changes__meta">
          Compared with activated revision {comparedToRevision}.
        </p>
      )}
      <PolicySectionChangesView label="Formulae" changes={changes.formulae} />
      <PolicySectionChangesView label="Casks" changes={changes.casks} />
    </div>
  )
}

function PolicySectionChangesView({
  label,
  changes,
}: {
  readonly label: string
  readonly changes: PolicyChanges['formulae']
}) {
  if (
    changes.admission === null &&
    changes.allowed.added.length === 0 &&
    changes.allowed.removed.length === 0 &&
    changes.required.added.length === 0 &&
    changes.required.removed.length === 0 &&
    changes.prohibited.added.length === 0 &&
    changes.prohibited.removed.length === 0
  )
    return null
  return (
    <section
      className="policy-changes__section"
      aria-label={`${label} changes`}
    >
      <h4 className="policy-changes__title">{label}</h4>
      <dl className="policy-changes__list">
        {changes.admission === null ? null : (
          <>
            <dt>Admission</dt>
            <dd>
              {changes.admission.from === 'open' ? 'Open' : 'Allowlist'} →{' '}
              {changes.admission.to === 'open' ? 'Open' : 'Allowlist'}
            </dd>
          </>
        )}
        <PolicySetChanges label="Allowed" changes={changes.allowed} />
        <PolicySetChanges label="Required" changes={changes.required} />
        <PolicySetChanges label="Prohibited" changes={changes.prohibited} />
      </dl>
    </section>
  )
}

function PolicySetChanges({
  label,
  changes,
}: {
  readonly label: string
  readonly changes: PolicyChanges['formulae']['allowed']
}) {
  if (changes.added.length === 0 && changes.removed.length === 0) return null
  return (
    <>
      <dt>{label}</dt>
      <dd>
        {changes.added.map((value) => (
          <span className="policy-changes__added" key={`added-${value}`}>
            Added <IdentifierCopy value={value} label="package identity" />
          </span>
        ))}
        {changes.removed.map((value) => (
          <span className="policy-changes__removed" key={`removed-${value}`}>
            Removed <IdentifierCopy value={value} label="package identity" />
          </span>
        ))}
      </dd>
    </>
  )
}
