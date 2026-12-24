import { useEffect, useMemo, useState } from 'react'
import {
  Alert,
  AlertAction,
  AlertDescription,
  AlertTitle,
  Input,
} from '@m7kni/ui'
import { createOwnerApiClient, type PolicyTermsDocument } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  DataRefreshState,
  FactList,
  Field,
  FilterBar,
  ListPage,
  PartialFailureState,
  QueryBoundary,
  RefreshButton,
  Table,
  type TableColumn,
  type TableSort,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { VersionCeilingsSection } from './VersionCeilingsSection'
import {
  createPolicyTermsApi,
  type PolicyTermsActivation,
} from './policy-terms-api'
import {
  categoryChanges,
  categoryGroups,
  categoryLists,
  categoryTerms,
  emptyCategoryDraft,
  termLines,
  type CategoryDraft,
  type CategoryList,
} from './policy-terms-categories'
import { useUnsavedChanges } from '../../components/unsaved-changes'
import { TapRemoteFields } from './TapRemoteFields'
import {
  canPinRemote,
  changedRemoteEffect,
  remoteProblem,
  tapRemoteChanges,
  tapRemoteDraft,
  tapRemoteLabel,
  tapRemoteRefusal,
  tapTrustTerms,
  type TapRemoteDraft,
  type TapRemoteRefusal,
} from './tap-remotes'

export interface PolicyTermsForm {
  readonly licences: string
  readonly packages: string
  readonly taps: string
  readonly remotes: TapRemoteDraft
  /** Categories to expand at activation; absent means none are chosen. */
  readonly categories?: CategoryDraft
}

export function buildPolicyTermsActivation(
  policy: Pick<PolicyTermsDocument, 'revision' | 'formulae' | 'casks'>,
  form: PolicyTermsForm,
): PolicyTermsActivation {
  const categories = categoryTerms(form.categories)
  return {
    expectedRevision: policy.revision,
    formulae: policy.formulae,
    casks: policy.casks,
    forbiddenLicences: lines(form.licences),
    forbiddenPackages: packageLines(form.packages),
    allowedTaps: lines(form.taps),
    // Always sent: an omitted list would keep remotes the form does not show.
    tapTrustTerms: tapTrustTerms(lines(form.taps), form.remotes),
    ...(categories === undefined ? {} : { categories }),
  }
}

export function fleetBaselineLabel(revision: number): string {
  return revision === 0
    ? 'No fleet baseline activated'
    : `Fleet baseline revision ${revision}`
}

export function policyTermsFormFromPolicy(
  policy: Pick<
    PolicyTermsDocument,
    'forbiddenLicences' | 'forbiddenPackages' | 'allowedTaps' | 'tapTrustTerms'
  >,
): PolicyTermsForm {
  return {
    licences: policy.forbiddenLicences.join('\n'),
    packages: policy.forbiddenPackages
      .map((item) => `${item.kind} ${item.identity}`)
      .join('\n'),
    taps: policy.allowedTaps.join('\n'),
    remotes: tapRemoteDraft(policy.tapTrustTerms),
  }
}

export type PolicyTermFamily =
  'Forbidden SPDX licence' | 'Forbidden package' | 'Allowed tap'

export interface PolicyTermRow {
  readonly key: string
  readonly family: PolicyTermFamily
  readonly term: string
  /** formula or cask for a package; empty for a licence or a tap. */
  readonly kind: string
  /** How an allowed tap's remote is chosen; empty for every other term. */
  readonly remote: string
}

/** Every term the active revision holds, one row each, in family order. */
export function policyTermRows(
  policy: Pick<
    PolicyTermsDocument,
    'forbiddenLicences' | 'forbiddenPackages' | 'allowedTaps' | 'tapTrustTerms'
  >,
): readonly PolicyTermRow[] {
  const remotes = tapRemoteDraft(policy.tapTrustTerms)
  return [
    ...policy.forbiddenLicences.map((term): PolicyTermRow => ({
      key: `licence:${term}`,
      family: 'Forbidden SPDX licence',
      term,
      kind: '',
      remote: '',
    })),
    ...policy.forbiddenPackages.map((item): PolicyTermRow => ({
      key: `package:${item.kind}:${item.identity}`,
      family: 'Forbidden package',
      term: item.identity,
      kind: item.kind,
      remote: '',
    })),
    ...policy.allowedTaps.map((term): PolicyTermRow => ({
      key: `tap:${term}`,
      family: 'Allowed tap',
      term,
      kind: '',
      remote: tapRemoteLabel(term, remotes),
    })),
  ]
}

type TermSortKey = 'family' | 'term'

/** Rows matching the search text, sorted by the chosen column. */
export function visiblePolicyTermRows(
  rows: readonly PolicyTermRow[],
  search: string,
  sort: TableSort<TermSortKey> | null,
): readonly PolicyTermRow[] {
  const needle = search.trim().toLowerCase()
  const matching = rows.filter(
    (row) =>
      needle === '' ||
      `${row.family} ${row.kind} ${row.term} ${row.remote}`
        .toLowerCase()
        .includes(needle),
  )
  if (sort === null) return matching
  const direction = sort.direction === 'ascending' ? 1 : -1
  return [...matching].sort(
    (left, right) =>
      direction * left[sort.key].localeCompare(right[sort.key]) ||
      left.key.localeCompare(right.key),
  )
}

const termColumns: readonly TableColumn<PolicyTermRow, TermSortKey>[] = [
  {
    key: 'term',
    header: 'Term',
    primary: true,
    sortKey: 'term',
    render: (row) => <code>{row.term}</code>,
  },
  {
    key: 'family',
    header: 'Type',
    sortKey: 'family',
    render: (row) => row.family,
  },
  {
    key: 'kind',
    header: 'Package kind',
    render: (row) => (row.kind === '' ? 'Not applicable' : row.kind),
  },
  {
    key: 'remote',
    header: 'Tap remote',
    render: (row) => (row.remote === '' ? 'Not applicable' : row.remote),
  },
]

export function PolicyTermsPage() {
  const { hasCapability } = useCapabilities()
  const canManage = hasCapability('policy.activate')
  const canReadCeilings = hasCapability('conformance.read')
  const owner = useMemo(() => createOwnerApiClient(), [])
  const { state, reload } = useConsoleQuery<PolicyTermsDocument>({
    key: 'policy-terms',
    missing: 'The current policy',
    load: async () => (await owner.getPolicy()).policy,
  })
  const [activated, setActivated] = useState(false)
  const [refreshes, setRefreshes] = useState(0)
  const [editing, setEditing] = useState(false)
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState<TableSort<TermSortKey> | null>(null)
  const loaded = state.status === 'ready' || state.status === 'partial'
  return (
    <ListPage
      eyebrow="Software"
      title="Policy terms"
      description="Licences, packages and taps the fleet baseline forbids or allows."
      about={
        <>
          <p>
            Activating terms signs a new policy revision. It changes future
            admission decisions only; it does not start an install, upgrade, or
            removal.
          </p>
          <p>
            An empty tap list is unrestricted. A non-empty list is exhaustive
            and has no implicit allowance.
          </p>
        </>
      }
      filters={
        <FilterBar label="Policy term filters">
          <Field id="policy-terms-search" label="Search terms">
            <Input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <RefreshButton
            onClick={() => {
              setRefreshes((count) => count + 1)
              reload()
            }}
          />
          {canManage ? (
            <Button
              icon="plus"
              disabled={!loaded}
              disabledReason="The current policy has not loaded."
              onClick={() => setEditing(true)}
            >
              Edit terms
            </Button>
          ) : null}
        </>
      }
    >
      {loaded ? (
        // One stable DataRefreshState keeps the form mounted through a failed
        // refresh: the partial notice sits beside the body, never above it, so
        // an unsaved draft survives.
        <DataRefreshState
          refreshing={state.refreshing}
          label="Refreshing policy terms"
        >
          {state.status === 'partial' ? (
            <PartialFailureState
              missing={state.missing}
              failure={state.failure}
              capability="policy.read"
              retainedCount={state.retainedCount}
              totalCount={state.totalCount}
              action={
                <Button variant="outline" size="sm" onClick={reload}>
                  Try again
                </Button>
              }
            >
              {null}
            </PartialFailureState>
          ) : null}
          {policyTermsBody(state.data)}
        </DataRefreshState>
      ) : (
        <QueryBoundary
          state={state}
          subject="policy terms"
          capability="policy.read"
          empty={{ when: () => false, view: null }}
          onRetry={reload}
        >
          {policyTermsBody}
        </QueryBoundary>
      )}
    </ListPage>
  )

  function policyTermsBody(policy: PolicyTermsDocument) {
    const rows = policyTermRows(policy)
    return (
      <div className="flex flex-col gap-4">
        <FactList
          label="Fleet baseline"
          items={[
            {
              label: 'Fleet baseline',
              value: fleetBaselineLabel(policy.revision),
            },
          ]}
        />
        <Table
          caption="Policy terms"
          columns={termColumns}
          rows={visiblePolicyTermRows(rows, search, sort)}
          rowKey={(row) => row.key}
          sort={sort}
          onSortChange={setSort}
          empty={
            rows.length === 0
              ? 'No policy terms are set. With no allowed taps, every tap is unrestricted.'
              : 'No policy terms match the search.'
          }
        />
        {canReadCeilings ? (
          <VersionCeilingsSection
            refreshes={refreshes}
            onActivated={() => {
              setActivated(true)
              reload()
            }}
          />
        ) : null}
        {canManage ? (
          <PolicyTermsForm
            key={policy.revision}
            policy={policy}
            open={editing}
            onOpenChange={setEditing}
            onActivated={() => {
              setActivated(true)
              setEditing(false)
              // The baseline moved, so the ceilings' revision is stale too.
              setRefreshes((count) => count + 1)
              reload()
            }}
          />
        ) : (
          <p>Policy terms are read-only for this session.</p>
        )}
        {activated && state.status === 'ready' && !state.refreshing ? (
          <p role="status">{fleetBaselineLabel(policy.revision)}.</p>
        ) : null}
      </div>
    )
  }
}

function PolicyTermsForm({
  policy,
  open,
  onOpenChange,
  onActivated,
}: {
  readonly policy: PolicyTermsDocument
  readonly open: boolean
  readonly onOpenChange: (open: boolean) => void
  readonly onActivated: () => void
}) {
  const api = useMemo(() => createPolicyTermsApi(), [])
  const seed = useMemo(() => policyTermsFormFromPolicy(policy), [policy])
  const [licences, setLicences] = useState(seed.licences)
  const [packages, setPackages] = useState(seed.packages)
  const [taps, setTaps] = useState(seed.taps)
  const [remotes, setRemotes] = useState(seed.remotes)
  const [refusal, setRefusal] = useState<TapRemoteRefusal | null>(null)
  const [categories, setCategories] =
    useState<CategoryDraft>(emptyCategoryDraft)
  const [message, setMessage] = useState<{
    readonly text: string
    readonly failed: boolean
  } | null>(null)
  const [pending, setPending] = useState<PolicyTermsForm | null>(null)
  const [busy, setBusy] = useState(false)
  const changed = policyTermsChanges(policy, {
    licences,
    packages,
    taps,
    remotes,
    categories,
  })
  useUnsavedChanges(changed.length > 0)
  function submit() {
    setMessage(null)
    setRefusal(null)
    const proposed = { licences, packages, taps, remotes, categories }
    const refused = tapTrustTerms(lines(taps), remotes).some(
      (term) =>
        !canPinRemote(term.identity) || remoteProblem(term.remote) !== null,
    )
    if (refused) {
      setMessage({
        text: 'Correct or remove the refused tap remotes before activating.',
        failed: true,
      })
      return
    }
    if (policyTermsChanges(policy, proposed).length === 0) {
      setMessage({ text: 'No term changes to activate.', failed: false })
      return
    }
    // The draft lives here, so closing the dialog keeps it for a refusal.
    onOpenChange(false)
    setPending(proposed)
  }
  async function activate() {
    if (pending === null || busy) return
    setBusy(true)
    try {
      await api.activate(buildPolicyTermsActivation(policy, pending))
      setPending(null)
      onActivated()
    } catch (error) {
      const sentCategories = categoryTerms(pending.categories) !== undefined
      const refused =
        error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
          ? tapRemoteRefusal(
              error.cause.parameter,
              error.cause.detail,
              tapTrustTerms(lines(pending.taps), pending.remotes),
            )
          : null
      setRefusal(refused)
      setPending(null)
      setMessage({
        text: activationFailureText(error, sentCategories && refused === null),
        failed: true,
      })
      onOpenChange(true)
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      {changed.length > 0 ? (
        <Alert variant="warn" role="status">
          <AlertTitle role="heading" aria-level={3}>
            Unsaved changes
          </AlertTitle>
          <AlertDescription>
            <p>
              {changed.length === 1
                ? '1 term group differs'
                : `${changed.length} term groups differ`}{' '}
              from {fleetBaselineLabel(policy.revision).toLowerCase()}. They
              take effect only when signed and activated.
            </p>
          </AlertDescription>
          <AlertAction>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setLicences(seed.licences)
                setPackages(seed.packages)
                setTaps(seed.taps)
                setRemotes(seed.remotes)
                setRefusal(null)
                setCategories(emptyCategoryDraft)
                setMessage(null)
              }}
            >
              Discard changes
            </Button>
          </AlertAction>
        </Alert>
      ) : null}
      <CreateDialog
        dirty={false}
        open={open}
        title="Edit policy terms"
        description="One value per line; values are sorted and deduplicated before activation."
        submitLabel="Sign and activate terms"
        error={message?.failed ? message.text : undefined}
        onSubmit={submit}
        onClose={() => onOpenChange(false)}
      >
        {message !== null && !message.failed ? (
          <p role="status">{message.text}</p>
        ) : null}
        <Field id="policy-terms-licences" label="Forbidden SPDX licences">
          <textarea
            value={licences}
            onChange={(event) => setLicences(event.target.value)}
            placeholder="GPL-3.0-only"
          />
        </Field>
        <Field id="policy-terms-packages" label="Forbidden packages">
          <textarea
            value={packages}
            onChange={(event) => setPackages(event.target.value)}
            placeholder="formula homebrew/core/example"
          />
        </Field>
        <Field
          id="policy-terms-taps"
          label="Allowed taps"
          hint="An empty tap list is unrestricted. A non-empty list is exhaustive and has no implicit allowance."
        >
          <textarea
            value={taps}
            onChange={(event) => setTaps(event.target.value)}
            placeholder="homebrew/core"
          />
        </Field>
        <TapRemoteFields
          allowed={lines(taps)}
          value={remotes}
          refusal={refusal}
          onChange={(next) => {
            setRemotes(next)
            setRefusal(null)
          }}
        />
        <CategoryFields api={api} value={categories} onChange={setCategories} />
      </CreateDialog>
      {!open && message?.failed ? <p role="alert">{message.text}</p> : null}
      <ConfirmWithBlastRadius
        open={pending !== null}
        title="Confirm policy terms activation"
        actionLabel="Sign and activate changes"
        object={{
          kind: 'Policy terms',
          name: fleetBaselineLabel(policy.revision),
        }}
        blastRadius="all devices at their next package-admission decision"
        impact={{
          kind: 'fleet-change',
          description:
            'This signs a new policy revision and changes future admission decisions only; it does not start an install, upgrade, or removal.',
        }}
        busy={busy}
        onCancel={() => {
          setPending(null)
          onOpenChange(true)
        }}
        onConfirm={() => void activate()}
      >
        <p>Review the policy-term changes before signing a new revision.</p>
        <ul>
          {pending === null
            ? null
            : policyTermsChanges(policy, pending).map((change) => (
                <li key={change}>{change}</li>
              ))}
        </ul>
        {pending !== null && remoteChanges(policy, pending).length > 0 ? (
          <p>{changedRemoteEffect}</p>
        ) : null}
      </ConfirmWithBlastRadius>
    </>
  )
}

export function policyTermsChanges(
  policy: Pick<
    PolicyTermsDocument,
    'forbiddenLicences' | 'forbiddenPackages' | 'allowedTaps' | 'tapTrustTerms'
  >,
  form: PolicyTermsForm,
): readonly string[] {
  return [
    describeChange(
      'Forbidden SPDX licences',
      policy.forbiddenLicences,
      lines(form.licences),
    ),
    describeChange(
      'Forbidden packages',
      policy.forbiddenPackages.map((item) => `${item.kind} ${item.identity}`),
      lines(form.packages),
    ),
    describeChange('Allowed taps', policy.allowedTaps, lines(form.taps)),
    ...remoteChanges(policy, form),
    ...categoryChanges(form.categories),
  ].filter((value): value is string => value !== null)
}

function remoteChanges(
  policy: Pick<PolicyTermsDocument, 'tapTrustTerms'>,
  form: PolicyTermsForm,
): readonly string[] {
  return tapRemoteChanges(
    tapRemoteDraft(policy.tapTrustTerms),
    lines(form.taps),
    form.remotes,
  )
}

function describeChange(
  label: string,
  previous: readonly string[],
  next: readonly string[],
): string | null {
  if (sameValues(previous, next)) return null
  if (previous.length > 0 && next.length === 0)
    return `${label} will be cleared: ${previous.join(', ')}.`
  return `${label} will change from ${displayValues(previous)} to ${displayValues(next)}.`
}

function sameValues(
  left: readonly string[],
  right: readonly string[],
): boolean {
  return (
    left.length === right.length &&
    left.every((item, index) => item === right[index])
  )
}

function displayValues(values: readonly string[]): string {
  return values.length === 0 ? 'none' : values.join(', ')
}

const lines = termLines

function activationFailureText(
  error: unknown,
  sentCategories: boolean,
): string {
  const base = 'Policy terms could not be activated.'
  if (!(error instanceof ConsoleAPIError)) return base
  const refused =
    error.cause.kind === 'http-status' &&
    (error.cause.status === 400 || error.cause.status === 422)
  return [
    base,
    error.message,
    sentCategories && refused
      ? 'A chosen category may cover no package; the server refuses an empty category.'
      : '',
  ]
    .filter(Boolean)
    .join(' ')
}

type CategoryPreview =
  | { readonly status: 'idle' }
  | { readonly status: 'loading' }
  | { readonly status: 'failed'; readonly message: string }
  | {
      readonly status: 'ready'
      readonly rows: readonly {
        readonly key: string
        readonly heading: string
        readonly tag: string
        readonly identities: readonly string[]
      }[]
    }

function CategoryFields({
  api,
  value,
  onChange,
}: {
  readonly api: ReturnType<typeof createPolicyTermsApi>
  readonly value: CategoryDraft
  readonly onChange: (next: CategoryDraft) => void
}) {
  const [known, setKnown] = useState<readonly string[]>([])
  const [preview, setPreview] = useState<CategoryPreview>({ status: 'idle' })
  useEffect(() => {
    let live = true
    api.categoryTags().then(
      (tags) => {
        if (live) setKnown(tags)
      },
      () => undefined,
    )
    return () => {
      live = false
    }
  }, [api])
  function edit(
    section: 'formulae' | 'casks',
    list: CategoryList,
    text: string,
  ) {
    setPreview({ status: 'idle' })
    onChange({ ...value, [section]: { ...value[section], [list]: text } })
  }
  async function previewCategories() {
    setPreview({ status: 'loading' })
    try {
      const rows = await Promise.all(
        categoryGroups.flatMap((group) =>
          categoryLists.flatMap((list) =>
            termLines(value[group.section][list]).map(async (tag) => ({
              key: `${group.section}-${list}-${tag}`,
              heading: `${group.label} ${list}`,
              tag,
              identities: await api.categoryPackages(group.kind, tag),
            })),
          ),
        ),
      )
      setPreview({ status: 'ready', rows })
    } catch (error) {
      setPreview({
        status: 'failed',
        message:
          error instanceof ConsoleAPIError
            ? error.message
            : 'The category preview could not be read.',
      })
    }
  }
  const chosen = categoryTerms(value) !== undefined
  return (
    <fieldset className="policy-terms-categories">
      <legend>Categories</legend>
      <p>
        One category per line. Each category is replaced by the explicit package
        identities it covers when you activate; the signed policy never stores
        the category itself.
        {known.length > 0 ? ` Known categories: ${known.join(', ')}.` : ''}
      </p>
      {categoryGroups.map((group) =>
        categoryLists.map((list) => (
          <Field
            key={`${group.section}-${list}`}
            id={`policy-terms-categories-${group.section}-${list}`}
            label={`${group.label} categories: ${list}`}
          >
            <textarea
              value={value[group.section][list]}
              onChange={(event) =>
                edit(group.section, list, event.target.value)
              }
              placeholder="databases"
            />
          </Field>
        )),
      )}
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={!chosen || preview.status === 'loading'}
        onClick={() => void previewCategories()}
      >
        Preview categories
      </Button>
      <p>
        The preview is advisory. Categories resolve when you activate, so the
        packages they cover may differ then.
      </p>
      {preview.status === 'failed' ? (
        <p role="alert">{preview.message}</p>
      ) : null}
      {preview.status === 'ready' ? (
        <section aria-label="Category preview">
          <ul>
            {preview.rows.map((row) => (
              <li key={row.key}>
                {row.heading} category {row.tag}:{' '}
                {row.identities.length === 0
                  ? 'covers no package, so activation will refuse it.'
                  : row.identities.join(', ')}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </fieldset>
  )
}
function packageLines(
  value: string,
): readonly { readonly kind: 'formula' | 'cask'; readonly identity: string }[] {
  return lines(value)
    .map(
      (
        line,
      ): { readonly kind: 'formula' | 'cask'; readonly identity: string } => {
        const separator = line.indexOf(' ')
        const kind = line.slice(0, separator)
        const identity = line.slice(separator + 1)
        if (
          (kind !== 'formula' && kind !== 'cask') ||
          separator < 1 ||
          identity === ''
        )
          throw new Error('invalid package')
        return { kind, identity }
      },
    )
    .sort(
      (left, right) =>
        left.kind.localeCompare(right.kind) ||
        left.identity.localeCompare(right.identity),
    )
}
