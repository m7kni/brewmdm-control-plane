import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link, useLocation, useParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  ErrorState,
  FactList,
  Icon,
  IdentifierCopy,
  PageHeader,
  Panel,
  QueryBoundary,
  RefreshButton,
  Timestamp,
} from '../../components'
import { consoleHref } from '../../lib/console-links'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createPolicyHistoryApiClient,
  type PolicyChanges,
  type PolicyHistoryApiClient,
  type PolicyRevision,
  type PolicySectionChanges,
} from './policy-api'
import './policy.css'

const defaultPolicyHistoryApi = createPolicyHistoryApiClient()

type DetailState =
  'loading' | 'ready' | 'partial-failed' | 'not-found' | 'failed'

export function PolicyRevisionDetailPage({
  api = defaultPolicyHistoryApi,
}: {
  readonly api?: PolicyHistoryApiClient
}) {
  const { revision: revisionParameter } = useParams()
  const { search } = useLocation()
  const historyLocation = { pathname: consoleHref('policy'), search }
  const { hasCapability } = useCapabilities()
  const mayRead = hasCapability('policy.read')
  const revision = useMemo(
    () => revisionNumber(revisionParameter),
    [revisionParameter],
  )
  const [state, setState] = useState<DetailState>('loading')
  const [policyRevision, setPolicyRevision] = useState<PolicyRevision | null>(
    null,
  )
  const policyRevisionRef = useRef<PolicyRevision | null>(null)
  const loadGeneration = useRef(0)
  const [failure, setFailure] = useState<ConsoleAPIError | null>(null)
  const rail = useConsoleQuery<readonly PolicyRevision[]>({
    key: 'policy-revision-rail',
    missing: 'The revision list',
    load: async () =>
      (await api.listRevisions({ sort: 'revision', direction: 'desc' })).items,
  })

  const load = useCallback(async () => {
    if (!mayRead || revision === null) return
    const requestGeneration = ++loadGeneration.current
    const retainedRevision = retainPolicyRevisionForRoute(
      policyRevisionRef.current,
      revision,
    )
    policyRevisionRef.current = retainedRevision
    setPolicyRevision(retainedRevision)
    setState('loading')
    setFailure(null)
    try {
      const loaded = await api.getRevision(revision)
      if (requestGeneration !== loadGeneration.current) return
      policyRevisionRef.current = loaded
      setPolicyRevision(loaded)
      setState('ready')
    } catch (error) {
      if (requestGeneration !== loadGeneration.current) return
      const cause =
        toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
      setFailure(cause)
      if (retainedRevision !== null) {
        setState('partial-failed')
        return
      }
      setPolicyRevision(null)
      setState(isStatus(error, 404) ? 'not-found' : 'failed')
    }
  }, [api, mayRead, revision])

  useEffect(() => {
    void load()
    return () => {
      loadGeneration.current++
    }
  }, [load])

  if (!mayRead)
    return (
      <ErrorState
        title="Policy access denied"
        message="This session is not permitted to read policy."
      />
    )
  if (revision === null)
    return (
      <ErrorState
        title="Policy revision unavailable"
        message="The policy revision URL does not contain a valid revision. Return to Admission and choose an activated revision."
        action={<Link to={historyLocation}>Back to Admission</Link>}
      />
    )
  if (state === 'loading' && policyRevision === null)
    return <PolicyRevisionLoading />
  if (state === 'not-found')
    return (
      <ErrorState
        title="Policy revision not found"
        message="This policy revision is not available. Return to Admission and choose an activated revision."
        action={<Link to={historyLocation}>Back to Admission</Link>}
      />
    )
  if (state === 'failed' || policyRevision === null)
    return (
      <DataErrorState
        subject="policy revision"
        failure={failure ?? ConsoleAPIError.invalidResponse()}
        capability="policy.read"
        unchanged="Nothing on the server was changed. Check the shared URL or try again."
        action={
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Try again
          </Button>
        }
      />
    )

  return (
    <PolicyRevisionDetail
      revision={policyRevision}
      loading={state === 'loading'}
      notice={
        state === 'partial-failed' && failure !== null
          ? `The refresh failed. ${consoleAPIErrorMessage(failure, 'read')} The immutable revision already shown remains available; retry when ready.`
          : ''
      }
      onRefresh={() => void load()}
      rail={
        <QueryBoundary
          state={rail.state}
          subject="revisions"
          capability="policy.read"
          empty={{ when: () => false, view: null }}
          onRetry={rail.reload}
        >
          {(listed) => (
            <PolicyRevisionRail
              revisions={policyRevisionRailItems(listed, policyRevision)}
              viewed={policyRevision.revision}
            />
          )}
        </QueryBoundary>
      }
    />
  )
}

export function retainPolicyRevisionForRoute(
  policyRevision: PolicyRevision | null,
  revision: number,
): PolicyRevision | null {
  return policyRevision?.revision === revision ? policyRevision : null
}

/**
 * The first listed page may not reach the viewed revision, so the rail always
 * carries it, newest first, without repeating one the page already listed.
 */
export function policyRevisionRailItems(
  listed: readonly PolicyRevision[],
  viewed: PolicyRevision,
): readonly PolicyRevision[] {
  const rest = listed.filter((item) => item.revision !== viewed.revision)
  return [viewed, ...rest].sort((left, right) => right.revision - left.revision)
}

export function PolicyRevisionRail({
  revisions,
  viewed,
}: {
  readonly revisions: readonly PolicyRevision[]
  readonly viewed: number
}) {
  const { search } = useLocation()
  return (
    <nav className="policy-revision-rail" aria-label="Policy revisions">
      <h2 className="policy-revision-rail__title">Revisions</h2>
      <ol className="policy-revision-rail__list">
        {revisions.map((item) => (
          <li key={item.revision}>
            <Link
              to={{
                pathname: consoleHref('policy-revision', {
                  revision: String(item.revision),
                }),
                search,
              }}
              aria-current={item.revision === viewed ? 'page' : undefined}
              className="policy-revision-rail__link"
            >
              Revision <span className="ui-machine-value">{item.revision}</span>
            </Link>
            <span className="policy-revision-rail__meta">
              {item.activatedAt === null ? (
                'Not activated'
              ) : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: item.activatedAt }}
                />
              )}
            </span>
          </li>
        ))}
      </ol>
    </nav>
  )
}

export function PolicyRevisionDetail({
  revision,
  loading,
  notice,
  onRefresh,
  rail,
}: {
  readonly revision: PolicyRevision
  readonly loading: boolean
  readonly notice?: string
  readonly onRefresh: () => void
  readonly rail?: ReactNode
}) {
  const { search } = useLocation()
  return (
    <DetailPage
      eyebrow="Admission"
      title={
        <>
          Revision <span className="ui-machine-value">{revision.revision}</span>
        </>
      }
      description="An activated revision of the admission policy. It cannot be edited."
      actions={
        <>
          <Link to={{ pathname: consoleHref('policy'), search }}>
            Back to Admission
          </Link>
          <RefreshButton onClick={onRefresh} disabled={loading} />
        </>
      }
      facts={
        <FactList
          label="Revision facts"
          items={[
            {
              label: 'Activated',
              value:
                revision.activatedAt === null ? (
                  'Time not recorded'
                ) : (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: revision.activatedAt }}
                  />
                ),
            },
            {
              label: 'Activated by',
              value:
                revision.activatedByOwnerUserId === null ? (
                  'Not recorded'
                ) : (
                  <IdentifierCopy
                    value={revision.activatedByOwnerUserId}
                    label="activating user ID"
                  />
                ),
            },
            {
              label: 'Compared with',
              value: (
                <>
                  Revision{' '}
                  <span className="ui-machine-value">
                    {revision.comparedToRevision}
                  </span>
                </>
              ),
            },
          ]}
        />
      }
    >
      {notice === undefined || notice === '' ? null : (
        <p className="policy-revision__notice" role="alert">
          {notice}
        </p>
      )}
      <div className="policy-revision">
        <div className="policy-revision__main">
          <p className="policy-lock-note">
            <Icon name="lock" size={14} />
            Read-only. Revisions are immutable; change the policy by activating
            a new revision from Admission.
          </p>
          <Panel>
            <header className="ui-panel__header">
              <div className="ui-panel__heading">
                <p className="ui-panel__eyebrow">Immutable revision</p>
                <h2 className="ui-panel__title">Admission policy</h2>
              </div>
            </header>
            <PolicyRevisionDocument revision={revision} />
          </Panel>
          <Panel>
            <header className="ui-panel__header">
              <div className="ui-panel__heading">
                <p className="ui-panel__eyebrow">Server-calculated changes</p>
                <h2 className="ui-panel__title">
                  Changes from revision{' '}
                  <span className="ui-machine-value">
                    {revision.comparedToRevision}
                  </span>
                </h2>
              </div>
            </header>
            <PolicyRevisionChanges
              changes={revision.changes}
              comparedToRevision={revision.comparedToRevision}
            />
          </Panel>
        </div>
        {rail === undefined ? null : (
          <aside className="policy-revision__rail">{rail}</aside>
        )}
      </div>
    </DetailPage>
  )
}

function PolicyRevisionLoading() {
  return (
    <div className="console-page">
      <PageHeader eyebrow="Admission" title="Policy revision" />
      <DataLoadingState label="Loading policy revision" />
    </div>
  )
}

export function PolicyRevisionDocument({
  revision,
}: {
  readonly revision: PolicyRevision
}) {
  return (
    <div className="policy-read-only">
      <PolicySectionDocument label="Formulae" section={revision.formulae} />
      <PolicySectionDocument label="Casks" section={revision.casks} />
    </div>
  )
}

function PolicySectionDocument({
  label,
  section,
}: {
  readonly label: string
  readonly section: PolicyRevision['formulae']
}) {
  return (
    <section className="policy-read-only__section" aria-label={label}>
      <h3 className="policy-read-only__section-title">{label}</h3>
      <FactList
        label={`${label} admission policy`}
        items={[
          {
            label: 'Admission',
            value: section.admission === 'open' ? 'Open' : 'Allowlist',
          },
          {
            label: 'Allowed',
            value: <PolicyValues values={section.allowed} />,
          },
          {
            label: 'Required',
            value: <PolicyValues values={section.required} />,
          },
          {
            label: 'Prohibited',
            value: <PolicyValues values={section.prohibited} />,
          },
        ]}
      />
    </section>
  )
}

export function PolicyRevisionChanges({
  changes,
  comparedToRevision,
}: {
  readonly changes: PolicyChanges
  readonly comparedToRevision: number
}) {
  if (policyChangesEmpty(changes))
    return (
      <p className="policy-changes__empty">
        No changes from revision{' '}
        <span className="ui-machine-value">{comparedToRevision}</span>.
      </p>
    )
  return (
    <div className="policy-changes">
      <p className="policy-changes__meta">
        Compared with activated revision{' '}
        <span className="ui-machine-value">{comparedToRevision}</span>.
      </p>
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
  readonly changes: PolicySectionChanges
}) {
  if (sectionChangesEmpty(changes)) return null
  return (
    <section
      className="policy-changes__section"
      aria-label={`${label} changes`}
    >
      <h3 className="policy-changes__title">{label}</h3>
      <dl className="policy-changes__list">
        {changes.admission === null ? null : (
          <>
            <dt>Admission</dt>
            <dd>
              {admission(changes.admission.from)} →{' '}
              {admission(changes.admission.to)}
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
  readonly changes: PolicySectionChanges['allowed']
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

function policyChangesEmpty(changes: PolicyChanges): boolean {
  return (
    sectionChangesEmpty(changes.formulae) && sectionChangesEmpty(changes.casks)
  )
}

function sectionChangesEmpty(changes: PolicySectionChanges): boolean {
  return (
    changes.admission === null &&
    changes.allowed.added.length === 0 &&
    changes.allowed.removed.length === 0 &&
    changes.required.added.length === 0 &&
    changes.required.removed.length === 0 &&
    changes.prohibited.added.length === 0 &&
    changes.prohibited.removed.length === 0
  )
}

function admission(value: string): string {
  return value === 'open' ? 'Open' : 'Allowlist'
}

function revisionNumber(value: string | undefined): number | null {
  if (value === undefined || !/^[1-9][0-9]*$/u.test(value)) return null
  const revision = Number(value)
  return Number.isSafeInteger(revision) ? revision : null
}

function isStatus(error: unknown, status: number): boolean {
  return (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === status
  )
}
