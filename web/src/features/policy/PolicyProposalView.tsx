import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DetailPage,
  ErrorState,
  FactList,
  IdentifierCopy,
  Panel,
  QueryBoundary,
  RefreshButton,
  Timestamp,
} from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import {
  createIntentKeyHolder,
  submitWithIntentKey,
} from '../../lib/intent-idempotency-key'
import { useConsoleQuery } from '../../lib/use-console-query'
import type {
  CataloguePolicyProposal,
  CatalogueRequestsApiClient,
} from '../requests/requests-api'
import {
  mayManageRequests,
  requestErrorMessage,
} from '../requests/requests-presentation'

type ProposalProps = {
  readonly proposalId: string
  readonly requestView: string
  readonly api: Pick<
    CatalogueRequestsApiClient,
    'getPolicyProposal' | 'rebaseRequest'
  >
}

export type ProposalRebaseNotice = {
  readonly proposalId: string
  readonly text: string
  readonly failed: boolean
}

export async function rebasePolicyProposal(
  proposal: CataloguePolicyProposal,
  api: Pick<CatalogueRequestsApiClient, 'rebaseRequest'>,
  intentKey = createIntentKeyHolder(),
): Promise<
  | {
      readonly ok: true
      readonly nextProposalId: string
      readonly notice: ProposalRebaseNotice
    }
  | {
      readonly ok: false
      readonly conflict: boolean
      readonly notice: ProposalRebaseNotice
    }
> {
  try {
    const rebased = await submitWithIntentKey(
      intentKey,
      proposal.proposalId,
      (key) => api.rebaseRequest(proposal.requestId, key),
    )
    if (!rebased.proposedPolicyRevisionId) {
      throw ConsoleAPIError.invalidResponse()
    }
    return {
      ok: true,
      nextProposalId: rebased.proposedPolicyRevisionId,
      notice: {
        proposalId: rebased.proposedPolicyRevisionId,
        text: 'Draft rebased onto the current Admission revision.',
        failed: false,
      },
    }
  } catch (error) {
    const conflict =
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 409
    return {
      ok: false,
      conflict,
      notice: {
        proposalId: proposal.proposalId,
        text: conflict
          ? 'This draft could not be rebased because the proposal or Admission policy changed.'
          : requestErrorMessage(error, 'rebase'),
        failed: true,
      },
    }
  }
}

export function PolicyProposalView(props: ProposalProps) {
  const { hasCapability } = useCapabilities()
  if (
    !hasCapability('policy.read') ||
    !hasCapability('catalogue.requests.read')
  )
    return (
      <ErrorState
        title="Policy proposal unavailable"
        message="Reading an approved proposal requires access to both Admission and Requests."
        action={<Link to={consoleHref('policy')}>Back to Admission</Link>}
      />
    )
  return (
    <PolicyProposalRead
      {...props}
      mayManage={mayManageRequests(hasCapability)}
    />
  )
}

function PolicyProposalRead({
  proposalId,
  requestView,
  api,
  mayManage,
}: ProposalProps & { readonly mayManage: boolean }) {
  const [parameters, setParameters] = useSearchParams()
  const { state, reload } = useConsoleQuery<CataloguePolicyProposal>({
    key: proposalId,
    load: (signal) => api.getPolicyProposal(proposalId, signal),
    missing: 'The latest proposal status',
  })
  const [rebasing, setRebasing] = useState(false)
  const [notice, setNotice] = useState<ProposalRebaseNotice | null>(null)
  const intentKey = useRef(createIntentKeyHolder())
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])
  const visible =
    state.status === 'partial' &&
    state.failure.cause.kind === 'http-status' &&
    [401, 403, 404].includes(state.failure.cause.status)
      ? ({ status: 'error', failure: state.failure } as const)
      : state
  const refreshing = 'refreshing' in state && state.refreshing
  const activeNotice =
    notice !== null && notice.proposalId === proposalId ? notice : null

  async function rebase(proposal: CataloguePolicyProposal) {
    if (!mayManage || rebasing || proposal.status !== 'stale-base') return
    setRebasing(true)
    setNotice(null)
    const outcome = await rebasePolicyProposal(proposal, api, intentKey.current)
    if (!mounted.current) return
    setRebasing(false)
    setNotice(outcome.notice)
    if (outcome.ok) {
      if (outcome.nextProposalId === proposal.proposalId) {
        reload()
        return
      }
      const next = new URLSearchParams(parameters)
      next.set('proposal', outcome.nextProposalId)
      if (requestView !== '') next.set('requestView', requestView)
      setParameters(next, { replace: true })
      return
    }
    if (outcome.conflict) reload()
  }

  return (
    <DetailPage
      eyebrow="Admission"
      title="Proposed policy revision"
      description="A saved draft from an approved Homebrew request. This view does not activate policy."
      actions={
        <>
          <Link
            to={consoleHref(
              'requests',
              undefined,
              new URLSearchParams(requestView),
            )}
          >
            Back to Requests
          </Link>
          <RefreshButton
            disabled={state.status === 'loading' || refreshing || rebasing}
            onClick={() => {
              setNotice(null)
              reload()
            }}
          />
        </>
      }
    >
      <QueryBoundary
        state={visible}
        subject="policy proposal"
        empty={{ when: () => false, view: null }}
        onRetry={reload}
      >
        {(proposal) => (
          <PolicyProposalFacts
            proposal={proposal}
            mayManage={mayManage}
            rebasing={rebasing}
            refreshing={refreshing}
            notice={activeNotice}
            onRebase={() => void rebase(proposal)}
          />
        )}
      </QueryBoundary>
    </DetailPage>
  )
}

export function PolicyProposalFacts({
  proposal,
  mayManage = false,
  rebasing = false,
  refreshing = false,
  notice = null,
  onRebase,
}: {
  readonly proposal: CataloguePolicyProposal
  readonly mayManage?: boolean
  readonly rebasing?: boolean
  readonly refreshing?: boolean
  readonly notice?: ProposalRebaseNotice | null
  readonly onRebase?: () => void
}) {
  const stale = proposal.status === 'stale-base'
  const statusLabel = {
    'awaiting-activation': 'Awaiting activation',
    'stale-base': 'Based on an older revision',
    active: 'Active fleet revision',
    superseded: 'Activated, then superseded',
  }[proposal.status]
  const activatedRevision = proposal.activatedPolicyRevision
  return (
    <>
      {notice === null ? null : (
        <p
          role={notice.failed ? 'alert' : 'status'}
          className={
            notice.failed ? 'policy-revision__notice' : 'policy-editor__status'
          }
        >
          {notice.text}
        </p>
      )}
      <FactList
        items={[
          {
            label: 'Package',
            value: (
              <IdentifierCopy
                label="package identity"
                value={proposal.identity}
              />
            ),
          },
          {
            label: 'Draft status',
            value: (
              <Badge
                tone={
                  stale
                    ? 'warn'
                    : proposal.status === 'active'
                      ? 'success'
                      : 'neutral'
                }
              >
                {statusLabel}
              </Badge>
            ),
          },
          {
            label: 'Request ID',
            value: (
              <IdentifierCopy label="request ID" value={proposal.requestId} />
            ),
          },
          {
            label: 'Proposal ID',
            value: (
              <IdentifierCopy label="proposal ID" value={proposal.proposalId} />
            ),
          },
          {
            label: 'Based on',
            value: (
              <Link
                to={consoleHref('policy-revision', {
                  revision: String(proposal.baseRevision),
                })}
              >
                Revision {proposal.baseRevision}
              </Link>
            ),
          },
          ...(activatedRevision === null
            ? []
            : [
                {
                  label: 'Activated revision',
                  value: (
                    <Link
                      to={consoleHref('policy-revision', {
                        revision: String(activatedRevision),
                      })}
                    >
                      Revision {activatedRevision}
                    </Link>
                  ),
                },
              ]),
          {
            label: 'Proposed',
            value: (
              <Timestamp
                value={{ kind: 'unix-seconds', value: proposal.proposedAt }}
              />
            ),
          },
        ]}
      />
      <Panel>
        {stale ? (
          <div className="policy-proposal__stale">
            <p>
              Admission has changed since this draft was saved. The saved draft
              was not applied.
            </p>
            {mayManage ? (
              <Button
                variant="primary"
                disabled={rebasing || refreshing}
                onClick={onRebase}
              >
                {rebasing ? 'Rebasing draft…' : 'Rebase draft'}
              </Button>
            ) : null}
          </div>
        ) : null}
        <details>
          <summary>Stored policy draft</summary>
          <pre className="policy-proposal-payload">
            {JSON.stringify(proposal.payload, null, 2)}
          </pre>
        </details>
      </Panel>
    </>
  )
}
