import { Link } from 'react-router'
import { useCapability } from '../../auth/CapabilityContext'
import { Badge, Timestamp } from '../../components'
import { consoleHref } from '../../lib/console-links'
import type { CodeOwnership } from './ownership-model.ts'

export { parseOwnership, type CodeOwnership } from './ownership-model.ts'

/** The row-sized form: state and drift only. OwnershipSummary has every fact. */
export function OwnershipBadge({
  ownership,
}: {
  readonly ownership: CodeOwnership | null
}) {
  if (ownership === null) return <span>Unmanaged</span>
  return (
    <span>
      <Badge tone={ownership.state === 'code-owned' ? 'neutral' : 'warn'}>
        {ownership.state === 'code-owned'
          ? 'Code-owned'
          : 'Ownership suspended'}
      </Badge>{' '}
      Drift: {ownership.drift}
    </span>
  )
}

export function OwnershipSummary({
  ownership,
}: {
  readonly ownership: CodeOwnership | null
}) {
  // The page shows the plan section only to someone who may prepare a plan.
  const canPlan = useCapability('fleet-config:plan')
  if (ownership === null) return <span>Unmanaged</span>
  return (
    <div>
      <Badge tone={ownership.state === 'code-owned' ? 'neutral' : 'warn'}>
        {ownership.state === 'code-owned'
          ? 'Code-owned'
          : 'Ownership suspended'}
      </Badge>
      <dl>
        <dt>Source revision</dt>
        <dd className="ui-machine-value">{ownership.sourceRevision}</dd>
        <dt>Last apply</dt>
        <dd>
          <Timestamp value={{ kind: 'rfc3339', value: ownership.lastApply }} />
        </dd>
        <dt>Applied by</dt>
        <dd title={ownership.userId ?? ownership.tokenId}>
          {ownership.userId === undefined
            ? 'API token'
            : (ownership.userName ?? 'Person (name unavailable)')}
        </dd>
        <dt>Drift</dt>
        <dd>{ownership.drift}</dd>
      </dl>
      {ownership.state === 'code-owned' ? (
        <p>
          Managed in code. Export the current configuration and review a fresh
          plan before applying changes.
          {canPlan ? (
            <>
              {' '}
              <Link to={`${consoleHref('settings-directory')}#git-plan`}>
                Plan changes from Git
              </Link>
            </>
          ) : null}
        </p>
      ) : (
        <p>
          Console edits are allowed. A fresh successful apply is required to
          resume code ownership.
        </p>
      )}
    </div>
  )
}
