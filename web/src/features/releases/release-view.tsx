import {
  Badge,
  Button,
  Table,
  Timestamp,
  IdentifierCopy,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  aggregateFailureRatio,
  failureCausePresentation,
  failureRatioPresentation,
  releaseRollup,
  releaseStatePresentation,
  ringName,
  rolloutRings,
} from './release-presentation'
import { EndpointUpdateVariantBadge } from '../endpoint-update-variant'
import type {
  ReleaseDetailV1,
  ReleaseSort,
  ReleaseSummaryV1,
} from './releases-api'

export function ReleaseRingBreakdown({
  release,
}: {
  readonly release: ReleaseSummaryV1
}) {
  return (
    <div
      className="release-rings"
      aria-label={`Rollout rings for release ${release.version}`}
    >
      {rolloutRings.map((name) => {
        const ring = release.rings[name]
        return (
          <section
            className="release-ring"
            key={name}
            aria-label={`${ringName(name)} ring`}
          >
            <div className="release-ring__heading">
              <h3>{ringName(name)}</h3>
              <Badge
                dot
                tone={
                  ring.state === 'halted'
                    ? 'danger'
                    : ring.state === 'complete'
                      ? 'success'
                      : 'neutral'
                }
              >
                {ringName(name)} ring: {releaseStatePresentation(ring.state)}
              </Badge>
            </div>
            <dl className="release-ring__counts">
              <div>
                <dt>Assigned</dt>
                <dd>{ring.counts.assigned} assigned</dd>
              </div>
              <div>
                <dt>Staged</dt>
                <dd>{ring.counts.staged} staged</dd>
              </div>
              <div>
                <dt>Applied</dt>
                <dd>{ring.counts.applied} applied</dd>
              </div>
              <div>
                <dt>Failed</dt>
                <dd>{ring.counts.failed} failed</dd>
              </div>
            </dl>
            <p className="release-ring__ratio">
              Failure ratio {failureRatioPresentation(ring.failureRatio)}
            </p>
            <p className="release-ring__ratio">
              {ring.stuckCount} stuck assignment
              {ring.stuckCount === 1 ? '' : 's'}; assigned without a refusal are
              quiet.
            </p>
            <CauseBreakdown
              label="Terminal failures"
              values={ring.terminalFailureCauses}
            />
            <CauseBreakdown
              label="Last refusals"
              values={ring.lastRefusalCauses}
            />
          </section>
        )
      })}
    </div>
  )
}

function CauseBreakdown({
  label,
  values,
}: {
  readonly label: string
  readonly values: ReleaseSummaryV1['rings']['canary']['terminalFailureCauses']
}) {
  if (values.length === 0)
    return <p className="release-ring__ratio">{label}: none</p>
  return (
    <p className="release-ring__ratio">
      {label}:{' '}
      {values
        .map(
          (entry) =>
            `${failureCausePresentation(entry.cause)} (${entry.count})`,
        )
        .join(', ')}
    </p>
  )
}

export function ReleaseActions({
  release,
  mayManage,
  busy,
  onPromote,
  onHalt,
}: {
  readonly release: ReleaseSummaryV1
  readonly mayManage: boolean
  readonly busy: boolean
  readonly onPromote: () => void
  readonly onHalt: () => void
}) {
  if (!mayManage || release.state !== 'active') return null
  return (
    <div className="release-actions">
      <Button variant="primary" onClick={onPromote} disabled={busy}>
        Promote release
      </Button>
      <Button variant="destructive" onClick={onHalt} disabled={busy}>
        Halt release
      </Button>
    </div>
  )
}

const columns: readonly TableColumn<ReleaseSummaryV1, ReleaseSort>[] = [
  {
    key: 'version',
    header: 'Version',
    sortKey: 'version',
    primary: true,
    render: (release) => <span>{release.version}</span>,
  },
  {
    key: 'endpointUpdateVariant',
    header: 'Agent update variant',
    render: (release) => (
      <EndpointUpdateVariantBadge variant={release.endpointUpdateVariant} />
    ),
  },
  {
    key: 'state',
    header: 'Status',
    render: (release) => {
      const rollup = releaseRollup(release)
      return (
        <Badge
          dot
          tone={
            rollup.state === 'complete'
              ? 'success'
              : rollup.state === 'halted'
                ? 'danger'
                : rollup.state === 'active'
                  ? 'info'
                  : 'neutral'
          }
        >
          Release: {rollup.label}
        </Badge>
      )
    },
  },
  {
    key: 'createdAt',
    header: 'Created',
    sortKey: 'createdAt',
    initialDirection: 'descending',
    render: (release) => (
      <Timestamp value={{ kind: 'rfc3339', value: release.createdAt }} />
    ),
  },
  {
    key: 'id',
    header: 'Failure ratio',
    render: (release) =>
      failureRatioPresentation(aggregateFailureRatio(release)),
  },
]

export function ReleasesTable({
  items,
  sort,
  busy,
  onSortChange,
}: {
  readonly items: readonly ReleaseSummaryV1[]
  readonly sort: TableSort<ReleaseSort>
  readonly busy: boolean
  readonly onSortChange: (sort: TableSort<ReleaseSort>) => void
}) {
  return (
    <Table
      caption="Agent update releases"
      columns={columns}
      rows={items}
      rowKey={(release) => release.id}
      sort={sort}
      busy={busy}
      onSortChange={onSortChange}
      rowHref={(release) =>
        `/activity/releases/${encodeURIComponent(release.id)}`
      }
      stickyHeader
      layout="cards"
    />
  )
}

export function ReleaseTransitionHistory({
  release,
}: {
  readonly release: ReleaseDetailV1
}) {
  if (release.transitionHistory.length === 0)
    return (
      <p className="release-history__empty">
        No transitions have been recorded. The canary ring is active.
      </p>
    )
  return (
    <ol className="release-history">
      {release.transitionHistory.map((entry, index) => (
        <li key={`${entry.occurredAt}-${entry.ring}-${index}`}>
          <p>
            <strong>{ringName(entry.ring)}</strong>:{' '}
            {releaseStatePresentation(entry.fromState)} to{' '}
            {releaseStatePresentation(entry.toState)}
          </p>
          <p>
            {reasonPresentation(entry.reason)} ·{' '}
            <Timestamp value={{ kind: 'rfc3339', value: entry.occurredAt }} />
          </p>
          {entry.actorUserId === null ? (
            <p>Recorded automatically by the rollout safety rule.</p>
          ) : (
            <p>
              Recorded by user{' '}
              <IdentifierCopy
                variant="ghost"
                label="user ID"
                value={entry.actorUserId}
              />
              .
            </p>
          )}
        </li>
      ))}
    </ol>
  )
}

function reasonPresentation(
  reason: ReleaseDetailV1['transitionHistory'][number]['reason'],
): string {
  switch (reason) {
    case 'manual-promotion':
      return 'Manual promotion'
    case 'manual-halt':
      return 'Manual halt'
    case 'automatic-failure-threshold':
      return 'Automatic failure-ratio halt'
  }
}
