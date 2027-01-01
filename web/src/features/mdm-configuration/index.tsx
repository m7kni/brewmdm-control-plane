import { Timestamp } from '../../components/timestamp'
import type { ConfigurationSource, MDMConfigurationData } from './parser'
export { parseMDMConfiguration } from './parser'
export type { ConfigurationSource, MDMConfigurationData } from './parser'

function Source({ source }: { source: ConfigurationSource }) {
  return (
    <dl>
      <dt>Assignment</dt>
      <dd>{source.assignmentId}</dd>
      <dt>Revision: {source.revision}</dt>
      <dd>Authoring code: {source.authoringKind}</dd>
      <dt>Target</dt>
      <dd>
        {source.selectorKind === 'all-devices'
          ? 'All devices'
          : `${source.selectorKind === 'group' ? 'Group' : 'Device'}: ${source.selectorId}`}
      </dd>
      <dt>Selector revision: {source.selectorRevision ?? 'unavailable'}</dt>
      <dd>Group priority: {source.groupPriority ?? 'not recorded'}</dd>
      {source.groupPriorityRevision !== undefined && (
        <>
          <dt>Priority revision: {source.groupPriorityRevision}</dt>
          <dd>Recorded with this source</dd>
        </>
      )}
    </dl>
  )
}

export function MDMConfiguration({
  configuration,
  loading = false,
  error = false,
}: {
  configuration: MDMConfigurationData | null
  loading?: boolean
  error?: boolean
}) {
  if (loading)
    return (
      <section aria-label="MDM configuration" aria-busy="true">
        <p role="status">Loading configuration sources…</p>
      </section>
    )
  if (error)
    return (
      <section aria-label="MDM configuration">
        <p role="alert">
          Configuration sources could not be loaded. Device application is not
          established.
        </p>
      </section>
    )
  if (!configuration)
    return (
      <section aria-label="MDM configuration">
        <p>Configuration sources are unavailable.</p>
      </section>
    )
  const { entries, evaluation, withheld, conflicts } = configuration
  return (
    <section aria-label="MDM configuration">
      <h2>MDM configuration</h2>
      <p>
        Accepted sources are historical records, not a reconstruction from
        current group membership or priority.
      </p>
      <p>Accepted generation: {configuration.acceptedGeneration}</p>
      {configuration.status === 'unavailable' && (
        <p>Configuration sources are unavailable.</p>
      )}
      {(configuration.pending || configuration.status === 'pending') && (
        <p role="status">Pending: evaluation or delivery work remains.</p>
      )}
      <h3>Accepted entries</h3>
      {entries.length === 0 && (
        <p>No accepted entries are available in this response.</p>
      )}
      {entries.map((entry) => (
        <article key={entry.key}>
          <h4>{entry.name}</h4>
          <p>Configuration key: {entry.key}</p>
          <p>
            Desired: {entry.desired === 'present' ? 'present' : 'absent'}.
            Targeting:{' '}
            {entry.targeting === 'carried-forward'
              ? 'carried forward from an earlier evaluation'
              : 'live at acceptance'}
            .
          </p>
          <h5>Accepted source</h5>
          <Source source={entry.source} />
          <h5>Suppressed sources</h5>
          {entry.suppressedSources.length === 0 ? (
            <p>None recorded.</p>
          ) : (
            entry.suppressedSources.map((source, index) => (
              <Source key={`${source.assignmentId}-${index}`} source={source} />
            ))
          )}
          <h5>Delivery workflow</h5>
          {entry.delivery ? (
            <>
              <p>Desired route code: {entry.delivery.desiredRoute}</p>
              <p>Workflow code: {entry.delivery.transitionState}</p>
            </>
          ) : (
            <p>No delivery workflow recorded.</p>
          )}
          <p>
            Delivery workflow is not proof of device application, including
            acknowledgement or a workflow code named “effective”.
          </p>
          <p>
            Observed on device: unavailable. Authentication-bound profile
            evidence is unavailable; application or removal has not been
            established.
          </p>
        </article>
      ))}
      <h3>Latest evaluation</h3>
      {evaluation ? (
        <>
          <p>Evaluation code: {evaluation.status}</p>
          <p>
            Evaluation: {evaluation.id}; targeting code: {evaluation.targeting};
            evaluated at:{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: evaluation.evaluatedAt }}
            />
            .
          </p>
        </>
      ) : (
        <p>No evaluation is available.</p>
      )}
      <h3>Withheld changes</h3>
      {withheld.length === 0 && <p>None recorded.</p>}
      {withheld.map((item) => (
        <article key={`${item.key}-${item.kind}`}>
          <h4>{item.key}</h4>
          <p>
            Withheld {item.kind} since{' '}
            <Timestamp value={{ kind: 'rfc3339', value: item.withheldSince }} />
            .
          </p>
          {item.acceptedSource && (
            <>
              <h5>Accepted source</h5>
              <Source source={item.acceptedSource} />
            </>
          )}
          {item.candidateSource && (
            <>
              <h5>Candidate source</h5>
              <Source source={item.candidateSource} />
            </>
          )}
        </article>
      ))}
      <h3>Conflicts</h3>
      {conflicts.length === 0 && <p>None recorded.</p>}
      {conflicts.map((conflict) => (
        <article key={conflict.key}>
          <h4>{conflict.key}</h4>
          <p>Conflicting source claims; no winner is inferred here.</p>
          {conflict.claimants.map((source, index) => (
            <Source key={`${source.assignmentId}-${index}`} source={source} />
          ))}
        </article>
      ))}
    </section>
  )
}
