import type { MDMDeclarativeChannel } from '../../admin-api'
import { Panel, Timestamp } from '../../components'

export function isMigrationProgressPath(path: string): boolean {
  return (
    path === 'migration-assistant.state' ||
    path === 'migration-assistant.report'
  )
}
const counts = [
  'completedDataSize',
  'totalDataSize',
  'completedFileCount',
  'totalFileCount',
] as const
const times = ['startTime', 'completionTime'] as const
function progress(
  value: unknown,
  path: string,
): Record<string, unknown> | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return null
  const v = value as Record<string, unknown>
  if (
    !['observed', 'invalid', 'unknown', 'stale'].includes(String(v.status)) ||
    Object.keys(v).some(
      (k) =>
        !['status', 'state', ...counts, ...times, 'errorCount'].includes(k),
    )
  )
    return null
  if (v.status !== 'observed' && Object.keys(v).length !== 1) return null
  if (
    path === 'migration-assistant.state' &&
    (Object.keys(v).some((k) => k !== 'status' && k !== 'state') ||
      (v.status === 'observed' && typeof v.state !== 'string'))
  )
    return null
  if (path === 'migration-assistant.report' && v.state !== undefined)
    return null
  if (
    v.state !== undefined &&
    ![
      'waiting',
      'migrating',
      'completed',
      'failed',
      'cancelled',
      'unknown',
    ].includes(String(v.state))
  )
    return null
  if (
    counts.some(
      (k) =>
        v[k] !== undefined &&
        (typeof v[k] !== 'string' || !/^\d+$/u.test(v[k])),
    )
  )
    return null
  if (
    times.some(
      (k) =>
        v[k] !== undefined &&
        (typeof v[k] !== 'string' || !Number.isFinite(Date.parse(v[k]))),
    )
  )
    return null
  if (
    v.errorCount !== undefined &&
    (typeof v.errorCount !== 'number' ||
      !Number.isSafeInteger(v.errorCount) ||
      v.errorCount < 0)
  )
    return null
  return v
}
export function MigrationProgressPanel({
  channel,
}: {
  readonly channel: MDMDeclarativeChannel
}) {
  return (
    <Panel>
      <h3>Migration Assistant progress</h3>
      <p>
        Device-reported observations, not assignment or delivery proof. Each
        item retains its own report receipt time. The report describes a
        completed migration; it is not itself a live-progress or success
        assertion. User identifiers and diagnostic descriptions are omitted.
      </p>
      {['migration-assistant.state', 'migration-assistant.report'].map(
        (path) => {
          const fact = channel.statusFacts.find((f) => f.path === path)
          const value = fact ? progress(fact.value, path) : null
          const status = !fact ? 'unreported' : (value?.status ?? 'invalid')
          return (
            <section key={path}>
              <h4>
                {path === 'migration-assistant.state'
                  ? 'Migration state'
                  : 'Migration report'}
              </h4>
              <p>Observation: {String(status)}</p>
              {fact ? (
                <p>
                  Report received:{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: fact.observedAt }}
                  />
                </p>
              ) : null}
              {status === 'stale' ? (
                <p>
                  Not current for this authentication generation; prior progress
                  is withheld.
                </p>
              ) : status === 'invalid' ? (
                <p>
                  Invalid or reported unavailable. No retained progress has been
                  substituted.
                </p>
              ) : null}
              {value?.status === 'observed' ? (
                <dl>
                  {typeof value.state === 'string' ? (
                    <>
                      <dt>Reported state</dt>
                      <dd>{value.state}</dd>
                    </>
                  ) : null}
                  {counts
                    .filter((k) => value[k] !== undefined)
                    .map((k) => (
                      <div key={k}>
                        <dt>
                          {
                            {
                              completedDataSize: 'Completed data size',
                              totalDataSize: 'Total data size',
                              completedFileCount: 'Completed file count',
                              totalFileCount: 'Total file count',
                            }[k]
                          }
                        </dt>
                        <dd>{String(value[k])}</dd>
                      </div>
                    ))}
                  {times
                    .filter((k) => typeof value[k] === 'string')
                    .map((k) => (
                      <div key={k}>
                        <dt>
                          {k === 'startTime'
                            ? 'Migration started'
                            : 'Migration completed'}
                        </dt>
                        <dd>
                          <Timestamp
                            value={{ kind: 'rfc3339', value: String(value[k]) }}
                          />
                        </dd>
                      </div>
                    ))}
                  {typeof value.errorCount === 'number' ? (
                    <>
                      <dt>Reported error count</dt>
                      <dd>{value.errorCount}</dd>
                    </>
                  ) : null}
                </dl>
              ) : null}
            </section>
          )
        },
      )}
    </Panel>
  )
}
