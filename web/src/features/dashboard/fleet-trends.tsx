import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useId, useState } from 'react'
import { Link } from 'react-router'
import { EmptyState, Panel, Table, Timestamp } from '../../components'
import {
  trendDimensions,
  type FleetTrendRead,
  type TrendMetric,
} from './fleet-trends-api'

const metricLabels = {
  posture: 'Compliance posture',
  liveness: 'Device liveness',
  vulnerabilities: 'Open vulnerabilities',
} as const

const metricSources = {
  posture:
    'Compliance posture evaluations for eligible enrolled devices and active agent-only endpoints.',
  liveness:
    'Agent endpoint activity, classified with the liveness policy in effect on the recorded day.',
  vulnerabilities:
    'Each day uses one refresh and the fleet at capture time. If coverage is incomplete, the total stays unknown and any reported count is shown separately. An unrecorded day has no observation.',
} as const

type WindowDays = 30 | 90
type TrendDimension = {
  [Metric in TrendMetric]: keyof (typeof trendDimensions)[Metric]
}[TrendMetric]
type DailyRow = {
  readonly day: string
  readonly observedAt: string | undefined
} & Partial<Record<TrendDimension, FleetTrendRead['items'][number]>>

export function FleetTrends({
  metrics,
  read,
}: {
  readonly metrics: readonly [TrendMetric, ...TrendMetric[]]
  readonly read: FleetTrendRead | undefined
}) {
  const id = useId()
  const [selectedMetric, setSelectedMetric] = useState<TrendMetric>(metrics[0])
  const metric = metrics.includes(selectedMetric) ? selectedMetric : metrics[0]
  const [days, setDays] = useState<WindowDays>(30)
  if (read === undefined)
    return (
      <EmptyState
        title="Daily observations unavailable"
        description="The current read did not include daily history."
      />
    )
  return (
    <Panel>
      <h2 className="ui-panel__title">Daily trends</h2>
      <div className="dashboard-trend-controls">
        {metrics.length > 1 ? (
          <label htmlFor={`${id}-metric`}>
            Measure{' '}
            <NativeSelect
              id={`${id}-metric`}
              value={metric}
              onChange={(event) => {
                const selected = metrics.find(
                  (candidate) => candidate === event.target.value,
                )
                if (selected !== undefined) setSelectedMetric(selected)
              }}
            >
              {metrics.map((candidate) => (
                <NativeSelectOption key={candidate} value={candidate}>
                  {metricLabels[candidate]}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </label>
        ) : null}
        <label htmlFor={`${id}-days`}>
          Period{' '}
          <NativeSelect
            id={`${id}-days`}
            value={days}
            onChange={(event) => setDays(event.target.value === '90' ? 90 : 30)}
          >
            <NativeSelectOption value={30}>Last 30 days</NativeSelectOption>
            <NativeSelectOption value={90}>Last 90 days</NativeSelectOption>
          </NativeSelect>
        </label>
      </div>
      <p>{metricSources[metric]} Dates use UTC.</p>
      {metric === 'vulnerabilities' ? (
        <Link to="/software/vulnerabilities#reported-findings-trend">
          See counts reported by each refresh
        </Link>
      ) : null}
      <FleetTrendHistory
        title={metricLabels[metric]}
        metric={metric}
        read={read}
        days={days}
      />
    </Panel>
  )
}

function FleetTrendHistory({
  title,
  metric,
  read,
  days,
}: {
  readonly title: string
  readonly metric: TrendMetric
  readonly read: FleetTrendRead
  readonly days: WindowDays
}) {
  const { asOf, items } = read
  const cutoff = new Date(`${asOf}T00:00:00Z`)
  cutoff.setUTCDate(cutoff.getUTCDate() - days + 1)
  const since = cutoff.toISOString().slice(0, 10)
  const observations = items.filter(
    (item) => item.metric === metric && item.day >= since && item.day <= asOf,
  )
  const byDay = new Map<string, Map<string, (typeof items)[number]>>()
  let latest = ''
  for (const item of observations) {
    const row = byDay.get(item.day) ?? new Map<string, (typeof items)[number]>()
    row.set(item.dimension, item)
    byDay.set(item.day, row)
    if (item.day > latest) latest = item.day
  }
  const dimensions = Object.entries(trendDimensions[metric]) as [
    TrendDimension,
    string,
  ][]
  const cursor = new Date(`${asOf}T00:00:00Z`)
  const rows = Array.from({ length: days }, (): DailyRow => {
    const day = cursor.toISOString().slice(0, 10)
    cursor.setUTCDate(cursor.getUTCDate() - 1)
    const observations = byDay.get(day)
    return {
      ...Object.fromEntries(observations ?? []),
      day,
      observedAt: observations?.values().next().value?.observedAt,
    }
  })

  return (
    <>
      {observations.length === 0 ? (
        <EmptyState
          title="No daily observations"
          description="No count was recorded for this measure in the selected period."
        />
      ) : (
        <>
          {latest !== asOf ? (
            <p role="status">
              Latest observation is from a previous UTC day ({latest}).
            </p>
          ) : null}
          <div
            className="dashboard-trends"
            aria-label="Daily counts from oldest to newest"
          >
            {dimensions.map(([key, label]) => {
              const peak = Math.max(
                1,
                ...rows.map((row) => row[key]?.count ?? 0),
              )
              const last = rows.find((row) => row[key] !== undefined)
              return (
                <div className="dashboard-trend" key={key}>
                  <span>{label}</span>
                  <svg
                    viewBox="0 0 360 36"
                    preserveAspectRatio="none"
                    role="img"
                    aria-label={label + ' by UTC day'}
                  >
                    {[...rows].reverse().map((row, index) => {
                      const count = row[key]?.count
                      const step = 360 / days
                      const height =
                        count == null
                          ? 2
                          : count === 0
                            ? 3
                            : 4 + (count / peak) * 32
                      const state =
                        count === undefined
                          ? 'Not observed'
                          : count === null
                            ? 'Unknown'
                            : String(count)
                      return (
                        <rect
                          key={row.day}
                          x={index * step}
                          y={36 - height}
                          width={step - 1}
                          height={height}
                          className={
                            count === undefined
                              ? 'dashboard-trend__missing'
                              : count === null
                                ? 'dashboard-trend__unknown'
                                : undefined
                          }
                        >
                          <title>{row.day + ' · ' + state}</title>
                        </rect>
                      )
                    })}
                  </svg>
                  <span>
                    {last ? (
                      <>
                        <strong>{last[key]?.count ?? 'Unknown'}</strong> ·{' '}
                        {last.day}
                      </>
                    ) : (
                      'Not observed'
                    )}
                  </span>
                </div>
              )
            })}
          </div>
          <p className="dashboard-panel__description">
            Oldest to newest. Each row uses its own scale and shows its last
            recorded value. Grey marks mean missing days. Amber marks mean
            unknown counts.
          </p>
          <details className="dashboard-breakdowns">
            <summary>Daily counts and source times ({days} days)</summary>
            <Table
              caption={`${title} by UTC day`}
              rows={rows}
              rowKey={(row) => row.day}
              columns={[
                { key: 'day', header: 'UTC day', render: (row) => row.day },
                ...dimensions.map(([key, label]) => ({
                  key,
                  header: label,
                  render: (row: DailyRow) => {
                    const item = row[key]
                    if (item === undefined) return 'Not observed'
                    if (item.count !== null) return item.count
                    if (item.reportedCount === undefined)
                      return 'Unknown (no evidence)'
                    return `Unknown (${item.reportedCount} reported)`
                  },
                })),
                {
                  key: 'observedAt',
                  header: 'Recorded at',
                  render: (row) =>
                    row.observedAt === undefined ? (
                      'Not observed'
                    ) : (
                      <Timestamp
                        value={{ kind: 'rfc3339', value: row.observedAt }}
                      />
                    ),
                },
              ]}
            />
          </details>
        </>
      )}
    </>
  )
}
