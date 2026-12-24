import { ConsoleAPIError } from '../../lib/console-api-error.ts'

export const trendDimensions = {
  posture: {
    compliant: 'Compliant',
    'non-compliant': 'Non-compliant',
    stale: 'Stale evidence',
    unknown: 'Unknown',
    'evaluation-error': 'Evaluation error',
  },
  liveness: {
    current: 'Current',
    stale: 'Stale',
    'never-seen': 'Never seen',
    retired: 'Retired',
  },
  vulnerabilities: { open: 'Open findings' },
} as const

export type TrendMetric = keyof typeof trendDimensions

interface FleetTrendObservation {
  readonly day: string
  readonly metric: TrendMetric
  readonly dimension: string
  readonly count: number | null
  readonly observedAt: string
  readonly reportedCount: number | undefined
}

export interface FleetTrendRead {
  readonly asOf: string
  readonly items: readonly FleetTrendObservation[]
}

export function parseFleetTrendRead(
  value: unknown,
  allowedMetrics: readonly TrendMetric[],
): FleetTrendRead {
  const record = exact(value, ['asOf', 'items'])
  const { asOf, items } = record
  if (!dayString(asOf) || !Array.isArray(items))
    throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  return {
    asOf,
    items: items.map((value: unknown) => {
      const row = exact(
        value,
        ['day', 'metric', 'dimension', 'count', 'observedAt'],
        ['completeness', 'reportedCount'],
      )
      const {
        day,
        metric,
        dimension,
        count,
        observedAt,
        completeness,
        reportedCount,
      } = row
      if (
        !dayString(day) ||
        day > asOf ||
        (metric !== 'posture' &&
          metric !== 'liveness' &&
          metric !== 'vulnerabilities') ||
        !allowedMetrics.includes(metric) ||
        typeof dimension !== 'string' ||
        !Object.hasOwn(trendDimensions[metric], dimension) ||
        (count !== null && !findingCount(count)) ||
        typeof observedAt !== 'string' ||
        !observedAt.startsWith(`${day}T`) ||
        !observedAt.endsWith('Z') ||
        !Number.isFinite(Date.parse(observedAt))
      )
        throw ConsoleAPIError.invalidResponse()
      const reported = Object.hasOwn(row, 'reportedCount')
      switch (completeness) {
        case undefined:
          if (count === null || reported || Object.hasOwn(row, 'completeness'))
            throw ConsoleAPIError.invalidResponse()
          break
        case 'complete':
          if (
            metric !== 'vulnerabilities' ||
            count === null ||
            count !== reportedCount
          )
            throw ConsoleAPIError.invalidResponse()
          break
        case 'partial':
          if (
            metric !== 'vulnerabilities' ||
            count !== null ||
            !findingCount(reportedCount)
          )
            throw ConsoleAPIError.invalidResponse()
          break
        case 'missing':
          if (metric !== 'vulnerabilities' || count !== null || reported)
            throw ConsoleAPIError.invalidResponse()
          break
        default:
          throw ConsoleAPIError.invalidResponse()
      }
      const key = `${day}/${metric}/${dimension}`
      if (seen.has(key)) throw ConsoleAPIError.invalidResponse()
      seen.add(key)
      return {
        day,
        metric,
        dimension,
        count,
        observedAt,
        reportedCount: findingCount(reportedCount) ? reportedCount : undefined,
      }
    }),
  }
}

function findingCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function exact(
  value: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (
    value === null ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    !keys.every((key) => Object.hasOwn(value, key)) ||
    Object.keys(value).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    )
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return value as Record<string, unknown>
}

function dayString(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value))
    return false
  const time = new Date(`${value}T00:00:00Z`)
  return Number.isFinite(time.getTime()) && time.toISOString().startsWith(value)
}
