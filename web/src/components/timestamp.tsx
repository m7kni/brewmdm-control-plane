import { createContext, useContext } from 'react'
import {
  relativeTimestamp,
  localTimestamp,
  utcTimestamp,
  epochSecondsToDate,
} from '../lib/timestamps'

export type TimestampValue =
  | { readonly kind: 'rfc3339'; readonly value: string }
  | { readonly kind: 'unix-seconds'; readonly value: number }

export type TimestampProps = {
  readonly value: TimestampValue
  readonly className?: string
  readonly now?: Date
  /** Keep the recorded offset and precision on evidence and deadline elements. */
  readonly preserveWireTime?: boolean
}

export const TableTime = createContext(false)
const rfc3339 =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u

export function Timestamp({
  value,
  className,
  now,
  preserveWireTime,
}: TimestampProps) {
  const table = useContext(TableTime)
  const date = timestampDate(value)
  if (date === null)
    return <span className={className}>Recorded time unavailable</span>

  const absolute = localTimestamp(date)
  const hover = utcTimestamp(date)
  const machineValueClassName = ['ui-machine-value', className]
    .filter(Boolean)
    .join(' ')
  return (
    <span className="ui-timestamp">
      <time
        className={machineValueClassName}
        dateTime={
          preserveWireTime && value.kind === 'rfc3339'
            ? value.value
            : date.toISOString()
        }
        title={hover}
      >
        {table ? relativeTimestamp(date, now) : absolute}
      </time>
      <span className="sr-only"> ({hover})</span>
    </span>
  )
}

function timestampDate(value: TimestampValue): Date | null {
  if (value.kind === 'unix-seconds') {
    if (!Number.isSafeInteger(value.value)) return null
    return validDate(epochSecondsToDate(value.value))
  }

  const match = rfc3339.exec(value.value)
  if (match === null || !validCalendarParts(match)) return null
  return validDate(new Date(value.value))
}

function validCalendarParts(match: RegExpExecArray): boolean {
  const year = Number(match[1])
  const month = Number(match[2])
  const day = Number(match[3])
  const hour = Number(match[4])
  const minute = Number(match[5])
  const second = Number(match[6])
  return (
    month >= 1 &&
    month <= 12 &&
    day >= 1 &&
    day <= new Date(Date.UTC(year, month, 0)).getUTCDate() &&
    hour <= 23 &&
    minute <= 59 &&
    second <= 59
  )
}

function validDate(value: Date): Date | null {
  return Number.isFinite(value.getTime()) && value.getUTCFullYear() <= 9999
    ? value
    : null
}
