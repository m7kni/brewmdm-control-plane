import { relativeTimestamp } from '../lib/timestamps'

export type TimestampValue =
  | { readonly kind: 'rfc3339'; readonly value: string }
  | { readonly kind: 'unix-seconds'; readonly value: number }

export type TimestampProps = {
  readonly value: TimestampValue
  readonly className?: string
  readonly now?: Date
}

const viewerTimestamp = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium',
  timeStyle: 'short',
})
const rfc3339 =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u

export function Timestamp({ value, className, now }: TimestampProps) {
  const date = timestampDate(value)
  if (date === null)
    return <span className={className}>Recorded time unavailable</span>

  const absolute = viewerTimestamp.format(date)
  const relative = relativeTimestamp(date, now)
  const machineValueClassName = ['ui-machine-value', className]
    .filter(Boolean)
    .join(' ')
  return (
    <span className="ui-timestamp">
      <time
        className={machineValueClassName}
        dateTime={date.toISOString()}
        title={absolute}
      >
        {relative}
      </time>
      <span className="sr-only"> ({absolute})</span>
    </span>
  )
}

function timestampDate(value: TimestampValue): Date | null {
  if (value.kind === 'unix-seconds') {
    if (!Number.isSafeInteger(value.value)) return null
    return validDate(new Date(value.value * 1000))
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
  return Number.isFinite(value.getTime()) ? value : null
}
