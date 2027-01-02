import { Button, Input } from '@m7kni/ui'
import { useEffect, useId, useState, type FormEvent } from 'react'
import type { DashboardAttentionItem } from './DashboardPage'

interface Snooze {
  readonly until: string
  readonly count: number
  readonly priority: number
  readonly severity: number
  readonly revision?: string
  readonly urgency?: number
}

type Snoozes = Record<string, Snooze>

const severity: Record<DashboardAttentionItem['tone'], number> = {
  neutral: 0,
  info: 1,
  warn: 2,
  danger: 3,
}

function localDate(value: Date) {
  return `${value.getFullYear()}-${String(value.getMonth() + 1).padStart(2, '0')}-${String(value.getDate()).padStart(2, '0')}`
}

function validDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(value))
    return false
  return localDate(new Date(`${value}T00:00`)) === value
}

function storedSnoozes(key: string | null): Snoozes {
  if (key === null || typeof window === 'undefined') return {}
  try {
    const raw: unknown = JSON.parse(window.localStorage.getItem(key) ?? '{}')
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return {}
    return Object.fromEntries(
      Object.entries(raw).filter(
        ([, entry]) =>
          entry &&
          validDate(entry.until) &&
          Number.isSafeInteger(entry.count) &&
          entry.count >= 0 &&
          Number.isSafeInteger(entry.priority) &&
          Number.isSafeInteger(entry.severity) &&
          (entry.revision === undefined ||
            typeof entry.revision === 'string') &&
          (entry.urgency === undefined ||
            (Number.isSafeInteger(entry.urgency) && entry.urgency > 0)),
      ),
    )
  } catch {
    return {}
  }
}

function worsened(item: DashboardAttentionItem, record: Snooze) {
  return (
    item.count > record.count ||
    item.priority < record.priority ||
    severity[item.tone] > record.severity ||
    (item.snoozeUrgency ?? 0) > (record.urgency ?? 0) ||
    (item.snoozeRevision !== undefined &&
      item.snoozeRevision !== record.revision)
  )
}

export function useWorkQueueSnoozes(
  operator: string | null,
  now: Date,
  items: readonly DashboardAttentionItem[],
) {
  const key = operator === null ? null : `brewmdm.home.snoozes.v1:${operator}`
  const [saved, setSaved] = useState(() => ({
    key,
    snoozes: storedSnoozes(key),
    persist: false,
  }))
  const snoozes = saved.key === key ? saved.snoozes : storedSnoozes(key)
  const today = localDate(now)
  const tomorrow = new Date(now)
  tomorrow.setDate(tomorrow.getDate() + 1)
  const active = new Map(items.map((item) => [item.title, item]))
  const entries = Object.entries(snoozes)
  const current = entries.filter(([title, record]) => {
    const item = active.get(title)
    return (
      record.until > today && (item === undefined || !worsened(item, record))
    )
  })
  const pruned = current.length !== entries.length
  // Remove expired or worsened work before the queue renders, even when
  // browser storage is unavailable. The storage effect persists that decision.
  if (saved.key !== key || pruned) {
    setSaved({
      key,
      snoozes: pruned ? Object.fromEntries(current) : snoozes,
      persist: pruned,
    })
  }
  useEffect(() => {
    if (saved.key === null || !saved.persist) return
    try {
      window.localStorage.setItem(saved.key, JSON.stringify(saved.snoozes))
    } catch {
      // This visit retains the choice if persistent storage is unavailable.
    }
  }, [saved])
  const save = (next: Snoozes) => {
    if (key !== null) setSaved({ key, snoozes: next, persist: true })
  }
  return {
    enabled: key !== null,
    min: localDate(tomorrow),
    hidden(item: DashboardAttentionItem) {
      const record = Object.hasOwn(snoozes, item.title)
        ? snoozes[item.title]
        : undefined
      return !item.emergencyEventId &&
        record !== undefined &&
        record.until > today &&
        !worsened(item, record)
        ? record
        : undefined
    },
    hide(item: DashboardAttentionItem, until: string) {
      if (item.emergencyEventId || !validDate(until) || until <= today) return
      save({
        ...snoozes,
        [item.title]: {
          until,
          count: item.count,
          priority: item.priority,
          severity: severity[item.tone],
          ...(item.snoozeRevision === undefined
            ? {}
            : { revision: item.snoozeRevision }),
          ...(item.snoozeUrgency === undefined
            ? {}
            : { urgency: item.snoozeUrgency }),
        },
      })
    },
    show(item: DashboardAttentionItem) {
      const next = { ...snoozes }
      delete next[item.title]
      save(next)
    },
  }
}

export function SnoozeWork({
  item,
  min,
  hide,
}: {
  readonly item: DashboardAttentionItem
  readonly min: string
  readonly hide: (item: DashboardAttentionItem, until: string) => void
}) {
  const [open, setOpen] = useState(false)
  const [until, setUntil] = useState(min)
  const dateId = useId()
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    hide(item, until)
  }
  return open ? (
    <form className="dashboard-snooze" onSubmit={submit}>
      <label htmlFor={dateId}>Hidden until</label>
      <Input
        id={dateId}
        type="date"
        required
        min={min}
        value={until}
        onChange={(event) => setUntil(event.target.value)}
      />
      <Button type="submit" size="sm" variant="secondary">
        Hide until date
      </Button>
      <Button
        type="button"
        size="sm"
        variant="secondary"
        onClick={() => setOpen(false)}
      >
        Cancel
      </Button>
    </form>
  ) : (
    <Button
      type="button"
      size="sm"
      variant="secondary"
      aria-label={`Snooze ${item.title}`}
      onClick={() => setOpen(true)}
    >
      Snooze
    </Button>
  )
}
