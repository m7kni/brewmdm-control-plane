import type { DeviceTimelineItem } from '../../admin-api'

export type TimelineGroup = {
  readonly kind: DeviceTimelineItem['kind']
  readonly firstAt: string
  readonly lastAt: string
  readonly count: number
}

export function groupCheckIns(
  items: readonly DeviceTimelineItem[],
): TimelineGroup[] {
  const groups: TimelineGroup[] = []
  for (const item of items) {
    const previous = groups[groups.length - 1]
    if (item.kind === 'check-in' && previous?.kind === 'check-in') {
      groups[groups.length - 1] = {
        ...previous,
        lastAt: item.occurredAt,
        count: previous.count + 1,
      }
    } else {
      groups.push({
        kind: item.kind,
        firstAt: item.occurredAt,
        lastAt: item.occurredAt,
        count: 1,
      })
    }
  }
  return groups
}

export function chronologicalRange(
  firstAt: string,
  lastAt: string,
): readonly [string, string] {
  return Date.parse(firstAt) <= Date.parse(lastAt)
    ? [firstAt, lastAt]
    : [lastAt, firstAt]
}
