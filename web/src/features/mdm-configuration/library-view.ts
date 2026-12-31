import type { BuilderSummary } from '../mdm-declarations/builder-api'
import type { TableSort, TableSortDirection } from '../../components'
import type { LibraryItem, LibraryWord } from './builder-client'
import {
  displayName,
  kindFilters,
  kindText,
  matchesKind,
  matchesSearch,
  type KindFilter,
} from './library-presentation'

export type LibrarySortKey = 'name' | 'kind' | 'state' | 'updated'

export interface LibraryView {
  readonly search: string
  readonly kind: KindFilter
  readonly state: LibraryWord | null
  readonly sort: TableSort<LibrarySortKey>
}

export const stateFilters: readonly LibraryWord[] = [
  'FAIL',
  'WARN',
  'OK',
  'INFO',
  'RETIRED',
]

const sortKeys: readonly LibrarySortKey[] = ['name', 'kind', 'state', 'updated']

export function libraryViewFromParameters(
  parameters: URLSearchParams,
): LibraryView {
  const kind = parameters.get('kind')
  const state = parameters.get('state')
  const sort = parameters.get('sort')
  return {
    search: parameters.get('search') ?? '',
    kind:
      kindFilters.find((candidate) => candidate.toLowerCase() === kind) ??
      'All',
    state:
      stateFilters.find((candidate) => candidate.toLowerCase() === state) ??
      null,
    sort: {
      key: sortKeys.find((candidate) => candidate === sort) ?? 'state',
      direction:
        parameters.get('direction') === 'desc' ? 'descending' : 'ascending',
    },
  }
}

/** The address for a view; every parameter the list does not own is kept. */
export function libraryViewParameters(
  current: URLSearchParams,
  view: LibraryView,
): URLSearchParams {
  const next = new URLSearchParams(current)
  const set = (name: string, value: string | null) => {
    if (value === null || value === '') next.delete(name)
    else next.set(name, value)
  }
  set('search', view.search)
  set('kind', view.kind === 'All' ? null : view.kind.toLowerCase())
  set('state', view.state === null ? null : view.state.toLowerCase())
  set('sort', view.sort.key === 'state' ? null : view.sort.key)
  set('direction', view.sort.direction === 'descending' ? 'desc' : null)
  return next
}

function sortText(item: LibraryItem, key: 'name' | 'kind'): string {
  if (key === 'name') return displayName(item)
  const kind = kindText(item)
  return `${kind.main} ${kind.sub ?? ''}`
}

export function libraryRows(
  items: readonly LibraryItem[],
  view: LibraryView,
  platforms?: ReadonlyMap<LibraryItem, string>,
): readonly LibraryItem[] {
  const shown = items.filter(
    (item) =>
      matchesKind(item, view.kind) &&
      (matchesSearch(item, view.search) ||
        platforms
          ?.get(item)
          ?.toLowerCase()
          .includes(view.search.trim().toLowerCase())) &&
      (view.state === null || item.worst === view.state),
  )
  const { key, direction } = view.sort
  // Keep the server's worst-first order for the state sort.
  if (key !== 'state')
    shown.sort((left, right) =>
      key === 'updated'
        ? Date.parse(left.updatedAt) - Date.parse(right.updatedAt)
        : sortText(left, key).localeCompare(sortText(right, key)),
    )
  return direction === 'ascending' ? shown : shown.reverse()
}

const orderText: Readonly<
  Record<LibrarySortKey, Readonly<Record<TableSortDirection, string>>>
> = {
  state: { ascending: 'worst first', descending: 'worst last' },
  name: { ascending: 'by name', descending: 'by name, reversed' },
  kind: { ascending: 'by kind', descending: 'by kind, reversed' },
  updated: { ascending: 'oldest first', descending: 'newest first' },
}

export function libraryCountText(
  shown: number,
  total: number,
  sort: TableSort<LibrarySortKey>,
): string {
  return `${shown} of ${total}, ${orderText[sort.key][sort.direction]}`
}

// A multi-payload profile must support a platform across every payload.
// Missing metadata is not evidence of a platform. The server still checks
// versions, channels, individual keys and each enrolment at assignment.
export function schemaPlatforms(
  items: readonly LibraryItem[],
  types: readonly BuilderSummary[],
): ReadonlyMap<LibraryItem, string> {
  const supported = new Map(
    types.map((type) => [
      type.family + ':' + type.payloadType,
      new Set(
        type.support
          .filter((row) => row.Introduced && row.Introduced !== 'n/a')
          .map((row) => row.OS),
      ),
    ]),
  )
  const result = new Map<LibraryItem, string>()
  for (const item of items) {
    const payloads = item.kind === 'profile' ? item.payloadTypes : [item.type]
    const sets = payloads.map((type) => supported.get(item.kind + ':' + type))
    const first = sets[0]
    if (!first) continue
    const common = [...first]
      .filter((os) => sets.every((set) => set?.has(os)))
      .map((os) => (os === 'iOS' ? 'iOS/iPadOS' : os))
    if (common.length > 0) result.set(item, common.join(', '))
  }
  return result
}
