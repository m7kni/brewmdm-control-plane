import type { Kind, Workload } from './cohort-api'

const kindLabels: Readonly<Record<Kind, string>> = {
  profile: 'Profile',
  declaration: 'Declaration',
  app: 'Application',
  'update-policy': 'Update policy',
}

const roleLabels: Readonly<Record<string, string>> = {
  laptop: 'Laptop',
  server: 'Unattended server',
}

export function kindLabel(kind: Kind): string {
  return kindLabels[kind]
}

/**
 * The payload an assigned workload is compared as for overlapping settings; an
 * application sets none. An update policy is a declaration.
 */
export function overlapPayloadKind(
  kind: Kind,
): 'declaration' | 'profile' | null {
  if (kind === 'app') return null
  return kind === 'profile' ? 'profile' : 'declaration'
}

/** The enrolment profile role a workload is limited to, in words. */
export function rolesLabel(roles: readonly string[]): string {
  if (roles.length === 0) return 'All classified profiles'
  return roles.map((role) => roleLabels[role] ?? role).join(', ')
}

/** A source named for an owner; one the sources read did not list says so. */
export function sourceName(
  sources: readonly { readonly id: string; readonly name: string }[],
  id: string,
): { readonly name: string; readonly listed: boolean } {
  const source = sources.find((candidate) => candidate.id === id)
  return source === undefined
    ? { name: 'Unlisted source', listed: false }
    : { name: source.name, listed: true }
}

/** Group names for a list of identifiers; an unlisted group is counted, never shown raw. */
export function groupNamesLabel(
  groups: readonly { readonly id: string; readonly name: string }[],
  ids: readonly string[],
): string {
  if (ids.length === 0) return 'None'
  const names = new Map(groups.map((group) => [group.id, group.name]))
  const known = ids.flatMap((id) => {
    const name = names.get(id)
    return name === undefined ? [] : [name]
  })
  const unlisted = ids.length - known.length
  return [...known, ...(unlisted === 0 ? [] : [`${unlisted} unlisted`])].join(
    ', ',
  )
}

/** Per-device exceptions as counts, for the proposal table. */
export function exceptionsLabel(exceptions: Workload['exceptions']): string {
  const values = Object.values(exceptions)
  const included = values.filter(Boolean).length
  const excluded = values.length - included
  if (values.length === 0) return 'None'
  return [
    included === 0 ? '' : `${included} always included`,
    excluded === 0 ? '' : `${excluded} always excluded`,
  ]
    .filter(Boolean)
    .join(', ')
}

/** "observationUnknown" reads "Observation unknown". */
export function countLabel(key: string): string {
  const words = key.replace(/([A-Z])/gu, ' $1').toLowerCase()
  return words.charAt(0).toUpperCase() + words.slice(1)
}

/** Keep duplicate picker labels distinguishable without displaying a full ID. */
export function distinctTargetLabels(
  items: readonly { readonly id: string; readonly label: string }[],
): Map<string, string> {
  const counts = new Map<string, number>()
  for (const { label } of items) {
    const key = label.trim().toLowerCase()
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return new Map(
    items.map(({ id, label }) => [
      id,
      (counts.get(label.trim().toLowerCase()) ?? 0) > 1
        ? `${label} · Ref ${id.slice(-8)}`
        : label,
    ]),
  )
}
