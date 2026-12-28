import { createBrewfilesApi } from '../brewfiles/brewfiles-api'
import { readLibrary, type Library } from '../mdm-configuration/builder-client'
import type {
  DeviceGroupRevision,
  DeviceGroupsAPI,
} from '../fleet/device-groups-api'
import { loadChoices } from '../mdm-cohorts/cohort-api'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { exactKeys } from '../../lib/wire-json'
import {
  assignedItemsByGroup,
  isAssignedItemKind,
  isAssignedItemRelation,
  type AssignedItem,
} from './group-model'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface AssignedItemsResult {
  readonly items: readonly AssignedItem[]
  readonly restricted: boolean
  readonly truncated: boolean
}

type GroupRequestOptions = {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
}

async function requestGroup(
  path: string,
  method: 'GET' | 'DELETE',
  options: GroupRequestOptions,
  expectedRevision?: number,
): Promise<Response> {
  const cookies = options.cookies?.() ?? document.cookie
  const csrf = readCSRFCookie(cookies)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await (options.fetch ?? fetch)(path, {
    method,
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    headers: {
      'X-CSRF-Token': csrf,
      ...(expectedRevision === undefined
        ? {}
        : { 'If-Match': `"${expectedRevision}"` }),
    },
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}

export async function deleteGroup(
  groupId: string,
  options: GroupRequestOptions & { readonly expectedRevision?: number } = {},
): Promise<void> {
  const response = await requestGroup(
    `/api/v1/device-groups/${encodeURIComponent(groupId)}`,
    'DELETE',
    options,
    options.expectedRevision,
  )
  if (response.status !== 204) throw ConsoleAPIError.invalidResponse()
}

/** Read one group's authorised inventory, not the fleet-wide picker sources. */
export async function loadAssignedItems(
  groupId: string,
  options: GroupRequestOptions = {},
): Promise<AssignedItemsResult> {
  const response = await requestGroup(
    `/api/v1/device-groups/${encodeURIComponent(groupId)}/assigned-items`,
    'GET',
    options,
  )
  if (!response.headers.get('Content-Type')?.startsWith('application/json'))
    throw ConsoleAPIError.invalidResponse()
  const outer = assignmentRecord(await response.json(), [
    'groupId',
    'restricted',
    'truncated',
    'items',
  ])
  if (
    outer.groupId !== groupId ||
    typeof outer.restricted !== 'boolean' ||
    typeof outer.truncated !== 'boolean' ||
    !Array.isArray(outer.items)
  )
    throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  const items = outer.items.map((value: unknown): AssignedItem => {
    const { id, kind, name, relation } = assignmentRecord(value, [
      'id',
      'kind',
      'name',
      'relation',
    ])
    if (
      typeof id !== 'string' ||
      !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u.test(id) ||
      !isAssignedItemKind(kind) ||
      typeof name !== 'string' ||
      !isAssignedItemRelation(relation)
    )
      throw ConsoleAPIError.invalidResponse()
    const key = `${kind}:${id}:${relation}`
    if (seen.has(key)) throw ConsoleAPIError.invalidResponse()
    seen.add(key)
    return { id, key, kind, name, relation }
  })
  return { items, restricted: outer.restricted, truncated: outer.truncated }
}

function assignmentRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (!exactKeys(value, keys)) throw ConsoleAPIError.invalidResponse()
  return value
}

export interface GroupAssignments {
  readonly items: ReadonlyMap<string, readonly AssignedItem[]>
  /** What could not be read, in words an owner can act on. */
  readonly notes: readonly string[]
  /** How many assignment sources were read; zero means nothing can be listed. */
  readonly sourcesRead: number
}

export interface GroupAssignmentSources {
  readonly appleMDMDisabled?: boolean
  readonly canReadWorkloads: boolean
  readonly canReadBrewfiles: boolean
  /** The configuration library read, which counts profile layer assignments. */
  readonly canReadProfileLayers: boolean
  readonly loadChoices?: typeof loadChoices
  readonly readLibrary?: () => Promise<Pick<Library, 'items'>>
  readonly listBrewfiles?: () => Promise<
    Awaited<ReturnType<ReturnType<typeof createBrewfilesApi>['list']>>
  >
}

export async function loadGroupAssignments(
  sources: GroupAssignmentSources,
): Promise<GroupAssignments> {
  const notes: string[] = []
  const readChoices = sources.loadChoices ?? loadChoices
  const readBrewfiles =
    sources.listBrewfiles ?? (() => createBrewfilesApi().list())
  const readProfileLayers = sources.readLibrary ?? (() => readLibrary())
  const [choices, brewfiles, layeredProfiles] = await Promise.all([
    sources.canReadWorkloads && !sources.appleMDMDisabled
      ? readChoices().catch(() => {
          notes.push(
            'Profiles, declarations, apps and update policies assigned to groups could not be loaded.',
          )
          return null
        })
      : Promise.resolve(null),
    sources.canReadBrewfiles
      ? readBrewfiles().catch(() => {
          notes.push('Brewfiles assigned to groups could not be loaded.')
          return null
        })
      : Promise.resolve(null),
    sources.canReadProfileLayers && !sources.appleMDMDisabled
      ? readProfileLayers().then(
          (library) =>
            library.items.filter(
              (item) => (item.layerAssignments?.groups ?? 0) > 0,
            ).length,
          () => {
            notes.push(
              'Profiles assigned to groups through layer assignments could not be checked, so some may not be listed.',
            )
            return null
          },
        )
      : Promise.resolve(null),
  ])
  if (!sources.canReadWorkloads && !sources.appleMDMDisabled)
    notes.push(
      'Your role cannot read the profiles, declarations, apps and update policies assigned to groups, so they are not listed.',
    )
  if (!sources.canReadBrewfiles)
    notes.push(
      'Your role cannot read Brewfile assignments, so they are not listed.',
    )
  if (!sources.canReadProfileLayers && !sources.appleMDMDisabled)
    notes.push(
      'Your role cannot read profile layer assignments, so profiles assigned to groups that way are not listed.',
    )
  // A layer assignment names its groups only in its own record, which this
  // read cannot list, so those profiles are counted and pointed to instead.
  if (layeredProfiles !== null && layeredProfiles > 0)
    notes.push(
      layeredProfiles === 1
        ? '1 profile is assigned to groups through a layer assignment and is not listed here. The configuration library shows it.'
        : `${layeredProfiles} profiles are assigned to groups through layer assignments and are not listed here. The configuration library shows them.`,
    )
  if (choices !== null && !choices.complete)
    notes.push(
      'The assignment collection is partial. Some assigned items may not be listed.',
    )
  return {
    items: assignedItemsByGroup({ choices, brewfiles }),
    notes,
    sourcesRead: (choices === null ? 0 : 1) + (brewfiles === null ? 0 : 1),
  }
}

/** Revisions from `from` downwards, newest first, at most `count`. */
export async function loadRevisionWindow(
  client: Pick<DeviceGroupsAPI, 'readRevision'>,
  groupId: string,
  from: number,
  count: number,
): Promise<readonly DeviceGroupRevision[]> {
  const wanted: number[] = []
  for (let revision = from; revision >= 1 && wanted.length < count; revision--)
    wanted.push(revision)
  return Promise.all(
    wanted.map((revision) => client.readRevision(groupId, revision)),
  )
}
