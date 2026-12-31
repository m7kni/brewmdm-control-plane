import deviceViewLimits from '../../../../internal/runtimesettings/device-view-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/session-elevation'
import type { DevicesSavedView } from './all-devices-model'
import { isTriageFilter } from './fleet-triage-model'

export interface PersonalDeviceView extends DevicesSavedView {
  readonly shared: boolean
}

export interface DeviceViewPreferences {
  readonly revision: number
  readonly columns: string | null
  readonly views: readonly PersonalDeviceView[]
  readonly sharedViews: readonly DevicesSavedView[]
  readonly canShare: boolean
}

type PreferenceValues = Pick<DeviceViewPreferences, 'columns' | 'views'>

export { deviceViewLimits }

function readView(value: unknown): DevicesSavedView {
  if (
    value === null ||
    typeof value !== 'object' ||
    !('name' in value) ||
    typeof value.name !== 'string' ||
    !('query' in value) ||
    typeof value.query !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  return { name: value.name, query: value.query }
}

function readPreferences(value: unknown): DeviceViewPreferences {
  if (value === null || typeof value !== 'object')
    throw ConsoleAPIError.invalidResponse()
  const { revision, columns, views, sharedViews, canShare } = value as Record<
    string,
    unknown
  >
  if (
    typeof revision !== 'number' ||
    !Number.isSafeInteger(revision) ||
    revision < 0 ||
    (typeof columns !== 'string' && columns !== null) ||
    !Array.isArray(views) ||
    !Array.isArray(sharedViews) ||
    typeof canShare !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    revision,
    columns,
    views: views.map((entry: unknown) => {
      const view = readView(entry)
      const { shared } = entry as Record<string, unknown>
      if (typeof shared !== 'boolean') throw ConsoleAPIError.invalidResponse()
      return { ...view, shared }
    }),
    sharedViews: canShare ? sharedViews.map(readView) : [],
    canShare,
  }
}

async function request(
  mutation?: PreferenceValues & { readonly expectedRevision: number },
  signal?: AbortSignal,
): Promise<DeviceViewPreferences> {
  const csrf = readCSRFCookie(document.cookie)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await fetch('/api/v1/settings/device-views', {
    method: mutation === undefined ? 'GET' : 'PUT',
    credentials: 'same-origin',
    mode: 'cors',
    redirect: 'error',
    headers: {
      'X-CSRF-Token': csrf,
      ...(mutation === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    ...(mutation === undefined ? {} : { body: JSON.stringify(mutation) }),
    ...(signal === undefined ? {} : { signal }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return readPreferences(await response.json())
}

export const deviceViewPreferencesAPI = {
  read: (signal?: AbortSignal) => request(undefined, signal),
  save: (current: DeviceViewPreferences, next: PreferenceValues) =>
    request({ ...next, expectedRevision: current.revision }),
}

// Only the existing display inputs go into a recipe, never page cursors or
// other URL state. Keep explicit columns so opening a saved view does not
// substitute the recipient's preferences for the view's layout.
export function deviceViewQuery(
  parameters: URLSearchParams,
  columns: readonly string[],
): string {
  const query = new URLSearchParams()
  for (const key of [
    'search',
    'platform',
    'management',
    'status',
    'liveness',
    'placement',
    'ring',
    'agentReleaseMismatch',
    'policyDeviation',
    'compliance',
    'retired',
    'license',
    'licenseUnknown',
    'vulnerabilityKind',
    'vulnerabilityIdentity',
    'vulnerabilityAdvisoryId',
    'osVersion',
    'supervised',
    'enrolmentType',
    'user',
    'group',
    'tag',
    'warrantyEndsWithinDays',
    'leaseEndsWithinDays',
    'sort',
    'direction',
    'groupId',
    'showHidden',
  ]) {
    const value = parameters.get(key)
    if (value !== null) query.set(key, value)
  }
  if (parameters.get('view') === 'triage') {
    query.set('view', 'triage')
    const filter = parameters.get('filter')
    if (isTriageFilter(filter) && filter !== 'all') query.set('filter', filter)
  }
  query.set('columns', columns.join(','))
  return query.toString()
}

/** Import only missing entries and never use the browser's shared flag. */
export function mergeBrowserDeviceViews(
  current: DeviceViewPreferences,
  browserColumns: string | null,
  browserViews: readonly DevicesSavedView[],
): PreferenceValues {
  const names = new Set(current.views.map(({ name }) => name))
  const added: PersonalDeviceView[] = []
  for (const view of browserViews) {
    if (names.has(view.name)) continue
    names.add(view.name)
    added.push({ ...view, shared: false })
  }
  return {
    columns: current.columns ?? browserColumns,
    views: [...current.views, ...added],
  }
}
