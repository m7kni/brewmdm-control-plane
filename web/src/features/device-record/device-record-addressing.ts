import {
  deviceRecordTabFromValue,
  type DeviceRecordTabId,
} from './device-record-tabs'

export const declarativeManagementAnchor = 'declarative-management'
export const effectiveConfigurationAnchor = 'effective-configuration'

export type DeviceRecordSource = 'agent' | 'enrolment' | 'automated'

export interface DeviceRecordAddress {
  readonly source: DeviceRecordSource
  readonly id: string
  readonly tab?: DeviceRecordTabId
}

const sourcePaths: Readonly<Record<DeviceRecordSource, string>> = {
  agent: '/devices',
  enrolment: '/devices/enrolments',
  automated: '/devices/automated',
}

// Static routes beside /devices/:deviceId. An agent id equal to one of these
// would open that page instead of a device record.
export const reservedDeviceRecordSegments: ReadonlySet<string> = new Set([
  'attributes',
  'automated',
  'certificates',
  'details',
  'enrolment',
  'enrolments',
  'groups',
  'users',
])

function isAddressableId(source: DeviceRecordSource, id: string): boolean {
  if (id === '' || id === '.' || id === '..') return false
  return source !== 'agent' || !reservedDeviceRecordSegments.has(id)
}

/** The only way to build a link to a device record. */
export function deviceRecordHref(
  source: DeviceRecordSource,
  id: string,
  tab?: DeviceRecordTabId,
  context?: { readonly returnTo?: string; readonly section?: string },
): string {
  if (!isAddressableId(source, id))
    throw new RangeError('The device record id cannot be addressed.')
  const path = `${sourcePaths[source]}/${encodeURIComponent(id)}`
  const parameters = new URLSearchParams()
  if (tab !== undefined) parameters.set('tab', tab)
  if (tab === 'configuration' && context?.section !== undefined)
    parameters.set('section', context.section)
  const returnTo = deviceRecordReturnTo(context?.returnTo ?? null)
  if (returnTo !== null) parameters.set('returnTo', returnTo)
  return parameters.size === 0 ? path : `${path}?${parameters}`
}

function decodedSegment(segment: string): string | null {
  try {
    return decodeURIComponent(segment)
  } catch {
    return null
  }
}

function addressFromPath(
  path: string,
): { readonly source: DeviceRecordSource; readonly id: string } | null {
  const segments = path.split('/')
  if (segments[0] !== '' || segments[1] !== 'devices') return null
  let source: DeviceRecordSource
  let encoded: string
  if (segments.length === 3) {
    source = 'agent'
    encoded = segments[2]
  } else if (segments.length === 4 && segments[2] === 'enrolments') {
    source = 'enrolment'
    encoded = segments[3]
  } else if (segments.length === 4 && segments[2] === 'automated') {
    source = 'automated'
    encoded = segments[3]
  } else {
    return null
  }
  const id = decodedSegment(encoded)
  return id !== null && isAddressableId(source, id) ? { source, id } : null
}

const dashboardPolicyResult =
  /^\/#policy-deviation-(?:agent|enrolment)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u

/** Return to a known console results page, retaining its filters and anchor. */
export function deviceRecordReturnTo(value: string | null): string | null {
  if (value === null || !value.startsWith('/')) return null
  const base = 'https://console.invalid'
  let url: URL
  try {
    url = new URL(value, base)
  } catch {
    return null
  }
  // Do not let URL normalisation or an authority change the destination.
  if (url.origin !== base || url.pathname !== value.split(/[?#]/u, 1)[0])
    return null
  if (
    url.pathname !== '/devices' &&
    !/^\/devices\/groups\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u.test(
      url.pathname,
    ) &&
    url.pathname !== '/compliance/device-posture' &&
    url.pathname !== '/compliance' &&
    !(
      url.pathname === '/activity/reports' &&
      url.searchParams.get('type') === 'title-patch'
    ) &&
    !(url.pathname === '/library/apps' && url.searchParams.get('app')) &&
    !/^\/activity\/operations\/[^/]+$/u.test(url.pathname) &&
    !/^\/library\/configuration\/[^/]+\/[^/]+$/u.test(url.pathname) &&
    !/^\/software\/packages\/[^/]+$/u.test(url.pathname) &&
    url.pathname !== '/library/signed-packages' &&
    url.pathname !== '/library/declarations' &&
    value !== '/#policy-deviations' &&
    !dashboardPolicyResult.test(value) &&
    value !== '/#invalid-declarations' &&
    !/^\/devices\/users\/[^/]+$/u.test(url.pathname)
  )
    return null
  return `${url.pathname}${url.search}${url.hash}`
}

/** Reads a device record link; a retired tab value becomes its current tab. */
export function parseDeviceRecordHref(
  href: string,
): DeviceRecordAddress | null {
  const withoutFragment = href.split('#', 1)[0]
  const queryStart = withoutFragment.indexOf('?')
  const path =
    queryStart === -1 ? withoutFragment : withoutFragment.slice(0, queryStart)
  const address = addressFromPath(path)
  if (address === null) return null
  const tab =
    queryStart === -1
      ? null
      : new URLSearchParams(withoutFragment.slice(queryStart)).get('tab')
  return tab === null
    ? address
    : { ...address, tab: deviceRecordTabFromValue(tab) }
}
