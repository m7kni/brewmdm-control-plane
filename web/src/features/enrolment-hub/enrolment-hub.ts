import type { ConsoleCapability } from '../../auth-client'
import type { CapabilityContextValue } from '../../auth/CapabilityContext'
import { consoleRouteVisible } from '../../app/route-manifest'

export type EnrolmentHubTab =
  'claims' | 'profiles' | 'automated' | 'migration' | 'preauthorisations'

export interface EnrolmentHubTabDefinition {
  readonly id: EnrolmentHubTab
  readonly label: string
  readonly path: string
  readonly capability: ConsoleCapability
}

// The first entry is the Add a device flow; the rest are the lists it links
// to, each on its own page. Each capability is the one the hosted body already
// required; the server stays the authority for every read and action.
export const enrolmentHubTabs: readonly EnrolmentHubTabDefinition[] = [
  {
    id: 'claims',
    label: 'Add a device',
    path: '/devices/enrolment',
    capability: 'device.approve',
  },
  {
    id: 'profiles',
    label: 'MDM-only enrolments',
    path: '/devices/enrolment/mdm',
    capability: 'fleet.read',
  },
  {
    id: 'automated',
    label: 'Automated',
    path: '/devices/enrolment/automated',
    capability: 'fleet.read',
  },
  {
    id: 'migration',
    label: 'Move from another MDM',
    path: '/devices/enrolment/migration',
    capability: 'fleet.read',
  },
  {
    id: 'preauthorisations',
    label: 'Pre-authorisations',
    path: '/devices/enrolment/pre-authorisations',
    capability: 'device.approve',
  },
]

export function visibleEnrolmentHubTabs(
  hasCapability: CapabilityContextValue['hasCapability'],
): readonly EnrolmentHubTabDefinition[] {
  return enrolmentHubTabs.filter((tab) =>
    consoleRouteVisible(tab, hasCapability),
  )
}

/** Where to send a session that cannot open the requested sub-tab, if anywhere. */
export function enrolmentHubFallback(
  requested: EnrolmentHubTab,
  hasCapability: CapabilityContextValue['hasCapability'],
): string | undefined {
  const visible = visibleEnrolmentHubTabs(hasCapability)
  if (visible.some((tab) => tab.id === requested)) return undefined
  return visible[0]?.path
}

const preauthorisationsPath = '/devices/enrolment/pre-authorisations'

/**
 * Pre-authorised enrolments used to be the Authorisations section of the
 * Access page (`/access?tab=authorisations`, then `/settings?tab=...` and
 * `/settings/people?tab=...`). Saved
 * links keep their other query parameters and move to the sub-tab.
 */
export function preauthorisationsRedirect(
  pathname: string,
  search: string,
): string | undefined {
  // The router matches without regard to letter case or a trailing slash.
  const path = pathname.replace(/\/+$/u, '').toLowerCase()
  if (path !== '/access' && path !== '/settings' && path !== '/settings/people')
    return undefined
  const parameters = new URLSearchParams(search)
  if (parameters.get('tab') !== 'authorisations') return undefined
  parameters.delete('tab')
  const rest = parameters.toString()
  return rest === ''
    ? preauthorisationsPath
    : `${preauthorisationsPath}?${rest}`
}

/** Toggle one identifier in a selection, returning a new set. */
export function toggledSelection(
  current: ReadonlySet<string>,
  id: string,
  on: boolean,
): ReadonlySet<string> {
  const next = new Set(current)
  if (on) next.add(id)
  else next.delete(id)
  return next
}
