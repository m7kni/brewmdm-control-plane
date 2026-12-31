import { useId } from 'react'
import { Link, NavLink, useLocation } from 'react-router'
import { Books, ChartBar, Desktop, Gear, Package, Pulse, ShieldCheck } from '@phosphor-icons/react'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@m7kni/ui'
import { useCapabilities } from '../auth/CapabilityContext'
import type { Appearance } from '../lib/appearance'
import {
  consoleRouteForPath,
  consoleRoutes,
  consoleRouteVisible,
  type ConsoleRouteDefinition,
  type ConsoleSection,
} from './route-manifest'

export { applyAppearance, readStoredAppearance, storeAppearance, useAppearancePreference } from '../lib/appearance'

export const sectionIcons = {
  Dashboard: ChartBar,
  Devices: Desktop,
  Library: Books,
  Software: Package,
  Compliance: ShieldCheck,
  Activity: Pulse,
  Settings: Gear,
} satisfies Record<ConsoleSection, typeof ChartBar>

function tabLinkClassName(active: boolean) {
  return active
    ? 'console-navigation__tab-link console-navigation__tab-link--active'
    : 'console-navigation__tab-link'
}

function tabIsActive(tab: ConsoleRouteDefinition, activeRoute: ConsoleRouteDefinition | undefined) {
  return activeRoute?.tab === tab.tab
}

export function isDeviceRecordRoute(route: ConsoleRouteDefinition | undefined): boolean {
  return route?.id === 'fleet-device' || route?.id === 'mdm-enrolment-detail' || route?.id === 'ade-device-detail'
}

export interface ShellBreadcrumb {
  readonly label: string
  /** The crumb's destination; null for the current record. */
  readonly href: string | null
}

/**
 * The trail above a record page: its section, the list it belongs to when that
 * list is a destination of its own, then the record. A destination page has no
 * trail because its tab strip already says where it is. The final crumb can
 * use the loaded device name; the manifest supplies the route fallback.
 */
export function shellBreadcrumbs(
  pathname: string,
  hasCapability: (capability: NonNullable<ConsoleRouteDefinition['capability']>) => boolean,
  deviceGroupScoped = false,
  recordTitle?: string,
): readonly ShellBreadcrumb[] {
  const route = consoleRouteForPath(pathname)
  if (route === undefined || route.navigation || route.section === 'Dashboard') return []
  const sectionRoutes: readonly ConsoleRouteDefinition[] = consoleRoutes.filter(
    (candidate) =>
      candidate.section === route.section &&
      candidate.navigation &&
      consoleRouteVisible(candidate, hasCapability, deviceGroupScoped),
  )
  const destination = sectionRoutes.find((candidate) => candidate.rail) ?? sectionRoutes[0]
  const list = sectionRoutes.find((candidate) => candidate.tab === route.tab && candidate.tab !== null)
  return [
    { label: route.section, href: destination?.path ?? null },
    ...(list !== undefined && list.label !== route.section ? [{ label: list.label, href: list.path }] : []),
    { label: (isDeviceRecordRoute(route) ? recordTitle : undefined) ?? route.label, href: null },
  ]
}

/** Section and record breadcrumbs for a record page; nothing on a destination page. */
export function Breadcrumbs({ recordTitle }: { readonly recordTitle?: string }) {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const location = useLocation()
  const trail = shellBreadcrumbs(location.pathname, hasCapability, deviceGroupScoped, recordTitle)
  if (trail.length === 0) return null

  return (
    <nav className="console-breadcrumbs" aria-label="Breadcrumb">
      <ol className="console-breadcrumbs__list">
        {trail.map((crumb) => (
          <li className="console-breadcrumbs__item" key={crumb.href === null ? 'current' : `${crumb.href}:${crumb.label}`}>
            {crumb.href === null ? (
              <span aria-current="page">{crumb.label}</span>
            ) : (
              <NavLink end to={crumb.href}>
                {crumb.label}
              </NavLink>
            )}
          </li>
        ))}
      </ol>
    </nav>
  )
}

export function SectionTabs() {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const location = useLocation()
  const activeRoute = consoleRouteForPath(location.pathname)
  if (activeRoute === undefined || activeRoute.section === 'Dashboard' || isDeviceRecordRoute(activeRoute)) return null

  const sectionRoutes = consoleRoutes.filter((route) => route.section === activeRoute.section)
  const canAccessRoute = (route: ConsoleRouteDefinition) =>
    consoleRouteVisible(route, hasCapability, deviceGroupScoped)
  const visibleTabs = sectionRoutes.filter(
    (route) => route.navigation && route.tab !== null && canAccessRoute(route),
  )
  if (visibleTabs.length === 0) return null

  // The strip and the More menu keep their order across section routes.
  const primaryTabs = visibleTabs.length > 7 ? visibleTabs.slice(0, 6) : visibleTabs
  const overflowTabs = visibleTabs.slice(primaryTabs.length)
  const currentOverflowTab = overflowTabs.find((tab) => tabIsActive(tab, activeRoute))

  const tabStrip =
    activeRoute.section === 'Settings'
      ? 'console-navigation__tabs console-navigation__tabs--wrap'
      : 'console-navigation__tabs'

  return (
    <nav className={currentOverflowTab === undefined ? tabStrip : `${tabStrip} console-navigation__tabs--current`} aria-label={`${activeRoute.section} navigation`}>
      <ul className="console-navigation__tab-list">
        {primaryTabs.map((tab) => {
          const active = tabIsActive(tab, activeRoute)
          const className = tabLinkClassName(active)
          // A section root can prefix a different tab's URL. The manifest also
          // assigns detail pages to tabs outside the detail page's URL prefix.
          return (
            <li key={tab.id}>
              <Link aria-current={active ? 'page' : undefined} className={className} to={tab.path}>
                {tab.label}
              </Link>
            </li>
          )
        })}
        {overflowTabs.length > 0 && (
          <li>
            <DropdownMenu>
              <DropdownMenuTrigger className={tabLinkClassName(false)}>
                More
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {overflowTabs.map((tab) => (
                  <DropdownMenuItem key={tab.id} render={<Link to={tab.path} />}>
                    {tab.label}
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>
          </li>
        )}
      </ul>
      {currentOverflowTab !== undefined && (
        <Link aria-current="page" className={tabLinkClassName(true)} to={currentOverflowTab.path}>
          {currentOverflowTab.label}
        </Link>
      )}
    </nav>
  )
}

export function AppearanceControl({
  appearance,
  onChange,
}: {
  appearance: Appearance
  onChange: (next: Appearance) => void
}) {
  const headingId = useId()

  return (
    <section className="appearance-control" aria-labelledby={headingId}>
      <h2 className="appearance-control__heading" id={headingId}>
        Appearance
      </h2>
      <div className="appearance-control__options" role="group" aria-label="Appearance preference">
        {(['system', 'light', 'dark'] as const).map((option) => (
          <button
            aria-pressed={appearance === option}
            className={appearance === option ? 'appearance-control__option appearance-control__option--selected' : 'appearance-control__option'}
            key={option}
            onClick={() => onChange(option)}
            type="button"
          >
            {option[0].toUpperCase() + option.slice(1)}
          </button>
        ))}
      </div>
    </section>
  )
}
