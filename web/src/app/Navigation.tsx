import { useEffect, useId, useRef } from 'react'
import { Link, NavLink, useLocation } from 'react-router'
import { Books, CaretDown, ChartBar, Desktop, DeviceMobile, Gear, Package, Pulse, ShieldCheck } from '@phosphor-icons/react'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@m7kni/ui'
import { useCapabilities } from '../auth/CapabilityContext'
import {
  consoleRouteForPath,
  consoleRoutes,
  consoleRouteVisible,
  type ConsoleRouteDefinition,
  type ConsoleSection,
} from './route-manifest'

export { applyAppearance, readStoredAppearance, storeAppearance, useAppearancePreference } from '../lib/appearance'

export const sectionIcons = {
  Overview: ChartBar,
  Devices: Desktop,
  Enrolment: DeviceMobile,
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
  if (route === undefined || route.navigation || route.section === 'Overview') return []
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

export function SectionTabs({ narrow = false }: { readonly narrow?: boolean }) {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const { pathname } = useLocation()
  const activeRoute = consoleRouteForPath(pathname)
  const activeLink = useRef<HTMLAnchorElement>(null)
  useEffect(() => {
    const link = activeLink.current
    if (link && link.getClientRects().length) link.scrollIntoView({ block: 'nearest' })
  }, [pathname])
  if (!activeRoute || activeRoute.section === 'Overview' || isDeviceRecordRoute(activeRoute)) return null

  const canAccessRoute = (route: ConsoleRouteDefinition) =>
    consoleRouteVisible(route, hasCapability, deviceGroupScoped)
  const destinations = consoleRoutes.filter(
    (route) => route.section === activeRoute.section && route.navigation && route.tab !== null && canAccessRoute(route),
  )
  if (destinations.length === 0) return null

  const current = destinations.find((tab) => tabIsActive(tab, activeRoute))
  const label = activeRoute.section + ' navigation'
  if (narrow) {
    return (
      <nav className="console-navigation__picker" aria-label={label}>
        <DropdownMenu>
          <DropdownMenuTrigger className="console-navigation__trigger">
            <span>{activeRoute.section}</span>
            <strong>{current?.label ?? 'Choose destination'}</strong>
            <CaretDown aria-hidden="true" />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start">
            {destinations.map((tab) => (
              <DropdownMenuItem key={tab.id} render={<Link to={tab.path} aria-current={tab === current ? 'page' : undefined} />}>
                {tab.label}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </nav>
    )
  }

  return (
    <nav className="console-navigation__tabs" aria-label={label}>
      <ul className="console-navigation__tab-list">
        {destinations.map((tab) => (
          <li key={tab.id}>
            <Link ref={tab === current ? activeLink : undefined} aria-current={tab === current ? 'page' : undefined} className={tabLinkClassName(tab === current)} to={tab.path}>
              {tab.label}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  )
}

export function DisplayControl<T extends string>({
  heading,
  label = heading,
  options,
  value,
  onChange,
}: {
  heading: string
  label?: string
  options: readonly T[]
  value: T
  onChange: (next: T) => void
}) {
  const headingId = useId()

  return (
    <section className="appearance-control" aria-labelledby={headingId}>
      <h2 className="appearance-control__heading" id={headingId}>
        {heading}
      </h2>
      <div className="appearance-control__options" role="group" aria-label={label}>
        {options.map((option) => (
          <button
            aria-pressed={value === option}
            className={value === option ? 'appearance-control__option appearance-control__option--selected' : 'appearance-control__option'}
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
