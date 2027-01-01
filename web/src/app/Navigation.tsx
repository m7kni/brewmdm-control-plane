import { useEffect, useId, useRef, useState } from 'react'
import { Link, NavLink, useLocation } from 'react-router'
import {
  Books,
  CaretDown,
  ChartBar,
  Desktop,
  Gear,
  Package,
  Pulse,
  ShieldCheck,
} from '@phosphor-icons/react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@m7kni/ui'
import { useCapabilities } from '../auth/CapabilityContext'
import {
  consoleRouteForPath,
  type ConsoleRouteDefinition,
} from './route-manifest'
import {
  operatorHome,
  operatorPage,
  visibleTasks,
  visibleTaskViews,
  type OperatorSection,
} from './operator-navigation'

export {
  applyAppearance,
  readStoredAppearance,
  storeAppearance,
  useAppearancePreference,
} from '../lib/appearance'

export const sectionIcons = {
  Home: ChartBar,
  Devices: Desktop,
  Configuration: Books,
  Software: Package,
  Security: ShieldCheck,
  Activity: Pulse,
  Settings: Gear,
} satisfies Record<OperatorSection, typeof ChartBar>

function tabLinkClassName(active: boolean) {
  return active
    ? 'console-navigation__tab-link console-navigation__tab-link--active'
    : 'console-navigation__tab-link'
}

function tabIsActive(
  tab: ConsoleRouteDefinition,
  activeRoute: ConsoleRouteDefinition | undefined,
) {
  return activeRoute && operatorPage(activeRoute) === tab.id
}

export function isDeviceRecordRoute(
  route: ConsoleRouteDefinition | undefined,
): boolean {
  return (
    route?.id === 'fleet-device' ||
    route?.id === 'mdm-enrolment-detail' ||
    route?.id === 'ade-device-detail'
  )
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
  hasCapability: (
    capability: NonNullable<ConsoleRouteDefinition['capability']>,
  ) => boolean,
  deviceGroupScoped = false,
  recordTitle?: string,
): readonly ShellBreadcrumb[] {
  const route = consoleRouteForPath(pathname)
  const section = operatorHome(route)?.section
  if (!route || !section || route.navigation || section === 'Home') return []
  const groups = visibleTasks(section, hasCapability, deviceGroupScoped)
  const list = groups.find((group) =>
    [group.first, ...group.rest].some((page) => tabIsActive(page, route)),
  )
  return [
    { label: section, href: groups[0]?.first.path ?? null },
    ...(list && list.first.id !== route.id && list.title !== section
      ? [{ label: list.title, href: list.first.path }]
      : []),
    {
      label:
        (isDeviceRecordRoute(route) ? recordTitle : undefined) ?? route.label,
      href: null,
    },
  ]
}

/** Section and record breadcrumbs for a record page; nothing on a destination page. */
export function Breadcrumbs({
  recordTitle,
}: {
  readonly recordTitle?: string
}) {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const location = useLocation()
  const trail = shellBreadcrumbs(
    location.pathname,
    hasCapability,
    deviceGroupScoped,
    recordTitle,
  )
  if (trail.length === 0) return null

  return (
    <nav className="console-breadcrumbs" aria-label="Breadcrumb">
      <ol className="console-breadcrumbs__list">
        {trail.map((crumb) => (
          <li
            className="console-breadcrumbs__item"
            key={
              crumb.href === null ? 'current' : `${crumb.href}:${crumb.label}`
            }
          >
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
  const { pathname, search, hash } = useLocation()
  const activeRoute = consoleRouteForPath(pathname)
  const section = operatorHome(activeRoute)?.section
  const activeLink = useRef<HTMLAnchorElement>(null)
  const [toggled, setToggled] = useState<string>()
  const id = useId()
  useEffect(() => {
    const link = activeLink.current
    if (link && link.getClientRects().length)
      link.scrollIntoView({ block: 'nearest' })
  }, [pathname])
  if (!activeRoute || !section || section === 'Home') return null
  const groups = visibleTasks(section, hasCapability, deviceGroupScoped)
  if (!groups.length) return null
  const destinations = groups.flatMap(({ first, rest, title }) => [
    { ...first, label: title },
    ...rest,
  ])
  const views = visibleTaskViews(hasCapability, deviceGroupScoped).filter(
    (view) => view.section === section,
  )
  const selectedView = views.find(
    (view) => view.path === pathname + search + hash,
  )
  const current =
    selectedView ?? destinations.find((tab) => tabIsActive(tab, activeRoute))
  const label = section + ' navigation'
  if (narrow) {
    return (
      <nav className="console-navigation__picker" aria-label={label}>
        <DropdownMenu>
          <DropdownMenuTrigger className="console-navigation__trigger">
            <span>{section}</span>
            <strong>{current?.label ?? 'Choose destination'}</strong>
            <CaretDown aria-hidden="true" />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start">
            {[...destinations, ...views].map((tab) => (
              <DropdownMenuItem
                key={tab.id}
                render={
                  <Link
                    to={tab.path}
                    aria-current={tab === current ? 'page' : undefined}
                  />
                }
              >
                {tab.label}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </nav>
    )
  }

  function link(
    tab: Pick<ConsoleRouteDefinition, 'id' | 'path' | 'label'>,
    title = tab.label,
  ) {
    const active = tab.id === current?.id
    return (
      <Link
        ref={active ? activeLink : undefined}
        aria-current={active ? 'page' : undefined}
        className={tabLinkClassName(active)}
        to={tab.path}
      >
        {title}
      </Link>
    )
  }
  return (
    <nav className="console-navigation__tabs" aria-label={label}>
      <ul className="console-navigation__tab-list">
        {groups.map(({ title, first, rest }) => {
          const controls = id + first.id
          const expanded =
            (toggled ??
              groups.find((g) => g.rest.some((tab) => tab.id === current?.id))
                ?.first.id) === first.id
          return (
            <li key={first.id}>
              <div className="console-navigation__task">
                {link(first, title)}
                {rest.length > 0 && (
                  <button
                    type="button"
                    aria-label={title + ' pages'}
                    aria-expanded={expanded}
                    aria-controls={controls}
                    onClick={() => setToggled(expanded ? '' : first.id)}
                  >
                    <CaretDown aria-hidden="true" />
                  </button>
                )}
              </div>
              {rest.length > 0 && (
                <ul
                  id={controls}
                  hidden={!expanded}
                  className="console-navigation__children"
                >
                  {rest.map((tab) => (
                    <li key={tab.id}>{link(tab)}</li>
                  ))}
                </ul>
              )}
            </li>
          )
        })}
        {views.map((view) => (
          <li key={view.id}>{link(view)}</li>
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
      <div
        className="appearance-control__options"
        role="group"
        aria-label={label}
      >
        {options.map((option) => (
          <button
            aria-pressed={value === option}
            className={
              value === option
                ? 'appearance-control__option appearance-control__option--selected'
                : 'appearance-control__option'
            }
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
