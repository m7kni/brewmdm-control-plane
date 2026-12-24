import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type MouseEvent,
} from 'react'
import {
  AppShell as DesignAppShell,
  Sheet,
  SheetContent,
  SheetTitle,
  SheetTrigger,
} from '@m7kni/ui'
import mark from './brewmdm-mark.svg'
import {
  List,
  ArchiveIcon,
  ClockIcon,
  WarningIcon,
} from '@phosphor-icons/react'
import { Link, Outlet, useLocation, useNavigate } from 'react-router'
import { useCapabilities } from '../auth/CapabilityContext'
import { PageHeader } from '../components/page-header'
import { PageHeaderSlot } from '../components/page-header-slot'
import { UnsavedChangesGuard } from '../components/unsaved-changes-guard'
import { DeviceRecordTitle } from '../features/device-record/device-record-title'
import {
  Breadcrumbs,
  isDeviceRecordRoute,
  SectionTabs,
  sectionIcons,
} from './Navigation'
import {
  HealthBanner,
  PlatformHealthProvider,
  ShellHealthPill,
} from './HealthBanner'
import { ShellHealthReadsProvider } from './shell-health-reads'
import { ShellHelp } from './ShellHelp'
import { SetupReturnLink } from '../features/settings-setup/SetupReturnLink'
import { ShellReleaseVersion } from './ShellReleaseVersion'
import { complianceDevicesHref } from '../features/compliance/compliance-model'
import { GlobalSearchPalette } from '../features/global-search/GlobalSearchPalette'
import { ElevatedModeIndicator } from '../features/auth/elevated-mode-indicator'
import {
  consoleRouteForPath,
  consoleRoutes,
  consoleRouteVisible,
  consoleSections,
  consoleTitleForPath,
  type ConsoleRouteDefinition,
} from './route-manifest'

const savedViews = [
  { label: 'Stale devices', href: '/devices?liveness=stale', glyph: ClockIcon },
  {
    label: 'Policy deviations',
    href: complianceDevicesHref('policy-deviations', 'failing'),
    glyph: WarningIcon,
  },
  { label: 'Retired', href: '/devices?retired=true', glyph: ArchiveIcon },
]

/** Shared capability derivation for the published sidebar and narrow drawer. */
export function shellNavigation(
  pathname: string,
  hasCapability: (
    capability: NonNullable<ConsoleRouteDefinition['capability']>,
  ) => boolean,
  deviceGroupScoped = false,
) {
  return consoleSections.flatMap((section) => {
    const routes = consoleRoutes.filter((route) => route.section === section)
    const visible = routes.filter(
      (route) =>
        route.navigation &&
        consoleRouteVisible(route, hasCapability, deviceGroupScoped),
    )
    const destination = visible.find((route) => route.rail) ?? visible[0]
    if (destination === undefined) return []
    const Icon = sectionIcons[section]
    return [
      {
        label: section,
        href: destination.path,
        icon: <Icon size={19} weight="duotone" aria-hidden="true" />,
        active: consoleRouteForPath(pathname)?.section === section,
      },
    ]
  })
}

/**
 * The rail's Saved views are device-list filters: they belong to the Devices
 * section and are absent from every other section.
 */
export function shellSavedViews(
  pathname: string,
  hasCapability: (
    capability: NonNullable<ConsoleRouteDefinition['capability']>,
  ) => boolean,
) {
  return consoleRouteForPath(pathname)?.section === 'Devices' &&
    hasCapability('fleet.read')
    ? savedViews
    : []
}

/** Shared, capability-aware frame for every authenticated console route. */
export function AppShell() {
  // The health strip's alarm and sink reads are shared with the page content,
  // and the top-bar pill and the strip read one set of conditions.
  return (
    <ShellHealthReadsProvider>
      <PlatformHealthProvider>
        <ShellFrame />
      </PlatformHealthProvider>
    </ShellHealthReadsProvider>
  )
}

function ShellFrame() {
  const { hasCapability, deviceGroupScoped, sessionIdentity } =
    useCapabilities()
  const { pathname, search } = useLocation()
  const navigate = useNavigate()
  const [drawerState, setDrawerState] = useState({ pathname, open: false })
  const drawerOpen = drawerState.pathname === pathname && drawerState.open
  const setDrawerOpen = (open: boolean) => setDrawerState({ pathname, open })
  // The published block renders the scrolling region as a bare main element
  // with no prop for it, so the keyboard stop is applied from the content
  // wrapper this shell owns.
  const onContent = useCallback((node: HTMLDivElement | null) => {
    node?.closest('main')?.setAttribute('tabindex', '0')
  }, [])
  const onMobileSessionPanel = useCallback((node: HTMLDivElement | null) => {
    if (node) window.dispatchEvent(new Event('console-session-target-change'))
  }, [])
  useEffect(() => {
    window.dispatchEvent(new Event('console-session-target-change'))
  }, [drawerOpen])
  const nav = shellNavigation(pathname, hasCapability, deviceGroupScoped)
  const visibleSavedViews = shellSavedViews(pathname, hasCapability).map(
    ({ glyph: Glyph, ...view }) => {
      return {
        ...view,
        icon: <Glyph aria-hidden="true" size={17} weight="duotone" />,
        active: view.href === pathname + search,
      }
    },
  )
  const route = consoleRouteForPath(pathname)
  const [publishedTitle, setPublishedTitle] = useState<{
    readonly pathname: string
    readonly sessionIdentity: unknown
    readonly title: string
  } | null>(null)
  const publishRecordTitle = useCallback(
    (title: string) => {
      const publication = { pathname, sessionIdentity, title }
      setPublishedTitle(publication)
      return () =>
        setPublishedTitle((current) =>
          current === publication ? null : current,
        )
    },
    [pathname, sessionIdentity],
  )
  const recordRoute = isDeviceRecordRoute(route)
  // Query-only tab navigation keeps the name. A different path or session
  // gets its route fallback immediately, even before the new record loads.
  const recordTitle =
    publishedTitle?.pathname === pathname &&
    publishedTitle.sessionIdentity === sessionIdentity &&
    route !== undefined &&
    recordRoute &&
    consoleRouteVisible(route, hasCapability, deviceGroupScoped)
      ? publishedTitle.title
      : undefined
  const documentTitle =
    recordTitle === undefined
      ? consoleTitleForPath(pathname)
      : `${recordTitle} - BrewMDM`
  useEffect(() => {
    if (recordRoute) document.title = documentTitle
  }, [documentTitle, recordRoute])
  const tabDestination =
    route?.navigation === true && route.tab !== null ? route : null
  const [headingTarget, setHeadingTarget] = useState<HTMLDivElement | null>(
    null,
  )
  const [actionsTarget, setActionsTarget] = useState<HTMLDivElement | null>(
    null,
  )
  const [hasPageHeader, setHasPageHeader] = useState(false)
  const onHeader = useCallback((node: HTMLElement | null) => {
    setHasPageHeader(node !== null)
  }, [])
  const headingSlot = useMemo(
    () =>
      tabDestination === null
        ? { onHeader }
        : {
            target: headingTarget,
            actionsTarget,
            onHeader,
          },
    [tabDestination, headingTarget, actionsTarget, onHeader],
  )
  // Off the section tab destinations, records and workspace pages can still
  // supply their heading in the body. Any other page that draws one says so
  // through the slot, and until it does the shell names the route.
  const outletOwnsTitle =
    (route?.workspace !== undefined ||
      ((route?.id === 'fleet-device' ||
        route?.id === 'mdm-enrolment-detail' ||
        route?.id === 'ade-device-detail') &&
        hasCapability('fleet.read'))) &&
    (!route.shellTitleWhenDenied ||
      route.capability === null ||
      hasCapability(route.capability))
  // The Dashboard draws its own "Fleet health" heading in every state.
  const title =
    tabDestination !== null ||
    outletOwnsTitle ||
    hasPageHeader ||
    route?.id === 'dashboard'
      ? undefined
      : (route?.label ?? 'BrewMDM')

  // The published shell draws its rail as plain anchors, which reload the whole
  // console. Follow them in the router. A modified or middle click stays the
  // browser's, so the link still opens in a new tab or window.
  const followRailLink = (event: MouseEvent<HTMLDivElement>) => {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    )
      return
    const href = (event.target as Element)
      .closest('[data-surface="nav"] nav a[href]')
      ?.getAttribute('href')
    if (!href?.startsWith('/')) return
    event.preventDefault()
    navigate(href, { replace: href === pathname + search })
  }

  return (
    <>
      <UnsavedChangesGuard />
      <a className="app-shell__skip-link" href="#console-content">
        Skip to content
      </a>
      <DesignAppShell
        onClick={followRailLink}
        className={
          route?.id === 'dashboard'
            ? 'console-v2-shell console-v2-shell--dashboard'
            : 'console-v2-shell'
        }
        mark={
          <img
            className="console-v2-shell__mark"
            src={mark}
            width="34"
            height="34"
            alt="BrewMDM mark"
          />
        }
        context={route?.section}

        productName="BrewMDM"
        nav={nav}
        navLabel="Sections"
        savedViews={visibleSavedViews}
        savedViewsLabel="Saved views"
        sidebarFooter={
          <>
            <ElevatedModeIndicator />
            <div id="console-session-panel" />
            <ShellReleaseVersion />
          </>
        }
        title={title}
        search={
          <>
            <GlobalSearchPalette />
            {!deviceGroupScoped && <ShellHealthPill />}
            <ShellHelp />
            <Sheet open={drawerOpen} onOpenChange={setDrawerOpen}>
              <SheetTrigger
                className="console-v2-shell__menu-trigger"
                aria-label="Open navigation"
              >
                <List size={20} weight="bold" aria-hidden="true" />
              </SheetTrigger>
              <SheetContent side="left" className="console-v2-shell__drawer">
                <SheetTitle>BrewMDM navigation</SheetTitle>
                <GlobalSearchPalette
                  keyboardShortcut={false}
                  navigate={(href) => {
                    setDrawerOpen(false)
                    navigate(href)
                  }}
                />
                <nav aria-label="Narrow navigation">
                  <p className="console-v2-shell__micro-label">Sections</p>
                  {nav.map((item) => (
                    <Link
                      key={item.href}
                      to={item.href}
                      aria-current={item.active ? 'page' : undefined}
                      onClick={() => setDrawerOpen(false)}
                    >
                      {item.icon}
                      {item.label}
                    </Link>
                  ))}
                  {visibleSavedViews.length > 0 && (
                    <p className="console-v2-shell__micro-label">Saved views</p>
                  )}
                  {visibleSavedViews.map((item) => (
                    <Link
                      key={item.href}
                      to={item.href}
                      aria-current={item.active ? 'page' : undefined}
                      onClick={() => setDrawerOpen(false)}
                    >
                      {item.icon}
                      {item.label}
                    </Link>
                  ))}
                </nav>
                <ElevatedModeIndicator />
                <div
                  id="console-session-panel-mobile"
                  ref={onMobileSessionPanel}
                />
              </SheetContent>
            </Sheet>
          </>
        }
        subheader={
          <>
            {!deviceGroupScoped && <HealthBanner />}
            <Breadcrumbs recordTitle={recordTitle} />
            <SetupReturnLink />
            {tabDestination !== null && (
              <div className="console-v2-shell__section-heading">
                {/* The outlet supplies the real title and controls. Denied
                    pages without a header still have a title. */}
                <div ref={setHeadingTarget} />
                {!hasPageHeader && <PageHeader title={tabDestination.label} />}
              </div>
            )}
            <SectionTabs />
            {tabDestination !== null && (
              <div
                className="console-v2-shell__page-actions"
                ref={setActionsTarget}
              />
            )}
          </>
        }
      >
        <div
          className="console-v2-shell__content"
          id="console-content"
          data-workspace={route?.workspace}
          ref={onContent}
          tabIndex={-1}
        >
          <PageHeaderSlot.Provider value={headingSlot}>
            <DeviceRecordTitle.Provider value={publishRecordTitle}>
              <Outlet />
            </DeviceRecordTitle.Provider>
          </PageHeaderSlot.Provider>
        </div>
      </DesignAppShell>
    </>
  )
}
