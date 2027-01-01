import { useCallback, useEffect, useMemo, useState } from 'react'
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
import {
  Link,
  Outlet,
  useLocation,
  useNavigate,
  useNavigationType,
} from 'react-router'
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
  AlertContext,
  HealthBanner,
  PlatformHealthProvider,
  ShellHealthPill,
} from './HealthBanner'
import { ShellHealthReadsProvider } from './shell-health-reads'
import { ShellHelp } from './ShellHelp'
import { useListReturn } from './list-return'
import { AddDeviceReturnLink } from '../features/add-device/AddDeviceReturnLink'
import { SetupReturnLink } from '../features/settings-setup/SetupReturnLink'
import { ShellReleaseVersion } from './ShellReleaseVersion'
import { complianceDevicesHref } from '../features/compliance/compliance-model'
import type { DeviceReviewIntent } from '../features/device-record/device-action-intent'
import { GlobalSearchPalette } from '../features/global-search/GlobalSearchPalette'
import { ElevatedModeIndicator } from '../features/auth/elevated-mode-indicator'
import {
  consoleRouteForPath,
  consoleRouteVisible,
  consoleTitleForPath,
  type ConsoleRouteDefinition,
} from './route-manifest'

import { operatorDestinations, operatorHome } from './operator-navigation'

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
  hasCapability: Parameters<typeof operatorDestinations>[0],
  deviceGroupScoped = false,
) {
  const activeSection = operatorHome(consoleRouteForPath(pathname))?.section
  return operatorDestinations(hasCapability, deviceGroupScoped).map(
    ({ section, path }) => {
      const Icon = sectionIcons[section]
      return {
        label: section,
        href: path,
        icon: <Icon size={19} weight="duotone" aria-hidden="true" />,
        active: activeSection === section,
      }
    },
  )
}

/**
 * Built-in shortcuts are distinct from the operator’s saved views in the Devices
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

// These native disclosures contain forms and checkboxes. Keep them mounted
// when closed so an unfinished filter or saved view survives dismissal.
function watchToolbarMenus() {
  const openMenus = () =>
    document.querySelectorAll<HTMLDetailsElement>(
      'details[data-console-menu][open]',
    )
  const outside = (event: Event) => {
    const modal =
      event.target instanceof Element
        ? event.target.closest('[aria-modal="true"]')
        : null
    for (const menu of openMenus()) {
      // The confirmation dialog belongs to Elevate. Its result is displayed
      // back in the account menu. A containing mobile sheet is still outside.
      if (
        modal &&
        !modal.contains(menu) &&
        menu.classList.contains('session-menu')
      )
        continue
      if (!event.composedPath().includes(menu)) menu.open = false
    }
  }
  const escape = (event: KeyboardEvent) => {
    if (event.key !== 'Escape' || event.defaultPrevented) return
    if (event.target instanceof Element && event.target.closest('.ui-dialog'))
      return
    for (const menu of openMenus()) {
      menu.open = false
      menu.querySelector('summary')?.focus()
      event.preventDefault()
    }
  }
  document.addEventListener('pointerdown', outside, true)
  document.addEventListener('focusin', outside, true)
  document.addEventListener('keydown', escape)
  return () => {
    document.removeEventListener('pointerdown', outside, true)
    document.removeEventListener('focusin', outside, true)
    document.removeEventListener('keydown', escape)
  }
}

function ShellFrame() {
  const { hasCapability, deviceGroupScoped, sessionIdentity } =
    useCapabilities()
  const { pathname, search, state, key } = useLocation()
  const navigationType = useNavigationType()
  useEffect(watchToolbarMenus, [])
  useEffect(() => {
    if (navigationType !== 'PUSH' || !state?.fromConsoleSearch) return
    // A lazy route may publish its heading after the palette has closed.
    const shell = document.querySelector('.console-v2-shell')
    if (!shell) return
    const focusTitle = () => {
      const title = shell.querySelector<HTMLElement>('h1')
      if (!title) return
      observer.disconnect()
      title.tabIndex = -1
      title.focus({ preventScroll: true })
    }
    const observer = new MutationObserver(focusTitle)
    observer.observe(shell, { subtree: true, childList: true })
    const frame = requestAnimationFrame(focusTitle)
    return () => {
      observer.disconnect()
      cancelAnimationFrame(frame)
    }
  }, [key, navigationType, state])
  const navigate = useNavigate()
  const openSearchResult = (
    href: string,
    deviceReview?: DeviceReviewIntent & { id: string },
  ) => {
    setDrawerOpen(false)
    void navigate(href, { state: { fromConsoleSearch: true, deviceReview } })
  }
  const { contentRef, rememberRow } = useListReturn(sessionIdentity)
  const [drawerState, setDrawerState] = useState({ pathname, open: false })
  const drawerOpen = drawerState.pathname === pathname && drawerState.open
  const setDrawerOpen = (open: boolean) => setDrawerState({ pathname, open })
  // The published block renders the scrolling region as a bare main element
  // with no prop for it, so the keyboard stop is applied from the content
  // wrapper this shell owns.
  const onContent = useCallback(
    (node: HTMLDivElement | null) => {
      contentRef.current = node
      node?.closest('main')?.setAttribute('tabindex', '0')
    },
    [contentRef],
  )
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

  return (
    <>
      <UnsavedChangesGuard />
      <DesignAppShell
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
        context={operatorHome(route)?.section}

        productName="BrewMDM"
        nav={[]}
        navLabel="Navigation"
        sidebarFooter={
          <>
            <nav className="console-navigation" aria-label="Sections">
              {nav.map((item) => (
                <div key={item.href}>
                  <Link
                    className="console-navigation__section"
                    to={item.href}
                    aria-current={item.active ? 'page' : undefined}
                  >
                    {item.icon}
                    {item.label}
                  </Link>
                  {item.active && <SectionTabs key={pathname} />}
                </div>
              ))}
              {visibleSavedViews.length > 0 && (
                <details className="console-navigation__shortcuts" open>
                  <summary>Fleet shortcuts</summary>
                  {visibleSavedViews.map((item) => (
                    <Link
                      key={item.href}
                      to={item.href}
                      aria-current={item.active ? 'page' : undefined}
                    >
                      {item.icon}
                      {item.label}
                    </Link>
                  ))}
                </details>
              )}
            </nav>
            <ElevatedModeIndicator />
            <div id="console-session-panel" />
            <ShellReleaseVersion />
          </>
        }
        title={title}
        search={
          <>
            {!deviceGroupScoped && (
              <div className="platform-health-slot">
                <HealthBanner />
              </div>
            )}
            <GlobalSearchPalette navigate={openSearchResult} />
            <div id="console-density-panel" />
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
                  navigate={openSearchResult}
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
                    <p className="console-v2-shell__micro-label">
                      Fleet shortcuts
                    </p>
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
            <Breadcrumbs recordTitle={recordTitle} />
            <SectionTabs narrow />
            <SetupReturnLink />
            <AddDeviceReturnLink />
            {tabDestination !== null && (
              <div className="console-v2-shell__section-heading">
                {/* The outlet supplies the real title and controls. Denied
                    pages without a header still have a title. */}
                <div ref={setHeadingTarget} />
                {!hasPageHeader && <PageHeader title={tabDestination.label} />}
              </div>
            )}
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
          onClickCapture={rememberRow}
          tabIndex={-1}
        >
          <PageHeaderSlot.Provider value={headingSlot}>
            <DeviceRecordTitle.Provider value={publishRecordTitle}>
              {!deviceGroupScoped && <AlertContext />}
              <Outlet />
            </DeviceRecordTitle.Provider>
          </PageHeaderSlot.Provider>
        </div>
      </DesignAppShell>
    </>
  )
}
