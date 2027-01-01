import { useEffect } from 'react'
import { consoleAction } from '../lib/console-observation'
import { createBrowserRouter, isRouteErrorResponse, Navigate, useLocation, useParams, useRouteError } from 'react-router'
import { useCapabilities } from '../auth/CapabilityContext'
import { complianceDeviceRedirect, consoleRedirectForPath, consoleRoutes, firstAccessibleRoute, settingsAccessRedirect } from './route-manifest'
import { Button, DataLoadingState, EmptyState, ErrorState } from '../components'
import { createOwnerApiClient } from '../admin-api'
import { DashboardPage } from '../features/dashboard/DashboardPage'
import { preauthorisationsRedirect } from '../features/enrolment-hub/enrolment-hub'
import { AppShell } from './AppShell'
import { changeReviewTool } from '../features/library-change-review/change-review'
import { consoleHref } from '../lib/console-links'
import { NotFoundPage } from './NotFoundPage'

const ownerApi = createOwnerApiClient()

/** A failed page, with a way out. Stays inside the shell when a page fails. */
function RouteError() {
  const error = useRouteError()
  useEffect(() => consoleAction('route.error'), [error])
  const message = isRouteErrorResponse(error)
    ? `The requested console route returned ${error.status}.`
    : 'This page could not be displayed.'
  return (
    <div className="flex flex-col items-start gap-3">
      <ErrorState message={message} />
      <div className="flex flex-wrap gap-2">
        <Button onClick={() => { consoleAction('retry'); window.location.reload() }}>Try again</Button>
        <Button variant="secondary" href="/">
          Go to Dashboard
        </Button>
      </div>
    </div>
  )
}

/** The shell itself failed, so the recovery is the whole page. */
function ShellError() {
  return (
    <main>
      <RouteError />
    </main>
  )
}

function EffectivePolicyRoute({ Page }: { readonly Page: typeof import('../features/effective-policy/EffectivePolicyPage').EffectivePolicyPage }) {
  const { deviceId } = useParams()
  if (deviceId === undefined)
    return (
      <ErrorState
        message="Effective policy unavailable. No device identifier was supplied for this route."
        action={<Button href="/devices">Back to devices</Button>}
      />
    )
  return <Page deviceId={deviceId} />
}

/**
 * Settings hosts Access sections as separate tabs; old `?tab=` links follow
 * them. Old Access `?tab=authorisations` links open Enrolment >
 * Pre-authorisations first.
 */
function SettingsAccessRoute({ section, Page }: { readonly section: 'people-and-roles' | 'authentication' | 'api-tokens'; readonly Page: typeof import('../features/access/AccessPage').AccessPage }) {
  const { pathname, search, hash } = useLocation()
  const destination = preauthorisationsRedirect(pathname, search) ?? settingsAccessRedirect(pathname, search)
  if (destination !== undefined) return <Navigate replace to={`${destination}${hash}`} />
  return <Page section={section} />
}

function SettingsSetupRoute({ Page }: { readonly Page: typeof import('../features/settings-setup/SettingsSetupPage').SettingsSetupPage }) {
  const { pathname, search, hash } = useLocation()
  const destination = preauthorisationsRedirect(pathname, search) ?? settingsAccessRedirect(pathname, search)
  if (destination !== undefined) return <Navigate replace to={`${destination}${hash}`} />
  return <Page />
}

function SettingsDirectoryRoute({ Page }: { readonly Page: typeof import('../features/settings-directory/SettingsDirectoryPage').SettingsDirectoryPage }) {
  const { hash, search } = useLocation()
  if (changeReviewTool(hash) !== undefined)
    return <Navigate replace to={{ pathname: consoleHref('library-change-review'), search, hash }} />
  return <Page />
}

function LegacyRouteRedirect() {
  const { pathname, search, hash } = useLocation()
  const preauthorisations = preauthorisationsRedirect(pathname, search)
  if (preauthorisations !== undefined) return <Navigate replace to={`${preauthorisations}${hash}`} />
  const destination = consoleRedirectForPath(pathname)
  return destination === undefined ? <NotFoundPage subject="page" /> : <Navigate replace to={`${destination}${search}${hash}`} />
}

/** The old posture detail path opens the matching record's Compliance tab. */
function ComplianceDeviceRedirect() {
  const { pathname, search, hash } = useLocation()
  const destination = complianceDeviceRedirect(pathname, search, hash)
  return destination === undefined ? <NotFoundPage subject="page" /> : <Navigate replace to={destination} />
}

function DashboardRoute() {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const destination = firstAccessibleRoute(hasCapability, deviceGroupScoped)
  if (destination === undefined)
    return <EmptyState title="No console sections assigned" description="Ask an administrator to check your roles and device groups." />
  return destination === '/' ? <DashboardPage /> : <Navigate replace to={destination} />
}

export const consoleRouter = createBrowserRouter([
  {
    path: '/',
    Component: AppShell,
    HydrateFallback: () => (
      <main>
        <DataLoadingState label="Loading console" />
      </main>
    ),
    ErrorBoundary: ShellError,
    // A page that fails is caught here, inside the shell.
    children: [{ ErrorBoundary: RouteError, children: [
      { id: 'dashboard', index: true, Component: DashboardRoute },
      ...consoleRoutes.filter((route) => route.legacyPath !== route.path).map((route) => ({
        path: route.legacyPath.slice(1),
        Component: LegacyRouteRedirect,
      })),
      { id: 'fleet', path: 'devices', lazy: async () => ({ Component: (await import('../features/fleet/FleetRoute')).FleetRoute }) },
      { id: 'fleet-groups', path: 'devices/groups', lazy: async () => ({ Component: (await import('../features/fleet-groups/FleetGroupsPage')).FleetGroupsPage }) },
      // Cohorts merged into Groups; the retired path redirects to the assignments surface.
      { path: 'devices/groups/cohorts', Component: LegacyRouteRedirect },
      { id: 'fleet-group-detail', path: 'devices/groups/:groupId', lazy: async () => { const { GroupDetailPage } = await import('../features/fleet-groups/GroupDetailPage'); return { element: <GroupDetailPage tab="members" /> } } },
      { id: 'fleet-group-assigned', path: 'devices/groups/:groupId/assigned', lazy: async () => { const { GroupDetailPage } = await import('../features/fleet-groups/GroupDetailPage'); return { element: <GroupDetailPage tab="assigned" /> } } },
      { id: 'fleet-group-history', path: 'devices/groups/:groupId/history', lazy: async () => { const { GroupDetailPage } = await import('../features/fleet-groups/GroupDetailPage'); return { element: <GroupDetailPage tab="history" /> } } },
      { id: 'fleet-enrollment', path: 'devices/enrolment', lazy: async () => { const { EnrolmentHubPage } = await import('../features/enrolment-hub/EnrolmentHubPage'); return { Component: () => <EnrolmentHubPage tab="claims" ade={ownerApi.ade} /> } } },
      { id: 'mdm-enrolments', path: 'devices/enrolment/mdm', lazy: async () => { const { EnrolmentHubPage } = await import('../features/enrolment-hub/EnrolmentHubPage'); return { Component: () => <EnrolmentHubPage tab="profiles" ade={ownerApi.ade} /> } } },
      { id: 'ade-devices', path: 'devices/enrolment/automated', lazy: async () => { const { EnrolmentHubPage } = await import('../features/enrolment-hub/EnrolmentHubPage'); return { Component: () => <EnrolmentHubPage tab="automated" ade={ownerApi.ade} adeProfiles={ownerApi.adeProfiles} /> } } },
      { id: 'ade-profiles', path: 'devices/enrolment/automated/profiles', lazy: async () => { const { ADEProfilesPage } = await import('../features/ade-profiles/ADEProfilesPage'); return { Component: () => <ADEProfilesPage api={ownerApi.adeProfiles} ade={ownerApi.ade} /> } } },
      { id: 'migration-waves', path: 'devices/enrolment/migration', lazy: async () => { const { EnrolmentHubPage } = await import('../features/enrolment-hub/EnrolmentHubPage'); return { Component: () => <EnrolmentHubPage tab="migration" ade={ownerApi.ade} /> } } },
      { id: 'migration-wave-detail', path: 'devices/enrolment/migration/:waveId', lazy: async () => { const { MigrationWavePage } = await import('../features/migration-waves/MigrationWavePage'); return { Component: () => <MigrationWavePage /> } } },
      { id: 'enrolment-preauthorisations', path: 'devices/enrolment/pre-authorisations', lazy: async () => { const { EnrolmentHubPage } = await import('../features/enrolment-hub/EnrolmentHubPage'); return { Component: () => <EnrolmentHubPage tab="preauthorisations" ade={ownerApi.ade} /> } } },
      { id: 'ade-device-detail', path: 'devices/automated/:recordId', lazy: async () => { const { ADEDeviceDetailPage } = await import('../features/fleet/ade-surface'); return { Component: () => <ADEDeviceDetailPage api={ownerApi.ade} /> } } },
      { id: 'fleet-certificates', path: 'devices/certificates', lazy: async () => ({ Component: (await import('../features/fleet-certificates/FleetCertificatesPage')).FleetCertificatesPage }) },
      { id: 'mdm-local-admin', path: 'devices/enrolment/local-admin', lazy: async () => ({ Component: (await import('../features/mdm-local-admin/MDMLocalAdminPage')).MDMLocalAdminPage }) },
      { id: 'mdm-package-catalogue', path: 'library/signed-packages', lazy: async () => { const { PackageCataloguePage } = await import('../features/mdm-package-catalogue/PackageCataloguePage'); return { Component: () => <PackageCataloguePage api={ownerApi.packageCatalogue} /> } } },
      { id: 'mdm-apps-catalogue', path: 'library/apps', lazy: async () => { const { AppsCataloguePage } = await import('../features/mdm-apps-catalogue/AppsCataloguePage'); return { Component: () => <AppsCataloguePage api={ownerApi.appsCatalogue} /> } } },
      { id: 'device-details', path: 'devices/details', lazy: async () => { const { DeviceDetailsImportPage } = await import('../features/fleet/DeviceDetailsImportPage'); return { Component: () => <DeviceDetailsImportPage /> } } },
      { id: 'directory-users', path: 'devices/users', lazy: async () => { const { DirectoryUsersPage } = await import('../features/directory-users/DirectoryUsersPage'); return { Component: () => <DirectoryUsersPage /> } } },
      { id: 'directory-user-detail', path: 'devices/users/:directoryUserId', lazy: async () => { const { DirectoryUserPage } = await import('../features/directory-users/DirectoryUserPage'); return { Component: () => <DirectoryUserPage /> } } },
      { id: 'fleet-device', path: 'devices/:deviceId', lazy: async () => ({ Component: (await import('../features/fleet/DeviceDetailPage')).DeviceDetailPage }) },
      { id: 'fleet-device-effective-policy', path: 'devices/:deviceId/effective-policy', lazy: async () => { const { EffectivePolicyPage } = await import('../features/effective-policy/EffectivePolicyPage'); return { Component: () => <EffectivePolicyRoute Page={EffectivePolicyPage} /> } } },
      { id: 'fleet-device-effective-configuration', path: 'devices/:deviceId/effective-configuration', lazy: async () => ({ Component: (await import('../features/mdm-configuration/EffectiveConfigurationPage')).EffectiveConfigurationPage }) },
      { id: 'packages', path: 'software', lazy: async () => ({ Component: (await import('../features/packages/PackagesPage')).PackagesPage }) },
      { id: 'package-detail', path: 'software/packages/:packageId', lazy: async () => ({ Component: (await import('../features/packages/PackageDetailPage')).PackageDetailPage }) },
      { id: 'vulnerabilities', path: 'software/vulnerabilities', lazy: async () => ({ Component: (await import('../features/vulnerabilities/VulnerabilitiesPage')).VulnerabilitiesPage }) },
      { id: 'licences', path: 'software/licences', lazy: async () => ({ Component: (await import('../features/packages/LicensesPage')).LicensesPage }) },
      { id: 'brew-configuration', path: 'software/homebrew-settings', lazy: async () => ({ Component: (await import('../features/brew-configuration/BrewConfigurationPage')).BrewConfigurationPage }) },
      { id: 'version-locks', path: 'software/version-locks', lazy: async () => ({ Component: (await import('../features/version-locks/VersionLocksPage')).VersionLocksPage }) },
      { id: 'patch-report', path: 'software/patch-report', element: <Navigate replace to="/activity/reports?type=title-patch" /> },
      { id: 'lifecycle-deadlines', path: 'software/lifecycle-deadlines', lazy: async () => ({ Component: (await import('../features/lifecycle-deadlines/LifecycleDeadlinesPage')).LifecycleDeadlinesPage }) },
      { id: 'commands', path: 'activity/commands', lazy: async () => { const { CommandsPage } = await import('../features/commands/CommandsPage'); return { Component: () => <CommandsPage client={ownerApi} /> } } },
      { id: 'command-analytics', path: 'activity/command-analytics', lazy: async () => ({ Component: (await import('../features/command-analytics/CommandAnalyticsPage')).CommandAnalyticsPage }) },
      { id: 'custom-attributes', path: 'devices/attributes', lazy: async () => ({ Component: (await import('../features/custom-attributes/CustomAttributesPage')).CustomAttributesPage }) },
      { id: 'taps', path: 'software/taps', lazy: async () => ({ Component: (await import('../features/taps/TapsPage')).TapsPage }) },
      { id: 'operations', path: 'activity', lazy: async () => ({ Component: (await import('../features/operations/OperationsPage')).OperationsPage }) },
      { id: 'operation-detail', path: 'activity/operations/:operationId', lazy: async () => ({ Component: (await import('../features/operations/OperationDetailPage')).OperationDetailPage }) },
      { id: 'campaign-detail', path: 'activity/campaigns/:campaignId', lazy: async () => ({ Component: (await import('../features/operations/CampaignDetailPage')).CampaignDetailPage }) },
      { id: 'ubuntu-updates', path: 'activity/ubuntu-security-updates', lazy: async () => ({ Component: (await import('../features/operations/UbuntuUpdatesPage')).UbuntuUpdatesPage }) },
      { id: 'ubuntu-update-detail', path: 'activity/ubuntu-security-updates/:runId', lazy: async () => ({ Component: (await import('../features/operations/UbuntuUpdateDetailPage')).UbuntuUpdateDetailPage }) },
      { id: 'releases', path: 'activity/releases', lazy: async () => ({ Component: (await import('../features/releases/ReleasesPage')).ReleasesPage }) },
      { id: 'release-detail', path: 'activity/releases/:releaseId', lazy: async () => ({ Component: (await import('../features/releases/ReleaseDetailPage')).ReleaseDetailPage }) },
      { id: 'policy', path: 'software/admission', lazy: async () => ({ Component: (await import('../features/policy/PolicyPage')).PolicyPage }) },
      { id: 'policy-revision', path: 'software/admission/revisions/:revision', lazy: async () => ({ Component: (await import('../features/policy/PolicyRevisionDetailPage')).PolicyRevisionDetailPage }) },
      { id: 'settings-setup', path: 'settings', lazy: async () => { const { SettingsSetupPage } = await import('../features/settings-setup/SettingsSetupPage'); return { Component: () => <SettingsSetupRoute Page={SettingsSetupPage} /> } } },
      { id: 'settings-directory', path: 'settings/all', lazy: async () => { const { SettingsDirectoryPage } = await import('../features/settings-directory/SettingsDirectoryPage'); return { Component: () => <SettingsDirectoryRoute Page={SettingsDirectoryPage} /> } } },
      { id: 'runtime-settings', path: 'settings/features', lazy: async () => ({ Component: (await import('../features/runtime-settings/RuntimeSettingsPage')).RuntimeSettingsPage }) },
      { id: 'third-party-patcher', path: 'settings/third-party-patcher', lazy: async () => ({ Component: (await import('../features/third-party-patcher/ThirdPartyPatcherPage')).ThirdPartyPatcherPage }) },
      { id: 'organisation', path: 'settings/organisation', lazy: async () => ({ Component: (await import('../features/organisation/OrganisationPage')).OrganisationPage }) },
      { id: 'access', path: 'settings/people', lazy: async () => { const { AccessPage } = await import('../features/access/AccessPage'); return { Component: () => <SettingsAccessRoute key="people-and-roles" section="people-and-roles" Page={AccessPage} /> } } },
      { id: 'authentication', path: 'settings/authentication', lazy: async () => { const { AccessPage } = await import('../features/access/AccessPage'); return { Component: () => <SettingsAccessRoute key="authentication" section="authentication" Page={AccessPage} /> } } },
      { id: 'api-tokens', path: 'settings/api-tokens', lazy: async () => { const { AccessPage } = await import('../features/access/AccessPage'); return { Component: () => <SettingsAccessRoute key="api-tokens" section="api-tokens" Page={AccessPage} /> } } },
      { id: 'governance', path: 'settings/governance', lazy: async () => ({ Component: (await import('../features/governance/GovernancePage')).GovernancePage }) },
      { id: 'requests', path: 'software/requests', lazy: async () => ({ Component: (await import('../features/requests/RequestsPage')).RequestsPage }) },
      { id: 'reports', path: 'activity/reports', lazy: async () => ({ Component: (await import('../features/reports/ReportsPage')).ReportsPage }) },
      { id: 'exports', path: 'activity/exports', lazy: async () => ({ Component: (await import('../features/export/ExportPage')).ExportPage }) },
      { id: 'system', path: 'settings/system', lazy: async () => ({ Component: (await import('../features/system/SystemPage')).SystemPage }) },
      { id: 'mdm-cohorts', path: 'devices/groups/assignments', lazy: async () => ({ Component: (await import('../features/mdm-cohorts/MDMCohortsPage')).MDMCohortsPage }) },
      { id: 'library-change-review', path: 'library/change-review', lazy: async () => ({ Component: (await import('../features/library-change-review/ChangeReviewPage')).ChangeReviewPage }) },
      { id: 'mdm-configuration', path: 'library', lazy: async () => ({ Component: (await import('../features/mdm-configuration/ConfigurationLibraryPage')).ConfigurationLibraryPage }) },
      { id: 'mdm-configuration-new', path: 'library/configuration/new', lazy: async () => ({ Component: (await import('../features/mdm-configuration/ConfigurationBuilderPage')).ConfigurationBuilderPage }) },
      { id: 'mdm-configuration-rollouts', path: 'library/configuration/rollouts', lazy: async () => ({ Component: (await import('../features/mdm-configuration/ConfigurationRolloutsPage')).ConfigurationRolloutsPage }) },
      { id: 'mdm-configuration-detail', path: 'library/configuration/:family/:configurationId', lazy: async () => ({ Component: (await import('../features/mdm-configuration/ConfigurationDetailPage')).ConfigurationDetailPage }) },
      { id: 'mdm-configuration-edit', path: 'library/configuration/:family/:configurationId/edit', lazy: async () => ({ Component: (await import('../features/mdm-configuration/ConfigurationBuilderPage')).ConfigurationEditPage }) },
      { id: 'mdm-update-latest', path: 'compliance/os-updates', lazy: async () => ({ Component: (await import('../features/mdm-update-latest/MDMUpdateLatestPage')).MDMUpdateLatestPage }) },
      { id: 'compliance-overview', path: 'compliance', lazy: async () => ({ Component: (await import('../features/compliance/CompliancePage')).CompliancePage }) },
      { id: 'mdm-posture', path: 'compliance/device-posture', lazy: async () => ({ Component: (await import('../features/mdm-posture/MDMPosturePage')).MDMPosturePage }) },
      { id: 'benchmarks', path: 'compliance/benchmarks', lazy: async () => ({ Component: (await import('../features/benchmarks/BenchmarksPage')).BenchmarksPage }) },
      { id: 'check-policies', path: 'compliance/check-policies', lazy: async () => ({ Component: (await import('../features/compliance-check-policies/CheckPoliciesPage')).CheckPoliciesPage }) },
      { id: 'mdm-posture-device', path: 'compliance/devices/:enrolmentId', Component: ComplianceDeviceRedirect },
      { id: 'mdm-declarations', path: 'library/declarations', lazy: async () => ({ Component: (await import('../features/mdm-declarations/MDMDeclarationsPage')).MDMDeclarationsPage }) },
      { id: 'mdm-profiles', path: 'library/configuration/import', lazy: async () => ({ Component: (await import('../features/mdm-profiles/MDMProfilesPage')).MDMProfilesPage }) },
      { id: 'mdm-enrolment-detail', path: 'devices/enrolments/:enrolmentId', lazy: async () => ({ Component: (await import('../features/mdm-enrolments/MDMEnrolmentDetailPage')).MDMEnrolmentDetailPage }) },
      { id: 'mdm-baseline', path: 'compliance/macos-baseline', lazy: async () => ({ Component: (await import('../features/mdm-baseline/MDMBaselinePage')).MDMBaselinePage }) },
      { id: 'mdm-service-certificates', path: 'settings/service-certificates', lazy: async () => ({ Component: (await import('../features/mdm-service-certificates/MDMServiceCertificatesPage')).MDMServiceCertificatesPage }) },
      { id: 'enrolment-identity-issuer', path: 'settings/enrolment-identity-issuer', lazy: async () => ({ Component: (await import('../features/enrolment-issuer/EnrolmentIssuerPage')).EnrolmentIssuerPage }) },
      { id: 'policy-signing-key', path: 'settings/policy-signing-key', lazy: async () => ({ Component: (await import('../features/policy-signing-key/PolicySigningKeyPage')).PolicySigningKeyPage }) },
      { id: 'mdm-onboarding', path: 'settings/mdm-onboarding', lazy: async () => ({ Component: (await import('../features/mdm-onboarding/MDMPushOnboardingPage')).MDMPushOnboardingPage }) },
      { id: 'apps-books-setup', path: 'settings/apps-and-books', lazy: async () => { const { AppsBooksSetupPage } = await import('../features/mdm-apps-locations/AppsBooksSetupPage'); return { Component: () => <AppsBooksSetupPage api={ownerApi.appsLocations} /> } } },
      { id: 'endpoint-secrets', path: 'settings/secrets', lazy: async () => ({ Component: (await import('../features/endpoint-secrets/EndpointSecretsPage')).EndpointSecretsPage }) },
      { id: 'policy-terms', path: 'software/policy-terms', lazy: async () => ({ Component: (await import('../features/policy-terms/PolicyTermsPage')).PolicyTermsPage }) },
      { id: 'upgrade-safety', path: 'software/upgrade-safety', lazy: async () => ({ Component: (await import('../features/upgrade-safety/UpgradeSafetyPage')).UpgradeSafetyPage }) },
      { id: 'conformance', path: 'compliance/conformance', lazy: async () => ({ Component: (await import('../features/conformance/ConformancePage')).ConformancePage }) },
      { id: 'diagnostics-level', path: 'settings/diagnostics', lazy: async () => ({ Component: (await import('../features/diagnostics-level/DiagnosticsLevelPage')).DiagnosticsLevelPage }) },
      { id: 'vetted-commands', path: 'library/commands', lazy: async () => ({ Component: (await import('../features/vetted-commands/VettedCommandsPage')).VettedCommandsPage }) },
      { id: 'managed-scripts', path: 'library/scripts', lazy: async () => ({ Component: (await import('../features/managed-scripts/ManagedScriptsPage')).ManagedScriptsPage }) },
      { id: 'managed-script-detail', path: 'library/scripts/:scriptId', lazy: async () => ({ Component: (await import('../features/managed-scripts/ManagedScriptDetailPage')).ManagedScriptDetailPage }) },
      { id: 'notifications', path: 'settings/notifications', lazy: async () => ({ Component: (await import('../features/notifications/NotificationsPage')).NotificationsPage }) },
      { id: 'brewfiles', path: 'library/brewfiles', lazy: async () => ({ Component: (await import('../features/brewfiles/BrewfilesPage')).BrewfilesPage }) },
      { id: 'audit-export', path: 'activity/audit-export', lazy: async () => ({ Component: (await import('../features/audit-export/AuditExportPage')).AuditExportRoute }) },
      { id: 'remediation', path: 'compliance/remediation', lazy: async () => ({ Component: (await import('../features/remediation/RemediationPage')).RemediationPage }) },
      { id: 'remediation-settings', path: 'settings/remediation', lazy: async () => ({ Component: (await import('../features/remediation/RemediationPage')).RemediationPage }) },
      { id: 'maintenance-windows', path: 'compliance/maintenance-windows', lazy: async () => ({ Component: (await import('../features/remediation/MaintenanceWindowsPage')).MaintenanceWindowsPage }) },
      { path: '*', element: <NotFoundPage subject="page" /> },
    ] }],
  },
])
