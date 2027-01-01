import { matchRoutes } from 'react-router'
import type { ConsoleCapability } from '../auth-client'

export const consoleSections = ['Overview', 'Devices', 'Enrolment', 'Library', 'Software', 'Compliance', 'Activity', 'Settings'] as const

export type ConsoleSection = (typeof consoleSections)[number]

export interface ConsoleRouteDefinition {
  readonly id: string
  readonly path: string
  readonly legacyPath: string
  readonly testPath: string
  readonly label: string
  readonly searchTerms?: string
  readonly navigation: boolean
  readonly section: ConsoleSection
  readonly rail: boolean
  readonly tab: string | null
  readonly capability: ConsoleCapability | null
  readonly requiredCapability?: ConsoleCapability
  /** A second, independently authorised panel can make the same page useful. */
  readonly alternateCapability?: ConsoleCapability
  /** The page supplies the title; workspace selects the shell's content measure. */
  readonly workspace?: 'table' | 'form' | 'page'
  /** The outlet's permission state has no title of its own. */
  readonly shellTitleWhenDenied?: true
  /** A cross-section shortcut must not replace a session's landing page. */
  readonly shortcut?: true
  /** Reachable when the session's role assignment is scoped to device groups (#2927). */
  readonly deviceGroupScoped?: true
}

// Legacy paths remain aliases for one release; hidden transition bodies keep their
// own identifiers and controls until the corresponding consolidation ships.
export const consoleRoutes = [
  { id: 'dashboard', path: '/', testPath: '/', label: 'Dashboard', navigation: true, section: 'Overview', rail: true, tab: null, capability: 'fleet.read', legacyPath: '/' },
  { id: 'fleet', path: '/devices', testPath: '/devices', label: 'All devices', navigation: true, section: 'Devices', rail: true, tab: 'fleet', capability: 'fleet.read', workspace: 'table', shellTitleWhenDenied: true, deviceGroupScoped: true, searchTerms: 'inventory', legacyPath: '/fleet' },
  { id: 'device-details', path: '/devices/details', testPath: '/devices/details', label: 'Device details', navigation: false, section: 'Devices', rail: false, tab: 'fleet', capability: 'fleet.metadata.read', legacyPath: '/devices/details' },
  { id: 'fleet-device', path: '/devices/:deviceId', testPath: '/devices/11111111-1111-4111-8111-111111111111', label: 'Device detail', navigation: false, section: 'Devices', rail: false, tab: 'fleet', capability: 'fleet.read', deviceGroupScoped: true, legacyPath: '/fleet/devices/:deviceId' },
  { id: 'fleet-device-effective-policy', path: '/devices/:deviceId/effective-policy', testPath: '/devices/11111111-1111-4111-8111-111111111111/effective-policy', label: 'Effective policy', navigation: false, section: 'Devices', rail: false, tab: 'fleet', capability: 'policy.read', deviceGroupScoped: true, legacyPath: '/fleet/devices/:deviceId/effective-policy' },
  { id: 'fleet-device-effective-configuration', path: '/devices/:deviceId/effective-configuration', testPath: '/devices/11111111-1111-4111-8111-111111111111/effective-configuration', label: 'Effective configuration', navigation: false, section: 'Devices', rail: false, tab: 'fleet', capability: 'fleet.read', deviceGroupScoped: true, legacyPath: '/fleet/devices/:deviceId/effective-configuration' },
  { id: 'fleet-groups', path: '/devices/groups', testPath: '/devices/groups', label: 'Groups', navigation: true, section: 'Devices', rail: false, tab: 'fleet-groups', capability: 'device-groups.read', legacyPath: '/fleet/groups' },
  { id: 'fleet-group-detail', path: '/devices/groups/:groupId', testPath: '/devices/groups/11111111-1111-4111-8111-111111111111', label: 'Group detail', navigation: false, section: 'Devices', rail: false, tab: 'fleet-groups', capability: 'device-groups.read', legacyPath: '/fleet/groups/:groupId' },
  { id: 'fleet-group-assigned', path: '/devices/groups/:groupId/assigned', testPath: '/devices/groups/11111111-1111-4111-8111-111111111111/assigned', label: 'Group assigned items', navigation: false, section: 'Devices', rail: false, tab: 'fleet-groups', capability: 'device-groups.read', legacyPath: '/devices/groups/:groupId/assigned' },
  { id: 'fleet-group-history', path: '/devices/groups/:groupId/history', testPath: '/devices/groups/11111111-1111-4111-8111-111111111111/history', label: 'Group history', navigation: false, section: 'Devices', rail: false, tab: 'fleet-groups', capability: 'device-groups.read', legacyPath: '/devices/groups/:groupId/history' },
  { id: 'mdm-cohorts', path: '/devices/groups/assignments', testPath: '/devices/groups/assignments', label: 'Group assignments', navigation: false, section: 'Devices', rail: false, tab: 'fleet-groups', capability: 'operations.read', legacyPath: '/fleet/mdm-cohorts' },
  { id: 'fleet-enrollment', path: '/devices/enrolment', testPath: '/devices/enrolment', label: 'Add a device', navigation: true, section: 'Enrolment', rail: true, tab: 'fleet-enrollment', capability: 'device.approve', searchTerms: 'enroll a device', legacyPath: '/fleet/enrollment' },
  { id: 'mdm-enrolments', path: '/devices/enrolment/mdm', testPath: '/devices/enrolment/mdm', label: 'MDM-only enrolments', navigation: true, section: 'Enrolment', rail: false, tab: 'mdm-enrolments', capability: 'fleet.read', legacyPath: '/fleet/mdm-enrolments' },
  { id: 'mdm-enrolment-detail', path: '/devices/enrolments/:enrolmentId', testPath: '/devices/enrolments/11111111-1111-4111-8111-111111111111', label: 'MDM device enrolment', navigation: false, section: 'Devices', rail: false, tab: 'fleet', capability: 'fleet.read', deviceGroupScoped: true, legacyPath: '/fleet/mdm-enrolments/:enrolmentId' },
  { id: 'ade-devices', path: '/devices/enrolment/automated', testPath: '/devices/enrolment/automated', label: 'Automated', navigation: true, section: 'Enrolment', rail: false, tab: 'ade-devices', capability: 'fleet.read', searchTerms: 'ADE automated device enrolment', legacyPath: '/fleet/ade-devices' },
  { id: 'ade-profiles', path: '/devices/enrolment/automated/profiles', testPath: '/devices/enrolment/automated/profiles', label: 'Automated enrolment profiles', navigation: false, section: 'Enrolment', rail: false, tab: 'ade-devices', capability: 'fleet.read', legacyPath: '/devices/enrolment/automated/profiles' },
  { id: 'migration-waves', path: '/devices/enrolment/migration', testPath: '/devices/enrolment/migration', label: 'Move from another MDM', navigation: true, section: 'Enrolment', rail: false, tab: 'migration-waves', capability: 'fleet.read', legacyPath: '/devices/enrolment/migration' },
  { id: 'migration-wave-detail', path: '/devices/enrolment/migration/:waveId', testPath: '/devices/enrolment/migration/11111111-1111-4111-8111-111111111111', label: 'Migration wave', navigation: false, section: 'Enrolment', rail: false, tab: 'migration-waves', capability: 'fleet.read', legacyPath: '/devices/enrolment/migration/:waveId' },
  { id: 'enrolment-preauthorisations', path: '/devices/enrolment/pre-authorisations', testPath: '/devices/enrolment/pre-authorisations', label: 'Pre-authorisations', navigation: true, section: 'Enrolment', rail: false, tab: 'enrolment-preauthorisations', capability: 'device.approve', legacyPath: '/devices/enrolment/pre-authorisations' },
  { id: 'ade-device-detail', path: '/devices/automated/:recordId', testPath: '/devices/automated/QUNUSVZF', label: 'ADE device', navigation: false, section: 'Enrolment', rail: false, tab: 'ade-devices', capability: 'fleet.read', legacyPath: '/fleet/ade-devices/:recordId' },
  { id: 'fleet-certificates', path: '/devices/certificates', testPath: '/devices/certificates', label: 'Certificates', navigation: true, section: 'Devices', rail: false, tab: 'fleet-certificates', capability: 'fleet.read', legacyPath: '/devices/certificates' },
  { id: 'mdm-local-admin', path: '/devices/enrolment/local-admin', testPath: '/devices/enrolment/local-admin', label: 'Managed administrator', navigation: true, section: 'Devices', rail: false, tab: 'mdm-local-admin', capability: 'fleet.read', legacyPath: '/fleet/mdm-local-admin' },
  { id: 'custom-attributes', path: '/devices/attributes', testPath: '/devices/attributes', label: 'Attributes', navigation: true, section: 'Devices', rail: false, tab: 'custom-attributes', capability: 'custom-attributes.read', legacyPath: '/custom-attributes' },
  { id: 'directory-users', path: '/devices/users', testPath: '/devices/users', label: 'Assigned users', navigation: true, section: 'Devices', rail: false, tab: 'directory-users', capability: 'fleet.metadata.read', legacyPath: '/devices/users' },
  { id: 'directory-user-detail', path: '/devices/users/:directoryUserId', testPath: '/devices/users/11111111-1111-4111-8111-111111111111', label: 'Assigned user', navigation: false, section: 'Devices', rail: false, tab: 'directory-users', capability: 'fleet.metadata.read', legacyPath: '/devices/users/:directoryUserId' },
  { id: 'mdm-configuration', path: '/library', testPath: '/library', label: 'Configuration', navigation: true, section: 'Library', rail: true, tab: 'mdm-configuration', capability: 'fleet.read', legacyPath: '/fleet/mdm-configuration', workspace: 'table', shellTitleWhenDenied: true },
  { id: 'mdm-configuration-new', path: '/library/configuration/new', testPath: '/library/configuration/new', label: 'New configuration', navigation: false, section: 'Library', rail: false, tab: 'mdm-configuration', capability: 'fleet.read', legacyPath: '/fleet/mdm-configuration/new' },
  { id: 'mdm-configuration-rollouts', path: '/library/configuration/rollouts', testPath: '/library/configuration/rollouts', label: 'Configuration rollouts', navigation: true, section: 'Library', rail: false, tab: 'mdm-configuration', capability: 'operations.read', requiredCapability: 'fleet.read', legacyPath: '/library/configuration/rollouts', workspace: 'page' },
  { id: 'mdm-configuration-detail', path: '/library/configuration/:family/:configurationId', testPath: '/library/configuration/declaration/11111111-1111-4111-8111-111111111111', label: 'Configuration detail', navigation: false, section: 'Library', rail: false, tab: 'mdm-configuration', capability: 'fleet.read', legacyPath: '/fleet/mdm-configuration/:family/:configurationId' },
  { id: 'mdm-configuration-edit', path: '/library/configuration/:family/:configurationId/edit', testPath: '/library/configuration/declaration/11111111-1111-4111-8111-111111111111/edit', label: 'Edit configuration', navigation: false, section: 'Library', rail: false, tab: 'mdm-configuration', capability: 'fleet.read', legacyPath: '/fleet/mdm-configuration/:family/:configurationId/edit' },
  { id: 'mdm-profiles', path: '/library/configuration/import', testPath: '/library/configuration/import', label: 'Import', navigation: false, section: 'Library', rail: false, tab: 'mdm-configuration', capability: 'operations.read', legacyPath: '/fleet/mdm-profiles' },
  { id: 'vetted-commands', path: '/library/commands', testPath: '/library/commands', label: 'Commands', navigation: true, section: 'Library', rail: false, tab: 'vetted-commands', capability: 'commands.read', legacyPath: '/vetted-commands' },
  { id: 'managed-scripts', path: '/library/scripts', testPath: '/library/scripts', label: 'Scripts', navigation: true, section: 'Library', rail: false, tab: 'managed-scripts', capability: 'scripts.run', workspace: 'table', shellTitleWhenDenied: true, deviceGroupScoped: true, legacyPath: '/library/scripts' },
  { id: 'managed-script-detail', path: '/library/scripts/:scriptId', testPath: '/library/scripts/11111111-1111-4111-8111-111111111111', label: 'Script detail', navigation: false, section: 'Library', rail: false, tab: 'managed-scripts', capability: 'scripts.run', workspace: 'page', shellTitleWhenDenied: true, deviceGroupScoped: true, legacyPath: '/library/scripts/:scriptId' },
  { id: 'library-change-review', path: '/library/change-review', testPath: '/library/change-review', label: 'Change review', navigation: true, section: 'Library', rail: false, tab: 'library-change-review', capability: 'fleet-config:plan', searchTerms: 'git plan git comparison compare git exports compare groups from github plan changes from git fleet configuration', legacyPath: '/library/change-review', workspace: 'page' },
  { id: 'mdm-declarations', path: '/library/declarations', testPath: '/library/declarations', label: 'Declarations', navigation: false, section: 'Library', rail: false, tab: 'mdm-configuration', capability: 'fleet.read', legacyPath: '/fleet/mdm-declarations', workspace: 'page' },
  { id: 'packages', path: '/software', testPath: '/software', label: 'Packages', navigation: true, section: 'Software', rail: true, tab: 'packages', capability: 'fleet.read', legacyPath: '/packages' },
  { id: 'mdm-package-catalogue', path: '/library/signed-packages', testPath: '/library/signed-packages', label: 'Signed packages', navigation: true, section: 'Software', rail: false, tab: 'mdm-package-catalogue', capability: 'fleet.read', deviceGroupScoped: true, legacyPath: '/library/signed-packages' },
  { id: 'mdm-apps-catalogue', path: '/library/apps', testPath: '/library/apps', label: 'Apps', navigation: true, section: 'Software', rail: false, tab: 'mdm-apps-catalogue', capability: 'fleet.read', searchTerms: 'applications application', legacyPath: '/fleet/mdm-apps-catalogue', workspace: 'table' },
  { id: 'brewfiles', path: '/library/brewfiles', testPath: '/library/brewfiles', label: 'Brewfiles', navigation: true, section: 'Software', rail: false, tab: 'brewfiles', capability: 'brewfiles.manage', legacyPath: '/brewfiles' },
  { id: 'third-party-patcher', path: '/settings/third-party-patcher', testPath: '/settings/third-party-patcher', label: 'Third-Party-Patcher', navigation: true, section: 'Software', rail: false, tab: 'third-party-patcher', shortcut: true, capability: 'operations.read', legacyPath: '/settings/third-party-patcher' },
  { id: 'package-detail', path: '/software/packages/:packageId', testPath: '/software/packages/formula~openssl%403', label: 'Package detail', navigation: false, section: 'Software', rail: false, tab: 'packages', capability: 'fleet.read', legacyPath: '/packages/:packageId' },
  { id: 'vulnerabilities', path: '/software/vulnerabilities', testPath: '/software/vulnerabilities', label: 'Vulnerabilities', navigation: true, section: 'Software', rail: false, tab: 'vulnerabilities', capability: 'vulnerabilities.read', deviceGroupScoped: true, legacyPath: '/vulnerabilities' },
  { id: 'licences', path: '/software/licences', testPath: '/software/licences', label: 'Licences', navigation: true, section: 'Software', rail: false, tab: 'licences', capability: 'fleet.read', searchTerms: 'licenses license', legacyPath: '/licences' },
  { id: 'taps', path: '/software/taps', testPath: '/software/taps', label: 'Taps', navigation: true, section: 'Software', rail: false, tab: 'taps', capability: 'fleet.read', legacyPath: '/taps' },
  { id: 'version-locks', path: '/software/version-locks', testPath: '/software/version-locks', label: 'Version locks', navigation: true, section: 'Software', rail: false, tab: 'version-locks', capability: 'fleet.read', legacyPath: '/version-locks' },
  { id: 'lifecycle-deadlines', path: '/software/lifecycle-deadlines', testPath: '/software/lifecycle-deadlines', label: 'Lifecycle deadlines', navigation: true, section: 'Software', rail: false, tab: 'lifecycle-deadlines', capability: 'fleet.read', legacyPath: '/lifecycle-deadlines' },
  { id: 'patch-report', path: '/software/patch-report', testPath: '/software/patch-report', label: 'Patch report in Activity', navigation: true, section: 'Software', rail: false, tab: 'patch-report', capability: 'reports.read', deviceGroupScoped: true, legacyPath: '/software/patch-report' },
  { id: 'policy', path: '/software/admission', testPath: '/software/admission', label: 'Admission', navigation: true, section: 'Software', rail: false, tab: 'policy', capability: 'policy.read', legacyPath: '/policy' },
  { id: 'policy-revision', path: '/software/admission/revisions/:revision', testPath: '/software/admission/revisions/1', label: 'Policy revision', navigation: false, section: 'Software', rail: false, tab: 'policy', capability: 'policy.read', legacyPath: '/policy/revisions/:revision' },
  { id: 'requests', path: '/software/requests', testPath: '/software/requests', label: 'Requests', navigation: true, section: 'Software', rail: false, tab: 'requests', capability: 'catalogue.requests.read', alternateCapability: 'fleet.read', legacyPath: '/requests' },
  { id: 'policy-terms', path: '/software/policy-terms', testPath: '/software/policy-terms', label: 'Policy terms', navigation: true, section: 'Software', rail: false, tab: 'policy-terms', capability: 'policy.read', legacyPath: '/policy-terms' },
  { id: 'upgrade-safety', path: '/software/upgrade-safety', testPath: '/software/upgrade-safety', label: 'Upgrade safety', navigation: true, section: 'Software', rail: false, tab: 'upgrade-safety', capability: 'policy.activate', legacyPath: '/software/upgrade-safety' },
  { id: 'brew-configuration', path: '/software/homebrew-settings', testPath: '/software/homebrew-settings', label: 'Homebrew settings', navigation: true, section: 'Software', rail: false, tab: 'brew-configuration', capability: 'brew-configuration.read', legacyPath: '/brew-configuration' },
  { id: 'compliance-overview', path: '/compliance', testPath: '/compliance', label: 'Overview', navigation: true, section: 'Compliance', rail: true, tab: 'compliance-overview', capability: 'fleet.read', legacyPath: '/compliance' },
  { id: 'mdm-posture', path: '/compliance/device-posture', testPath: '/compliance/device-posture', label: 'Device posture', navigation: true, section: 'Compliance', rail: false, tab: 'mdm-posture', capability: 'fleet.read', legacyPath: '/fleet/mdm-posture' },
  { id: 'mdm-posture-device', path: '/compliance/devices/:enrolmentId', testPath: '/compliance/devices/11111111-1111-4111-8111-111111111111', label: 'Device posture detail', navigation: false, section: 'Compliance', rail: false, tab: 'mdm-posture', capability: 'fleet.read', deviceGroupScoped: true, legacyPath: '/fleet/mdm-posture/:enrolmentId' },
  { id: 'check-policies', path: '/compliance/check-policies', testPath: '/compliance/check-policies', label: 'Check policies', navigation: false, section: 'Compliance', rail: false, tab: 'mdm-posture', capability: 'fleet.read', legacyPath: '/check-policies' },
  { id: 'benchmarks', path: '/compliance/benchmarks', testPath: '/compliance/benchmarks', label: 'Benchmarks', navigation: false, section: 'Compliance', rail: false, tab: 'mdm-posture', capability: 'fleet.read', legacyPath: '/benchmarks' },
  { id: 'conformance', path: '/compliance/conformance', testPath: '/compliance/conformance', label: 'Conformance', navigation: true, section: 'Compliance', rail: false, tab: 'conformance', capability: 'conformance.read', deviceGroupScoped: true, legacyPath: '/conformance' },
  { id: 'mdm-update-latest', path: '/compliance/os-updates', testPath: '/compliance/os-updates', label: 'OS updates', navigation: true, section: 'Compliance', rail: false, tab: 'mdm-update-latest', capability: 'operations.read', legacyPath: '/fleet/mdm-update-latest' },
  { id: 'mdm-baseline', path: '/compliance/macos-baseline', testPath: '/compliance/macos-baseline', label: 'macOS baseline', navigation: true, section: 'Compliance', rail: false, tab: 'mdm-baseline', capability: 'endpoint-secrets.manage', legacyPath: '/fleet/mdm-baseline' },
  { id: 'remediation', path: '/compliance/remediation', testPath: '/compliance/remediation', label: 'Remediation', navigation: true, section: 'Compliance', rail: false, tab: 'remediation', capability: 'remediation.manage', legacyPath: '/remediation' },
  { id: 'maintenance-windows', path: '/compliance/maintenance-windows', testPath: '/compliance/maintenance-windows', label: 'Quiet hours', navigation: true, section: 'Compliance', rail: false, tab: 'maintenance-windows', capability: 'remediation.manage', searchTerms: 'maintenance window maintenance windows', legacyPath: '/maintenance-windows' },
  { id: 'operations', path: '/activity', testPath: '/activity', label: 'Operations', navigation: true, section: 'Activity', rail: true, tab: 'operations', capability: 'operations.read', deviceGroupScoped: true, legacyPath: '/operations', workspace: 'table' },
  { id: 'operation-detail', path: '/activity/operations/:operationId', testPath: '/activity/operations/22222222-2222-4222-8222-222222222222', label: 'Operation detail', navigation: false, section: 'Activity', rail: false, tab: 'operations', capability: 'operations.read', deviceGroupScoped: true, legacyPath: '/operations/:operationId' },
  { id: 'campaign-detail', path: '/activity/campaigns/:campaignId', testPath: '/activity/campaigns/33333333-3333-4333-8333-333333333333', label: 'Campaign detail', navigation: false, section: 'Activity', rail: false, tab: 'operations', capability: 'operations.read', deviceGroupScoped: true, legacyPath: '/activity/campaigns/:campaignId' },
  { id: 'ubuntu-updates', path: '/activity/ubuntu-security-updates', testPath: '/activity/ubuntu-security-updates', label: 'Ubuntu security updates', navigation: false, section: 'Activity', rail: false, tab: 'operations', capability: 'operations.read', deviceGroupScoped: true, legacyPath: '/activity/ubuntu-security-updates' },
  { id: 'ubuntu-update-detail', path: '/activity/ubuntu-security-updates/:runId', testPath: '/activity/ubuntu-security-updates/66666666-6666-4666-8666-666666666666', label: 'Ubuntu security update', navigation: false, section: 'Activity', rail: false, tab: 'operations', capability: 'operations.read', deviceGroupScoped: true, legacyPath: '/activity/ubuntu-security-updates/:runId' },
  { id: 'commands', path: '/activity/commands', testPath: '/activity/commands', label: 'Homebrew commands', navigation: true, section: 'Activity', rail: false, tab: 'commands', capability: 'commands.read', legacyPath: '/commands' },
  { id: 'command-analytics', path: '/activity/command-analytics', testPath: '/activity/command-analytics', label: 'Command analytics', navigation: true, section: 'Activity', rail: false, tab: 'command-analytics', capability: 'commands.read', legacyPath: '/command-analytics' },
  { id: 'releases', path: '/activity/releases', testPath: '/activity/releases', label: 'Agent releases', navigation: true, section: 'Activity', rail: false, tab: 'releases', capability: 'endpoint.update.read', legacyPath: '/releases' },
  { id: 'release-detail', path: '/activity/releases/:releaseId', testPath: '/activity/releases/55555555-5555-4555-8555-555555555555', label: 'Release detail', navigation: false, section: 'Activity', rail: false, tab: 'releases', capability: 'endpoint.update.read', legacyPath: '/releases/:releaseId' },
  { id: 'audit-export', path: '/activity/audit-export', testPath: '/activity/audit-export', label: 'Audit log', navigation: true, section: 'Activity', rail: false, tab: 'audit-export', capability: 'audit.read', legacyPath: '/audit-export' },
  { id: 'reports', path: '/activity/reports', testPath: '/activity/reports', label: 'Reports', navigation: true, section: 'Activity', rail: false, tab: 'reports', capability: 'reports.read', deviceGroupScoped: true, legacyPath: '/reports' },
  { id: 'exports', path: '/activity/exports', testPath: '/activity/exports', label: 'Exports', navigation: true, section: 'Activity', rail: false, tab: 'exports', capability: 'fleet.read', deviceGroupScoped: true, legacyPath: '/exports' },
  { id: 'settings-setup', path: '/settings', testPath: '/settings', label: 'Setup', navigation: true, section: 'Settings', rail: true, tab: 'settings-setup', capability: null, legacyPath: '/settings', workspace: 'page' },
  { id: 'settings-directory', path: '/settings/all', testPath: '/settings/all', label: 'All settings', navigation: true, section: 'Settings', rail: false, tab: 'settings-directory', capability: null, legacyPath: '/settings/all', workspace: 'table' },
  { id: 'runtime-settings', path: '/settings/features', testPath: '/settings/features', label: 'Features', navigation: true, section: 'Settings', rail: false, tab: 'runtime-settings', capability: 'governance.read', legacyPath: '/settings/features' },
  { id: 'access', path: '/settings/people', testPath: '/settings/people', label: 'People and roles', navigation: true, section: 'Settings', rail: false, tab: 'access', capability: 'access.read', legacyPath: '/access' },
  { id: 'authentication', path: '/settings/authentication', testPath: '/settings/authentication', label: 'Authentication', navigation: true, section: 'Settings', rail: false, tab: 'authentication', capability: 'access.read', legacyPath: '/settings/authentication' },
  { id: 'api-tokens', path: '/settings/api-tokens', testPath: '/settings/api-tokens', label: 'API tokens', navigation: true, section: 'Settings', rail: false, tab: 'api-tokens', capability: 'access.read', legacyPath: '/settings/api-tokens' },
  { id: 'notifications', path: '/settings/notifications', testPath: '/settings/notifications', label: 'Notifications', navigation: true, section: 'Settings', rail: false, tab: 'notifications', capability: 'notifications.manage', legacyPath: '/notifications' },
  { id: 'governance', path: '/settings/governance', testPath: '/settings/governance', label: 'Governance', navigation: true, section: 'Settings', rail: false, tab: 'governance', capability: 'governance.read', legacyPath: '/governance' },
  { id: 'endpoint-secrets', path: '/settings/secrets', testPath: '/settings/secrets', label: 'Secrets', navigation: true, section: 'Settings', rail: false, tab: 'endpoint-secrets', capability: 'endpoint-secrets.manage', legacyPath: '/endpoint-secrets' },
  { id: 'diagnostics-level', path: '/settings/diagnostics', testPath: '/settings/diagnostics', label: 'Diagnostics', navigation: true, section: 'Settings', rail: false, tab: 'diagnostics-level', capability: 'endpoint.update.read', alternateCapability: 'diagnostics.manage', legacyPath: '/diagnostics-level' },
  { id: 'system', path: '/settings/system', testPath: '/settings/system', label: 'System', navigation: true, section: 'Settings', rail: false, tab: 'system', capability: null, legacyPath: '/system' },
  { id: 'remediation-settings', path: '/settings/remediation', testPath: '/settings/remediation', label: 'Automatic remediation', navigation: false, section: 'Settings', rail: false, tab: 'governance', capability: 'remediation.manage', legacyPath: '/settings/remediation' },
  // Connector bodies are reached from their Setup row, not from a tab of their own.
  { id: 'mdm-onboarding', path: '/settings/mdm-onboarding', testPath: '/settings/mdm-onboarding', label: 'Push certificate', navigation: false, section: 'Settings', rail: false, tab: 'settings-setup', capability: 'device.approve', searchTerms: 'APNs apple push notification service', legacyPath: '/system/mdm-onboarding' },
  { id: 'organisation', path: '/settings/organisation', testPath: '/settings/organisation', label: 'Organisation', navigation: false, section: 'Settings', rail: false, tab: 'settings-setup', capability: 'governance.read', legacyPath: '/settings/organisation', workspace: 'form' },
  { id: 'mdm-service-certificates', path: '/settings/service-certificates', testPath: '/settings/service-certificates', label: 'Service certificates', navigation: false, section: 'Settings', rail: false, tab: 'settings-setup', capability: 'endpoint-secrets.manage', legacyPath: '/fleet/mdm-service-certificates' },
  { id: 'enrolment-identity-issuer', path: '/settings/enrolment-identity-issuer', testPath: '/settings/enrolment-identity-issuer', label: 'Enrolment identity issuer', navigation: false, section: 'Settings', rail: false, tab: 'settings-setup', capability: 'endpoint-secrets.manage', legacyPath: '/settings/enrolment-identity-issuer' },
  { id: 'policy-signing-key', path: '/settings/policy-signing-key', testPath: '/settings/policy-signing-key', label: 'Policy signing key', navigation: false, section: 'Settings', rail: false, tab: 'settings-setup', capability: 'policy.read', legacyPath: '/settings/policy-signing-key' },
  { id: 'apps-books-setup', path: '/settings/apps-and-books', testPath: '/settings/apps-and-books', label: 'Apps and Books', navigation: false, section: 'Settings', rail: false, tab: 'settings-setup', capability: 'device.approve', legacyPath: '/settings/apps-and-books', workspace: 'table' },
] as const satisfies readonly ConsoleRouteDefinition[]

// Use the router's ranking, not first-match iteration: /devices/attributes and
// /devices/groups/cohorts must beat parameterised device and group records.
export function consoleRouteForPath(pathname: string): ConsoleRouteDefinition | undefined {
  return matchRoutes(consoleRoutes.map((route) => ({ ...route })), pathname)?.[0]?.route
}

/** Whether a console route is visible to the current session's capabilities and device-group scope (#2927). */
export function consoleRouteVisible(
  route: Pick<ConsoleRouteDefinition, 'capability' | 'requiredCapability' | 'alternateCapability' | 'deviceGroupScoped'>,
  hasCapability: (capability: ConsoleCapability, scope?: 'fleet') => boolean,
  deviceGroupScoped = false,
): boolean {
  if (deviceGroupScoped && route.deviceGroupScoped !== true) return false
  const scope = route.deviceGroupScoped ? undefined : 'fleet'
  if (route.requiredCapability !== undefined && !hasCapability(route.requiredCapability, scope)) return false
  return route.capability === null || hasCapability(route.capability, scope) ||
    (route.alternateCapability !== undefined && hasCapability(route.alternateCapability, scope))
}

/** Sidebar destinations in display order, preferring each section's main page. */
export function consoleDestinations(
  hasCapability: (capability: ConsoleCapability, scope?: 'fleet') => boolean,
  deviceGroupScoped = false,
) {
  return consoleSections.flatMap((section) => {
    const visible = consoleRoutes.filter((route) =>
      route.section === section && route.navigation && consoleRouteVisible(route, hasCapability, deviceGroupScoped),
    )
    const destination = visible.find((route) => route.rail) ?? visible.find((route: ConsoleRouteDefinition) => !route.shortcut) ?? visible[0]
    if (destination === undefined) return []
    return [{ section, path: destination.path, assigned: visible.some((route: ConsoleRouteDefinition) => !route.shortcut && route.capability !== null) }]
  })
}

/** General Settings links remain available but do not count as an assigned section. */
export function firstAccessibleRoute(
  hasCapability: (capability: ConsoleCapability, scope?: 'fleet') => boolean,
  deviceGroupScoped = false,
): string | undefined {
  return consoleDestinations(hasCapability, deviceGroupScoped).find(({ assigned }) => assigned)?.path
}

export function consoleTitleForPath(pathname: string): string {
  const route = consoleRouteForPath(pathname)
  return route === undefined ? 'BrewMDM' : `${route.label} - BrewMDM`
}

// Console paths that were destinations and have been retired. Like the legacy
// aliases above they redirect for one release. A Map, not an object literal:
// the pathname is untrusted URL input.
const retiredConsolePaths: ReadonlyMap<string, string> = new Map([
  // Cohorts merged into Groups: the assignment workflow lives under Groups.
  ['/devices/groups/cohorts', '/devices/groups/assignments'],
])

/** Preserve the raw encoded path segments; enrolment/ADE IDs are not device IDs. */
export function consoleRedirectForPath(pathname: string): string | undefined {
  const retired = retiredConsolePaths.get(pathname.replace(/\/+$/u, '').toLowerCase())
  if (retired !== undefined) return retired
  const aliases = consoleRoutes.filter((route) => route.legacyPath !== route.path)
  const match = matchRoutes(aliases.map((route) => ({ path: route.legacyPath, definition: route })), pathname)?.[0]
  if (match === undefined) return undefined
  const { definition } = match.route
  const values = new Map(definition.legacyPath.split('/').map((segment, index) => [segment, pathname.split('/')[index]!]))
  return definition.path.split('/').map((segment) => segment.startsWith(':') ? values.get(segment)! : segment).join('/')
}

/** Saved posture links keep their typed ID, other parameters and fragment. */
export function complianceDeviceRedirect(pathname: string, search = '', hash = ''): string | undefined {
  const match = matchRoutes([{ path: '/compliance/devices/:enrolmentId' }], pathname)
  if (match === null) return undefined
  const id = pathname.replace(/\/+$/u, '').split('/')[3]!
  const parameters = new URLSearchParams(search)
  const agent = parameters.get('source') === 'agent'
  parameters.set('tab', 'compliance')
  const record = agent ? `/devices/${id}` : `/devices/enrolments/${id}`
  const fragment = hash || (agent ? '#device-posture' : '')
  return `${record}?${parameters.toString()}${fragment}`
}

const accessSectionTabs = new Set(['people', 'invitations', 'roles'])
// A Map, not an object literal: `tab` is untrusted URL input, and inherited
// object members such as `toString` or `__proto__` must never look like a path.
const accessSectionRoutes: ReadonlyMap<string, string> = new Map([
  ['api-tokens', '/settings/api-tokens'],
  ['authentication', '/settings/authentication'],
])

/**
 * Saved links to the former single Access page carry its section in `?tab=`.
 * Authentication and API tokens are Settings tabs of their own now, and the
 * Settings root is Setup, so those links move to the page that hosts the section.
 */
export function settingsAccessRedirect(rawPathname: string, search: string): string | undefined {
  // The router matches without regard to letter case or a trailing slash, so
  // the redirect compares the same normalised path.
  const pathname = rawPathname.replace(/\/+$/u, '').toLowerCase()
  if (pathname !== '/settings' && pathname !== '/settings/people') return undefined
  const parameters = new URLSearchParams(search)
  const tab = parameters.get('tab')
  if (tab === null) return undefined
  const dedicated = accessSectionRoutes.get(tab)
  if (dedicated !== undefined) {
    parameters.delete('tab')
    const rest = parameters.toString()
    return rest === '' ? dedicated : `${dedicated}?${rest}`
  }
  if (pathname === '/settings' && accessSectionTabs.has(tab)) return `/settings/people${search.startsWith('?') ? search : `?${search}`}`
  return undefined
}
