import {
  consoleRouteForPath,
  consoleRouteVisible,
} from '../../app/route-manifest'
import type { CapabilityContextValue } from '../../auth/CapabilityContext'
import type { ConsoleCapability } from '../../auth-client'
import type { RuntimeSetting } from '../runtime-settings/runtime-settings-api'
import {
  intuneConnectionSectionId,
  runtimeSettingWriteCapability,
  settingHref,
} from '../runtime-settings/runtime-settings-model'

/**
 * Where every setting is edited, by the task an administrator is doing. The
 * directory holds links only: each value has one editor, and the registry-backed
 * settings come from the server's own list, never a copy of it.
 */
export const settingDomains = [
  { id: 'organisation', label: 'Organisation' },
  { id: 'enrolment', label: 'Enrolment and Apple setup' },
  { id: 'security', label: 'Security and sign-in' },
  { id: 'compliance', label: 'Compliance and remediation' },
  { id: 'devices', label: 'Devices and inventory' },
  { id: 'software', label: 'Software and vulnerabilities' },
  { id: 'notifications', label: 'Notifications and reports' },
  { id: 'maintenance', label: 'Maintenance and retention' },
  { id: 'other', label: 'Other settings' },
] as const

export const settingAreas = [
  {
    id: 'organisation',
    label: 'Organisation',
    description: 'Name, support contact and branding',
  },
  {
    id: 'connections',
    label: 'Connections',
    description: 'Apple services, enrolment, Intune and storage',
  },
  {
    id: 'access',
    label: 'Access',
    description: 'Sign-in, people, roles, sessions and credentials',
  },
  {
    id: 'governance',
    label: 'Governance',
    description:
      'Device policy, software, retention and configuration from Git',
  },
  {
    id: 'diagnostics',
    label: 'Diagnostics',
    description: 'Device logs, command analytics and audit',
  },
  {
    id: 'notifications',
    label: 'Notifications',
    description: 'Outbound email, sinks and report schedules',
  },
  {
    id: 'health',
    label: 'Health',
    description: 'Server, nodes and feature status',
  },
] as const

export type SettingArea = (typeof settingAreas)[number]['id']

const areaOverrides: ReadonlyMap<string, SettingArea> = new Map([
  ['intune-connection', 'connections'],
  ['package-storage', 'connections'],
  ['service-certificates', 'connections'],
  ['enrolment-identity-issuer', 'connections'],
  ['single-sign-on', 'access'],
  ['people-and-roles', 'access'],
  ['api-tokens', 'access'],
  ['secrets', 'access'],
  ['policy-signing-key', 'access'],
  ['audit-stream', 'diagnostics'],
  ['diagnostics', 'diagnostics'],
  ['command-analytics', 'diagnostics'],
  ['agent-releases', 'health'],
  ['system', 'health'],
  ['feature-status', 'health'],
  ['sessions', 'access'],
  ['endpoint-log-stream', 'diagnostics'],
  ['control-plane-nodes', 'health'],
  ['database-maintenance', 'health'],
])

export function settingArea(entry: SettingEntry): SettingArea {
  return (
    areaOverrides.get(entry.group ?? entry.id) ??
    (entry.domain === 'organisation' || entry.domain === 'notifications'
      ? entry.domain
      : entry.domain === 'enrolment'
        ? 'connections'
        : 'governance')
  )
}

export type SettingDomain = (typeof settingDomains)[number]['id']

export interface SettingEntry {
  readonly id: string
  readonly domain: SettingDomain
  readonly label: string
  readonly description: string
  /** Who or what a change covers, shown before anything is saved. */
  readonly scope: string
  readonly href: string
  /** The task words an administrator may search by. */
  readonly keywords: string
  readonly capability: ConsoleCapability | null
  readonly alternateCapability?: ConsoleCapability
  readonly pageCapability?: ConsoleCapability
  /** What changing it needs; null when only its page can say. */
  readonly writeCapability: ConsoleCapability | null
  /** The registry key, for a setting whose value the server publishes. */
  readonly settingKey: string | null
  readonly group?: string
}

type Editor = Omit<SettingEntry, 'capability' | 'settingKey'> & {
  /** Only when the editor needs more than its page does. */
  readonly needs?: ConsoleCapability
}

const editors: readonly Editor[] = [
  {
    id: 'add-device',
    domain: 'enrolment',
    label: 'Add a device',
    description: 'Approve enrolment claims and issue enrolment credentials.',
    scope: 'One device at a time',
    href: '/devices/enrolment',
    keywords: 'enrol enroll claim approve',
    writeCapability: 'device.approve',
  },
  {
    id: 'enrolment-profiles',
    domain: 'enrolment',
    label: 'Enrolment profiles',
    description:
      'Choose a device platform to download a manual enrolment profile.',
    scope: 'One device at a time',
    href: '/devices/enrolment',
    keywords: 'enrol enroll mdm profile download',
    writeCapability: 'identity.manage',
  },
  {
    id: 'mdm-only-enrolments',
    domain: 'enrolment',
    label: 'MDM-only enrolments',
    description: 'Review active, disabled, checked-out and retired enrolments.',
    scope: 'Per device',
    href: '/devices/enrolment/mdm',
    keywords: 'mdm enrol enroll device records inactive',
    writeCapability: null,
  },
  {
    id: 'pre-authorisations',
    domain: 'enrolment',
    label: 'Pre-authorisations',
    description: 'Let a known device enrol without waiting for approval.',
    scope: 'One device at a time',
    href: '/devices/enrolment/pre-authorisations',
    keywords: 'enrol preauthorise approve in advance',
    writeCapability: 'device.approve',
  },
  {
    id: 'automated-enrolment',
    domain: 'enrolment',
    label: 'Automated Device Enrolment devices',
    description: 'See the devices Apple assigns and how each is enrolled.',
    scope: 'Per device',
    href: '/devices/enrolment/automated',
    keywords: 'ade dep apple business manager setup assistant',
    writeCapability: null,
  },
  {
    id: 'automated-enrolment-profiles',
    domain: 'enrolment',
    label: 'Automated enrolment profiles',
    description:
      'Define what people see during Setup Assistant and assign profiles to devices.',
    scope: 'Per profile and selected devices',
    href: '/devices/enrolment/automated/profiles',
    keywords: 'ade setup assistant supervision assignment',
    writeCapability: 'mdm.ade.manage',
  },
  {
    id: 'platform-sso-setup',
    domain: 'enrolment',
    label: 'Platform SSO during Setup Assistant',
    description:
      'Configure the identity provider, profile and extension package for selected Automated Device Enrolment profiles.',
    scope: 'Selected Mac enrolment profiles',
    href: settingHref('mdm.ade.platformSso.tenant'),
    keywords: 'platform sso ade entra setup assistant',
    writeCapability: 'governance.mutate',
  },
  {
    id: 'platform-sso-enrolled',
    domain: 'security',
    label: 'Platform SSO for enrolled Macs',
    description:
      'Open configuration profiles to deliver the Platform SSO policy after enrolment.',
    scope: 'Selected Macs or groups',
    href: '/library/configuration/import',
    keywords: 'platform sso entra existing mac login configuration profile',
    writeCapability: 'operations.create',
  },
  {
    id: 'policy-signing-key',
    domain: 'security',
    label: 'Policy signing key',
    description:
      'See, change or stop using the key that signs the policy each Mac follows.',
    scope: 'Whole fleet',
    href: '/settings/policy-signing-key',
    keywords: 'rotate rotation trust root signature wrapping key fingerprint',
    writeCapability: 'policy.activate',
  },
  {
    id: 'push-certificate',
    domain: 'enrolment',
    label: 'Push certificate',
    description: 'Install or renew the Apple push certificate.',
    scope: 'Whole fleet',
    href: '/settings/mdm-onboarding',
    keywords: 'apns apple mdm renew topic',
    writeCapability: 'device.approve',
  },
  {
    id: 'enrolment-identity-issuer',
    domain: 'enrolment',
    label: 'Enrolment identity issuer',
    description:
      'Choose the built-in or your own certificate authority for the identity each device gets when it enrols.',
    scope: 'Devices that enrol from now on',
    href: '/settings/enrolment-identity-issuer',
    keywords: 'scep ca certificate authority pki external challenge identity',
    writeCapability: 'endpoint-secrets.manage',
  },
  {
    id: 'apps-and-books',
    domain: 'enrolment',
    label: 'Apps and Books',
    description: 'Register an Apps and Books location and replace its token.',
    scope: 'Per location',
    href: '/settings/apps-and-books',
    keywords: 'vpp token app store licences location',
    writeCapability: 'device.approve',
  },
  {
    id: 'managed-administrator',
    domain: 'enrolment',
    label: 'Managed administrator',
    description: 'The local administrator account created on enrolled Macs.',
    scope: 'Per Automated Device Enrolment profile',
    href: '/devices/enrolment/local-admin',
    keywords: 'local admin account password rotation laps',
    writeCapability: null,
  },
  {
    id: 'single-sign-on',
    domain: 'security',
    label: 'Single sign-on and directory',
    description: 'Connect the identity provider and directory provisioning.',
    scope: 'Everyone who signs in',
    href: '/settings/authentication',
    keywords: 'sso oidc idp identity provider scim directory login',
    writeCapability: 'access.mutate',
  },
  {
    id: 'people-and-roles',
    domain: 'security',
    label: 'People and roles',
    description: 'Assign people and manage their access.',
    scope: 'Per person',
    href: '/settings/people',
    keywords: 'users access permissions assign owner admin auditor',
    writeCapability: 'access.mutate',
  },
  {
    id: 'api-tokens',
    domain: 'security',
    label: 'API tokens and agent credentials',
    description: 'Issue and revoke credentials for automation.',
    scope: 'Per credential',
    href: '/settings/api-tokens',
    keywords: 'automation key credential',
    writeCapability: 'access.mutate',
  },
  {
    id: 'secrets',
    domain: 'security',
    label: 'Secrets',
    description: 'Write-only secrets for the operations they target.',
    scope: 'Per secret',
    href: '/settings/secrets',
    keywords: 'endpoint secret token credential',
    writeCapability: 'endpoint-secrets.manage',
  },
  {
    id: 'service-certificates',
    domain: 'security',
    label: 'Service certificates',
    description: 'Certificates issued to devices for services such as Wi-Fi.',
    scope: 'Per configuration',
    href: '/settings/service-certificates',
    keywords: 'acme wifi vpn 802.1x renewal',
    writeCapability: 'endpoint-secrets.manage',
  },
  {
    id: 'macos-baseline',
    domain: 'security',
    label: 'macOS baseline',
    description: 'The macOS security baseline and where it is bound.',
    scope: 'Per binding',
    href: '/compliance/macos-baseline',
    keywords: 'security baseline hardening',
    writeCapability: null,
  },
  {
    id: 'filevault',
    domain: 'security',
    label: 'FileVault and recovery key rotation',
    description: 'FileVault profiles, with key escrow and rotation.',
    scope: 'Per profile',
    href: '/library/configuration/import',
    keywords: 'disk encryption recovery key escrow rotate profile',
    writeCapability: null,
  },
  {
    id: 'audit-stream',
    domain: 'security',
    label: 'Audit log stream and export',
    description: 'Send the audit log to a collector, or export it.',
    scope: 'This server',
    href: '/activity/audit-export',
    keywords: 'siem syslog collector',
    writeCapability: null,
  },
  {
    id: 'check-policies',
    domain: 'compliance',
    label: 'Check policies',
    description: 'Run compliance checks for selected groups.',
    scope: 'Selected groups',
    href: '/compliance/check-policies',
    keywords: 'posture rule compliance check',
    writeCapability: 'identity.manage',
  },
  {
    id: 'benchmarks',
    domain: 'compliance',
    label: 'Security benchmarks',
    description: 'Map a security benchmark to configurations and checks.',
    scope: 'Selected groups',
    href: '/compliance/benchmarks',
    keywords: 'benchmark baseline 800-53 compliance rule',
    writeCapability: 'identity.manage',
  },
  {
    id: 'automatic-remediation',
    domain: 'compliance',
    label: 'Automatic remediation',
    description: 'What is fixed automatically, and how fast it rolls out.',
    scope: 'Whole fleet, by rollout ring',
    href: '/settings/remediation',
    keywords:
      'threshold severity confidence promotion dwell evidence age rate window rollout patch pause',
    writeCapability: 'remediation.manage',
  },
  {
    id: 'os-updates',
    domain: 'compliance',
    label: 'OS updates',
    description: 'Enforce the newest macOS release after a delay.',
    scope: 'Per cohort',
    href: '/compliance/os-updates',
    keywords: 'macos ios software update enforce deadline',
    writeCapability: null,
  },
  {
    id: 'intune-connection',
    domain: 'devices',
    label: 'Intune connection',
    description:
      'Connect Microsoft Graph to read managed device and group metadata.',
    scope: 'This server',
    href: `/settings/features#${intuneConnectionSectionId}`,
    keywords: 'connector inventory sync',
    writeCapability: 'governance.mutate',
  },
  {
    id: 'custom-attributes',
    domain: 'devices',
    label: 'Custom attributes',
    description: 'Collect your own facts about devices.',
    scope: 'Per definition',
    href: '/devices/attributes',
    keywords: 'inventory extension attribute',
    writeCapability: 'custom-attributes.manage',
  },
  {
    id: 'diagnostics',
    domain: 'devices',
    label: 'Diagnostics level',
    description: 'Collect more diagnostic detail from chosen devices.',
    scope: 'Whole fleet, selected groups or one device',
    href: '/settings/diagnostics',
    keywords: 'log debug verbose support',
    writeCapability: 'diagnostics.manage',
  },
  {
    id: 'command-analytics',
    domain: 'devices',
    label: 'Command analytics collection',
    description: 'Whether the commands people type locally are collected.',
    scope: 'Whole fleet',
    href: '/activity/command-analytics',
    keywords: 'homebrew usage privacy user origin',
    writeCapability: null,
  },
  {
    id: 'homebrew-settings',
    domain: 'software',
    label: 'Homebrew settings',
    description: 'The Homebrew configuration devices use.',
    scope: 'Whole fleet or selected groups',
    href: '/software/homebrew-settings',
    keywords: 'brew env analytics mirror',
    writeCapability: 'brew-configuration.manage',
  },
  {
    id: 'third-party-patcher',
    domain: 'software',
    label: 'Third-Party-Patcher',
    description: 'Preview App Auto-Patch and choose which Macs get it.',
    scope: 'The Macs assigned to App Auto-Patch',
    href: '/settings/third-party-patcher',
    keywords: 'app auto-patch tpp patch update third party installomator label',
    writeCapability: 'operations.create',
  },
  {
    id: 'admission',
    domain: 'software',
    label: 'Admission policy',
    description: 'What the fleet is allowed to install.',
    scope: 'By policy assignment',
    href: '/software/admission',
    keywords: 'allow deny block package policy',
    writeCapability: 'policy.activate',
  },
  {
    id: 'policy-terms',
    domain: 'software',
    label: 'Policy terms',
    description: 'Licences, packages and taps the fleet forbids or allows.',
    scope: 'Whole fleet',
    href: '/software/policy-terms',
    keywords: 'licence tap conformance forbidden',
    writeCapability: 'policy.activate',
  },
  {
    id: 'version-locks',
    domain: 'software',
    label: 'Version locks',
    description: 'Hold packages at a version.',
    scope: 'Per lock',
    href: '/software/version-locks',
    keywords: 'pin hold version',
    writeCapability: null,
  },
  {
    id: 'agent-releases',
    domain: 'software',
    label: 'Agent releases',
    description: 'Release the BrewMDM agent to update rings.',
    scope: 'By update ring',
    href: '/activity/releases',
    keywords: 'agent update ring canary broad',
    writeCapability: 'endpoint.update.manage',
  },
  {
    id: 'outbound-mail',
    domain: 'notifications',
    label: 'Outbound email',
    description: 'Configure the sender, replace its credential or send a test.',
    scope: 'Notifications and scheduled reports',
    href: '/settings/features#outbound-email',
    keywords: 'mail sender SMTP credential transport test',
    writeCapability: 'governance.mutate',
  },
  {
    id: 'git-credential',
    domain: 'other',
    label: 'Configuration repository token',
    description: 'Let this server read a private configuration repository.',
    scope: 'This installation',
    href: '/settings/features#git-credential',
    keywords: 'git github private repository credential token',
    writeCapability: 'governance.mutate',
  },
  {
    id: 'git-proposal-token',
    domain: 'other',
    label: 'Configuration proposal token',
    description:
      'Open pull requests for dynamic groups, package assignments and App Store assignments managed in Git.',
    scope: 'This installation',
    href: '/settings/features#git-proposal-token',
    keywords: 'git github write proposal pull request token',
    writeCapability: 'governance.mutate',
  },
  {
    id: 'git-webhook',
    domain: 'other',
    label: 'GitHub webhook',
    description: 'Compare with Git soon after a push.',
    scope: 'This installation',
    href: '/settings/features#git-webhook',
    keywords: 'git github webhook push configuration repository secret',
    writeCapability: 'governance.mutate',
  },
  {
    id: 'notification-sinks',
    domain: 'notifications',
    label: 'Notification destinations and subscriptions',
    description: 'Where events are sent, and which events.',
    scope: 'Per destination',
    href: '/settings/notifications',
    keywords: 'webhook slack teams alert email event',
    writeCapability: 'notifications.manage',
  },
  {
    id: 'report-schedules',
    domain: 'notifications',
    label: 'Report schedules',
    description: 'Send a report digest on a schedule.',
    scope: 'Per schedule',
    href: '/activity/reports?view=schedules',
    keywords: 'digest weekly email recipients',
    writeCapability: 'reports.manage',
  },
  {
    id: 'system',
    domain: 'maintenance',
    label: 'System',
    description:
      'Check the control plane version, service health and readiness.',
    scope: 'This server',
    href: '/settings/system',
    keywords: 'server status liveness licences third-party notices open source',
    writeCapability: null,
  },
  {
    id: 'package-storage',
    domain: 'maintenance',
    label: 'Package storage',
    description: 'Keep packages in directories or in an S3-compatible bucket.',
    scope: 'Whole deployment',
    href: '/settings/features#package-storage',
    keywords: 'S3 object storage bucket directory packages nodes',
    writeCapability: 'governance.mutate',
  },
  {
    id: 'retention',
    domain: 'maintenance',
    label: 'Retention policy',
    description: 'How long each kind of record is kept.',
    scope: 'This server',
    href: '/settings/governance',
    keywords: 'retain history delete data audit events cleanup',
    writeCapability: 'governance.mutate',
  },
  {
    id: 'admission-quotas',
    domain: 'maintenance',
    label: 'Admission quotas',
    description: 'The request limits in force and what has been used.',
    scope: 'This server',
    href: '/settings/governance',
    keywords: 'rate limit quota',
    writeCapability: null,
  },
  {
    id: 'quiet-hours',
    domain: 'maintenance',
    label: 'Quiet hours',
    description: 'When scheduled operations and remediation wait.',
    scope: 'Whole fleet or selected groups',
    href: '/compliance/maintenance-windows',
    keywords: 'maintenance window blackout schedule',
    writeCapability: 'remediation.manage',
  },
  {
    id: 'inactive-retirement',
    domain: 'maintenance',
    label: 'Retire inactive enrolments',
    description: 'How long an enrolment may be silent before it is retired.',
    scope: 'Whole fleet',
    href: '/devices/enrolment/mdm',
    keywords: 'inactive stale threshold unenrol cleanup',
    needs: 'identity.manage',
    writeCapability: 'identity.manage',
  },
  {
    id: 'setup-status',
    domain: 'enrolment',
    label: 'Connector status',
    description: 'Every connector this server depends on and its next action.',
    scope: 'This server',
    href: '/settings',
    keywords: 'setup connector prerequisite getting started',
    writeCapability: null,
  },
  {
    id: 'feature-status',
    domain: 'other',
    label: 'Feature status',
    description: 'What this server runs and what each feature still needs.',
    scope: 'This server',
    href: '/settings/features',
    keywords: 'capability on off needs setup unavailable',
    writeCapability: null,
  },
]

function pathOf(href: string): string {
  return href.split(/[?#]/u)[0] ?? href
}

/** The editors that are pages of their own, gated as their pages are. */
export const editorEntries: readonly SettingEntry[] = editors.map(
  ({ needs, ...editor }) => {
    const route = consoleRouteForPath(pathOf(editor.href))
    return {
      ...editor,
      pageCapability:
        needs === undefined ? undefined : (route?.capability ?? undefined),
      capability: needs ?? route?.capability ?? null,
      alternateCapability:
        needs === undefined ? route?.alternateCapability : undefined,
      settingKey: null,
    }
  },
)

/** The domain of each registry group; a group not named here is still listed. */
export const groupDomains: ReadonlyMap<string, SettingDomain> = new Map([
  ['organisation', 'organisation'],
  ['vulnerabilities', 'software'],
  ['automated-device-enrolment', 'enrolment'],
  ['account-driven-enrolment', 'enrolment'],
  ['mdm-enrolment', 'enrolment'],
  ['apple-business', 'enrolment'],
  ['push-certificate', 'enrolment'],
  ['lost-mode', 'devices'],
  ['filevault', 'devices'],
  ['notifications', 'notifications'],
  ['signed-packages', 'software'],
  ['homebrew', 'software'],
  ['audit-stream', 'security'],
  ['sessions', 'security'],
  ['api-tokens', 'security'],
  ['device-inventory', 'devices'],
  ['device-compliance', 'compliance'],
  ['database-maintenance', 'maintenance'],
  ['endpoint-log-stream', 'maintenance'],
  ['control-plane-nodes', 'maintenance'],
  ['management-app', 'software'],
  ['configuration-git', 'other'],
])

/**
 * A registry group edited on a page of its own rather than on Features, once
 * that page is mounted. One editor each: Features then links to it.
 */
export const appleBusinessSetupSectionId = 'apple-business-connection'
export const appleBusinessSetupHref = `/settings#${appleBusinessSetupSectionId}`

const groupEditors: ReadonlyMap<string, string> = new Map([
  ['organisation', '/settings/organisation'],
  ['apple-business', appleBusinessSetupHref],
])

export function groupEditor(
  group: string,
  mounted: (path: string) => boolean = (path) =>
    consoleRouteForPath(pathOf(path))?.path === pathOf(path),
): string | null {
  const path = groupEditors.get(group)
  return path !== undefined && mounted(path) ? path : null
}

/** The one editor of a registry-backed setting. */
export function settingEditorHref(
  setting: Pick<RuntimeSetting, 'key' | 'group'>,
): string {
  return groupEditor(setting.group) ?? settingHref(setting.key)
}

/** The registry-backed settings as the server lists them. */
export function runtimeEntries(
  settings: readonly RuntimeSetting[],
): readonly SettingEntry[] {
  return settings.map((setting) => ({
    id: `runtime:${setting.key}`,
    domain: groupDomains.get(setting.group) ?? 'other',
    label: setting.label,
    description: setting.description,
    scope: setting.scope ?? 'This server',
    href: settingEditorHref(setting),
    // Registry keys use camel case; users look for words like "idle timeout".
    keywords: `${setting.groupLabel} ${setting.key} ${setting.key.replace(/([a-z])([A-Z])/gu, '$1 $2')}`,
    capability: 'governance.read',
    writeCapability: runtimeSettingWriteCapability(setting.key),
    settingKey: setting.key,
    group: setting.group,
  }))
}

/** The entries a session may read. */
export function readableEntries(
  entries: readonly SettingEntry[],
  hasCapability: CapabilityContextValue['hasCapability'],
): readonly SettingEntry[] {
  // Settings editors (including report schedules) are fleet-wide, even
  // where the containing page also has a limited view.
  return entries.filter(
    (entry) =>
      consoleRouteVisible(entry, hasCapability) &&
      (entry.pageCapability === undefined ||
        hasCapability(entry.pageCapability, 'fleet')),
  )
}

/** Whether a session may change what the entry opens, or null when unknown. */
export function changeable(
  entry: SettingEntry,
  hasCapability: CapabilityContextValue['hasCapability'],
): boolean | null {
  return entry.writeCapability === null
    ? null
    : hasCapability(entry.writeCapability, 'fleet')
}

const domainLabels: ReadonlyMap<SettingDomain, string> = new Map(
  settingDomains.map(({ id, label }) => [id, label]),
)

export function domainLabel(domain: SettingDomain): string {
  return domainLabels.get(domain) ?? 'Other settings'
}

function words(text: string): readonly string[] {
  return text
    .toLocaleLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((word) => word !== '')
}

/**
 * The entries that contain every word of the query, the label's matches first.
 * A word matches the start of one of the entry's words, so "enrol" finds
 * "enrolment" and "stopped reporting" finds a "stopped-reporting notification".
 */
export function matchingEntries(
  query: string,
  entries: readonly SettingEntry[],
): readonly SettingEntry[] {
  const wanted = words(query)
  if (wanted.length === 0) return []
  const contains = (text: string) => {
    const found = words(text)
    return wanted.every((word) => found.some((item) => item.startsWith(word)))
  }
  const labelled = (entry: SettingEntry) => contains(entry.label)
  const matches = entries.filter((entry) =>
    contains(
      `${entry.label} ${entry.description} ${entry.keywords} ${domainLabel(entry.domain)} ${settingAreas.find(({ id }) => id === settingArea(entry))?.label ?? ''}`,
    ),
  )
  return [
    ...matches.filter(labelled),
    ...matches.filter((entry) => !labelled(entry)),
  ]
}

/** The entries grouped by domain, in directory order, without empty domains. */
export function entriesByDomain(entries: readonly SettingEntry[]): readonly {
  readonly id: SettingDomain
  readonly label: string
  readonly entries: readonly SettingEntry[]
}[] {
  return settingDomains.flatMap(({ id, label }) => {
    const held = entries.filter(({ domain }) => domain === id)
    return held.length === 0 ? [] : [{ id, label, entries: held }]
  })
}
