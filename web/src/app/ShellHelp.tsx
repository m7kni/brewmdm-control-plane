import { consoleAction } from '../lib/console-observation'
import { useState } from 'react'
import { useLocation } from 'react-router'
import {
  Popover,
  PopoverContent,
  PopoverTitle,
  PopoverTrigger,
} from '@m7kni/ui'
import { actionClassName } from '../components/action-class-name'
import { DocumentationLink } from '../components/documentation-link'
import {
  connectorGuideHrefs,
  controlPlaneDocHref,
  documentationHomeHref,
  movingFromAnotherMDMHref,
  operatorGuideHref,
} from '../lib/runbook-links'
import { consoleRouteForPath, type consoleRoutes } from './route-manifest'
import { useShellRelease } from './shell-release'

export type ConsoleRouteId = (typeof consoleRoutes)[number]['id']

export interface ContextualHelpLink {
  readonly label: string
  readonly href: string
}

export const contextualHelpByRouteId: Partial<
  Record<ConsoleRouteId, ContextualHelpLink>
> = {
  fleet: {
    label: 'Device administration guide',
    href: controlPlaneDocHref('device-administration/'),
  },
  'device-details': {
    label: 'Device details guide',
    href: controlPlaneDocHref('device-administration/#device-details'),
  },
  'fleet-device': {
    label: 'Devices and enrolment troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/devices-and-enrolment/'),
  },
  'fleet-device-effective-policy': {
    label: 'Homebrew policy enforcement',
    href: controlPlaneDocHref('homebrew-policy-enforcement/'),
  },
  'fleet-device-effective-configuration': {
    label: 'Apple profiles, declarations and OS updates',
    href: controlPlaneDocHref('guide/apple-configuration/'),
  },
  'fleet-enrollment': {
    label: 'Apple MDM onboarding guide',
    href: controlPlaneDocHref('guide/apple-mdm-onboarding/'),
  },
  'mdm-enrolments': {
    label: 'Devices and enrolment troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/devices-and-enrolment/'),
  },
  'mdm-enrolment-detail': {
    label: 'Apple MDM enrolment troubleshooting',
    href: controlPlaneDocHref(
      'guide/troubleshooting/devices-and-enrolment/#an-apple-mdm-command-is-still-waiting',
    ),
  },
  'ade-devices': {
    label: 'Automated Device Enrolment setup',
    href: connectorGuideHrefs.adeSetup,
  },
  'ade-profiles': {
    label: 'Automated Device Enrolment guide',
    href: controlPlaneDocHref(
      'guide/apple-mdm-onboarding/#automated-device-enrolment-what-the-console-can-do',
    ),
  },
  'migration-waves': {
    label: 'Move devices from another MDM',
    href: movingFromAnotherMDMHref,
  },
  'migration-wave-detail': {
    label: 'Move devices from another MDM',
    href: movingFromAnotherMDMHref,
  },
  'enrolment-preauthorisations': {
    label: 'Pre-authorised enrolment setup',
    href: operatorGuideHref('pre-authorised-enrolment-custody'),
  },
  'ade-device-detail': {
    label: 'Automated Device Enrolment troubleshooting',
    href: controlPlaneDocHref(
      'guide/troubleshooting/devices-and-enrolment/#automated-device-enrolment-did-not-complete',
    ),
  },
  'custom-attributes': {
    label: 'Custom attribute scripts guide',
    href: controlPlaneDocHref(
      'device-administration/#custom-attribute-scripts',
    ),
  },
  'directory-users': {
    label: 'Assigned users guide',
    href: controlPlaneDocHref('device-administration/#assigned-users'),
  },
  'directory-user-detail': {
    label: 'Assigned users guide',
    href: controlPlaneDocHref('device-administration/#assigned-users'),
  },
  'mdm-configuration': {
    label: 'Apple profiles, declarations and OS updates',
    href: controlPlaneDocHref('guide/apple-configuration/'),
  },
  'mdm-configuration-new': {
    label: 'Apple profiles, declarations and OS updates',
    href: controlPlaneDocHref('guide/apple-configuration/'),
  },
  'mdm-configuration-detail': {
    label: 'Apple profiles, declarations and OS updates',
    href: controlPlaneDocHref('guide/apple-configuration/'),
  },
  'mdm-configuration-edit': {
    label: 'Apple profiles, declarations and OS updates',
    href: controlPlaneDocHref('guide/apple-configuration/'),
  },
  'mdm-profiles': {
    label: 'Raw profile upload guide',
    href: controlPlaneDocHref('mdm-profile-upload/'),
  },
  'mdm-package-catalogue': {
    label: 'Managed signed macOS packages',
    href: controlPlaneDocHref(
      'guide/software-delivery/#managed-signed-macos-packages',
    ),
  },
  'mdm-apps-catalogue': {
    label: 'Apps and Books delivery',
    href: controlPlaneDocHref('guide/software-delivery/#apps-and-books'),
  },
  brewfiles: {
    label: 'Declare package lists in Brewfiles',
    href: controlPlaneDocHref(
      'guide/homebrew-management/#declare-package-lists-in-brewfiles',
    ),
  },
  'managed-scripts': {
    label: 'Managed scripts guide',
    href: controlPlaneDocHref('device-administration/#managed-scripts'),
  },
  'managed-script-detail': {
    label: 'Managed scripts guide',
    href: controlPlaneDocHref('device-administration/#managed-scripts'),
  },
  'mdm-declarations': {
    label: 'Declarations troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/declarations/'),
  },
  packages: {
    label: 'Manage Homebrew on Macs and Linux devices',
    href: controlPlaneDocHref('guide/homebrew-management/'),
  },
  'package-detail': {
    label: 'Manage Homebrew on Macs and Linux devices',
    href: controlPlaneDocHref('guide/homebrew-management/'),
  },
  vulnerabilities: {
    label: 'Triage vulnerability findings',
    href: controlPlaneDocHref(
      'guide/fleet-assurance/#triage-vulnerability-findings',
    ),
  },
  taps: {
    label: 'Trusted taps guide',
    href: controlPlaneDocHref(
      'guide/homebrew-management/#let-policy-trust-the-taps-you-allow',
    ),
  },
  'version-locks': {
    label: 'Version locks and drift',
    href: controlPlaneDocHref(
      'guide/homebrew-management/#read-version-intent-and-drift-separately',
    ),
  },
  policy: {
    label: 'Homebrew policy enforcement',
    href: controlPlaneDocHref('homebrew-policy-enforcement/'),
  },
  'policy-revision': {
    label: 'Homebrew policy enforcement',
    href: controlPlaneDocHref('homebrew-policy-enforcement/'),
  },
  requests: {
    label: 'Decide a software request',
    href: controlPlaneDocHref('guide/software-delivery/#decide-a-request'),
  },
  'policy-terms': {
    label: 'Homebrew policy enforcement',
    href: controlPlaneDocHref('homebrew-policy-enforcement/'),
  },
  'brew-configuration': {
    label: 'Manage Homebrew on Macs and Linux devices',
    href: controlPlaneDocHref('guide/homebrew-management/'),
  },
  'compliance-overview': {
    label: 'Fleet compliance and alerts',
    href: controlPlaneDocHref('guide/fleet-assurance/'),
  },
  'mdm-posture': {
    label: 'Device posture guide',
    href: controlPlaneDocHref(
      'guide/fleet-assurance/#find-the-devices-behind-a-compliance-result',
    ),
  },
  benchmarks: {
    label: 'Security benchmarks guide',
    href: controlPlaneDocHref('device-administration/#security-benchmarks'),
  },
  'mdm-update-latest': {
    label: 'OS updates guide',
    href: controlPlaneDocHref(
      'guide/apple-configuration/#os-updates-settings-deadlines-and-currency-are-separate',
    ),
  },
  operations: {
    label: 'Remote operations troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/remote-operations/'),
  },
  'operation-detail': {
    label: 'Remote operations troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/remote-operations/'),
  },
  'campaign-detail': {
    label: 'Remote operations troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/remote-operations/'),
  },
  'ubuntu-updates': {
    label: 'Remote operations troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/remote-operations/'),
  },
  'ubuntu-update-detail': {
    label: 'Remote operations troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/remote-operations/'),
  },
  'audit-export': {
    label: 'Audit log stream',
    href: controlPlaneDocHref('audit-log-stream/'),
  },
  reports: {
    label: 'Reports and digests',
    href: controlPlaneDocHref(
      'guide/fleet-assurance/#capture-a-report-or-schedule-a-digest',
    ),
  },
  'settings-setup': {
    label: 'From install to a managed fleet',
    href: controlPlaneDocHref('guide/getting-started/'),
  },
  'runtime-settings': {
    label: 'Runtime settings reference',
    href: operatorGuideHref('runtime-settings'),
  },
  access: {
    label: 'Console identity and access',
    href: controlPlaneDocHref('guide/identity/console-access/'),
  },
  authentication: {
    label: 'Identity provider setup',
    href: connectorGuideHrefs.identityProvider,
  },
  'api-tokens': {
    label: 'Access and API calls troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/access-and-api-calls/'),
  },
  notifications: {
    label: 'Notification destinations setup',
    href: connectorGuideHrefs.notificationSink,
  },
  governance: {
    label: 'Background work and maintenance',
    href: controlPlaneDocHref('guide/troubleshooting/background-work/'),
  },
  'endpoint-secrets': {
    label: 'Device secrets guide',
    href: controlPlaneDocHref(
      'device-administration/#endpoint-secrets-and-device-groups',
    ),
  },
  system: {
    label: 'Server start and health troubleshooting',
    href: controlPlaneDocHref('guide/troubleshooting/server-start-and-health/'),
  },
  'mdm-onboarding': {
    label: 'Apple push certificate setup',
    href: connectorGuideHrefs.pushCertificate,
  },
  'mdm-service-certificates': {
    label: 'Service certificates guide',
    href: connectorGuideHrefs.serviceCertificates,
  },
  'enrolment-identity-issuer': {
    label: 'External enrolment CA guide',
    href: connectorGuideHrefs.enrolmentIssuer,
  },
  'apps-books-setup': {
    label: 'Apps and Books setup',
    href: connectorGuideHrefs.appsAndBooks,
  },
  'third-party-patcher': {
    label: 'Third-Party-Patcher profile',
    href: controlPlaneDocHref(
      'device-administration/#third-party-patcher-profile',
    ),
  },
}

export function contextualHelpForPath(
  pathname: string,
): ContextualHelpLink | undefined {
  const route = consoleRouteForPath(pathname)
  if (route === undefined || !Object.hasOwn(contextualHelpByRouteId, route.id))
    return undefined
  return contextualHelpByRouteId[route.id as ConsoleRouteId]
}

function HelpRelease() {
  const state = useShellRelease()
  if (state.status === 'loading') return <p>Reading release…</p>
  const release = state.status === 'ready' ? state.data : undefined
  if (!release?.version && !release?.commitSha)
    return <p>Release unavailable</p>

  return (
    <>
      {release.version && (
        <p>
          Version: <code className="break-all">{release.version}</code>
        </p>
      )}
      {release.commitSha && (
        <p>
          Build: <code className="break-all">{release.commitSha}</code>
        </p>
      )}
    </>
  )
}

export function ShellHelp() {
  const [open, setOpen] = useState(false)
  const { pathname } = useLocation()
  const contextualHelp = contextualHelpForPath(pathname)
  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        if (next) consoleAction('support.open')
        setOpen(next)
      }}
    >
      <PopoverTrigger
        className={actionClassName({ variant: 'outline', size: 'sm' })}
      >
        Help
      </PopoverTrigger>
      <PopoverContent align="end">
        <PopoverTitle>Help</PopoverTitle>
        <div className="flex flex-col gap-1">
          {contextualHelp !== undefined && (
            <DocumentationLink href={contextualHelp.href}>
              {contextualHelp.label}
            </DocumentationLink>
          )}
          <DocumentationLink href={documentationHomeHref}>
            Documentation
          </DocumentationLink>
          <DocumentationLink href="/api/v1/openapi.json">
            API reference
          </DocumentationLink>
        </div>
        {open && <HelpRelease />}
      </PopoverContent>
    </Popover>
  )
}
