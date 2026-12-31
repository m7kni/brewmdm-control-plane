import { useId, type ReactNode } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'

import { useCapabilities, useCapability } from '../../auth/CapabilityContext'
import type { AuthClient } from '../../auth-client'
import { PageHeader, Panel } from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { enrolPagePath } from '../../lib/user-enrolment'
import {
  visibleEnrolmentHubTabs,
  type EnrolmentHubTab,
} from '../enrolment-hub/enrolment-hub'
import { EnrollmentClaimQueue } from '../fleet/EnrollmentClaimQueue'
import type { AgentEnrollmentMode } from '../fleet/enrollment-queue-api'
import { MDMEnrolmentProfileDownloads } from '../mdm-enrolments/MDMEnrolmentProfileDownloads'
import { settingHref } from '../runtime-settings/runtime-settings-model'
import {
  addDeviceHref,
  addDeviceMethods,
  addDevicePlatforms,
  methodsForPlatform,
  parseAddDeviceSelection,
  profilePlatformFor,
  selectionForPlatform,
  type AddDeviceMethod,
  type ApplePlatform,
} from './add-device'
import { enrolmentLinksHref } from './enrolment-links'
import { LinuxEnrolment } from './LinuxEnrolment'
import './add-device.css'

const enrolmentTasks = [
  { id: 'automated', label: 'Automated enrolment status' },
  { id: 'profiles', label: 'MDM-only enrolments' },
  { id: 'migration', label: 'Move from another MDM' },
  { id: 'preauthorisations', label: 'Pre-authorisations' },
] as const satisfies readonly {
  readonly id: EnrolmentHubTab
  readonly label: string
}[]

function EnrolmentWorkLink({
  to,
  children,
}: {
  readonly to: string
  readonly children: ReactNode
}) {
  const { search } = useLocation()
  return (
    <Link
      className="ui-inline-link"
      to={to}
      state={{ addDeviceSearch: search }}
    >
      {children}
    </Link>
  )
}

function EnrolmentWork() {
  const { hasCapability, hasFleetCapability, linuxEnrolmentDisabled } =
    useCapabilities()
  const visible = visibleEnrolmentHubTabs(hasCapability)
  const canIssueProfiles = hasFleetCapability('identity.manage')
  const tasks = enrolmentTasks.flatMap<{ href: string; label: string }>(
    ({ id, label }) => {
      if (id === 'preauthorisations' && linuxEnrolmentDisabled) return []
      const destination = visible.find((tab) => tab.id === id)
      return destination === undefined
        ? []
        : [{ href: destination.path, label }]
    },
  )
  if (hasFleetCapability('device.approve'))
    tasks.unshift({
      href: `${addDeviceHref({ platform: 'mac', method: 'agent' })}#enrolment-requests`,
      label: 'Agent enrolment requests',
    })
  if (canIssueProfiles && visible.some((tab) => tab.id === 'profiles'))
    tasks.push({
      href: consoleHref('mdm-enrolments', undefined, { work: 'issued' }),
      label: 'Issued profiles',
    })
  if (
    visible.some((tab) => tab.id === 'profiles') &&
    hasFleetCapability('mdm.enrolment-links.manage')
  )
    tasks.push({ href: enrolmentLinksHref, label: 'Enrolment links' })
  if (tasks.length === 0) return null
  return (
    <nav
      aria-label="Manage existing enrolment work"
      className="flex flex-wrap gap-x-4 gap-y-2"
    >
      {tasks.map(({ href, label }) => (
        <EnrolmentWorkLink key={href} to={href}>
          {label}
        </EnrolmentWorkLink>
      ))}
    </nav>
  )
}

/** Add a device by platform and method, or open existing enrolment work directly. */
export function AddDevicePage({ client }: { readonly client: AuthClient }) {
  const [parameters] = useSearchParams()
  const { platform, method } = parseAddDeviceSelection(parameters)
  useFragmentScroll({
    enabled: platform === 'mac' && method === 'agent',
    pending: false,
  })

  return (
    <div className="console-page add-device">
      <PageHeader
        eyebrow="Devices"
        title="Add a device"
        description="Start an enrolment, review requests and issued items, or follow an automated enrolment or move."
      />
      <EnrolmentWork />
      <ChoiceGroup
        legend="Platform"
        value={platform}
        options={addDevicePlatforms}
        hrefFor={(id) => addDeviceHref(selectionForPlatform(id, method))}
      />
      {platform === undefined ? null : platform === 'linux' ? (
        <LinuxEnrolment />
      ) : (
        <>
          <ChoiceGroup
            legend="Method"
            value={method}
            options={methodsForPlatform(platform).map((id) => ({
              id,
              ...addDeviceMethods[id],
            }))}
            hrefFor={(id) => addDeviceHref({ platform, method: id })}
          />
          {method === undefined ? null : (
            <MethodPanel client={client} platform={platform} method={method} />
          )}
        </>
      )}
    </div>
  )
}

// Each choice is a link to the address that selects it, so the selection is
// shareable, the back button steps through it and every choice is a stop in
// the tab order. The selected one carries aria-current.
function ChoiceGroup<Id extends string>({
  legend,
  value,
  options,
  hrefFor,
}: {
  readonly legend: string
  readonly value: Id | undefined
  readonly options: readonly {
    readonly id: Id
    readonly label: string
    readonly summary: string
  }[]
  readonly hrefFor: (id: Id) => string
}) {
  const prefix = useId()
  return (
    <div
      role="group"
      aria-labelledby={`${prefix}-legend`}
      className="add-device__choices"
    >
      <p id={`${prefix}-legend`} className="add-device__choices-legend">
        {legend}
      </p>
      <div className="add-device__choice-grid">
        {options.map((option) => (
          <Link
            key={option.id}
            to={hrefFor(option.id)}
            className="add-device__choice"
            aria-current={value === option.id ? 'true' : undefined}
            aria-labelledby={`${prefix}-${option.id}-label`}
            aria-describedby={`${prefix}-${option.id}-summary`}
          >
            <span
              id={`${prefix}-${option.id}-label`}
              className="add-device__choice-label"
            >
              {option.label}
            </span>
            <span
              id={`${prefix}-${option.id}-summary`}
              className="add-device__choice-summary"
            >
              {option.summary}
            </span>
          </Link>
        ))}
      </div>
    </div>
  )
}

function MethodPanel({
  client,
  platform,
  method,
}: {
  readonly client: AuthClient
  readonly platform: ApplePlatform
  readonly method: AddDeviceMethod
}) {
  if (method === 'agent') return <AgentMethod client={client} />
  if (method === 'profile') return <ProfileMethod platform={platform} />
  if (method === 'portal') return <PortalMethod />
  if (method === 'account-driven') {
    if (platform === 'mac' || platform === 'ios')
      return <AccountDrivenMethod platform={platform} />
    return <ProfileMethod platform={platform} />
  }
  return <AutomatedMethod platform={platform} />
}

function AgentMethod({ client }: { readonly client: AuthClient }) {
  const canApprove = useCapability('device.approve')
  return (
    <Panel>
      <section
        id="enrolment-requests"
        className="add-device__panel"
        aria-labelledby="add-device-agent"
      >
        <h2 id="add-device-agent">Enrol a Mac with the agent</h2>
        <EnrollmentClaimQueue
          client={client}
          canApprove={canApprove}
          renderIntroduction={agentEnrollmentIntroduction}
        />
      </section>
    </Panel>
  )
}

function agentInstallerNote() {
  return (
    <p>
      The Mac installer for the BrewMDM agent is on the{' '}
      <a className="ui-inline-link" href={enrolPagePath}>
        Mac enrolment page
      </a>
      . The download appears after sign-in when the page offers it.
    </p>
  )
}

function VerifyAgentCheckIn() {
  return consoleLinkVisible('fleet', useCapabilities()) ? (
    <p>
      After approval, check the device’s first agent report in{' '}
      <Link to={consoleHref('fleet', undefined, { platform: 'macos' })}>
        All devices
      </Link>
      . Agent approval and MDM enrolment are recorded separately.
    </p>
  ) : null
}

function agentEnrollmentIntroduction(mode: AgentEnrollmentMode | undefined) {
  if (mode === 'interactive')
    return (
      <>
        <ol className="add-device__steps">
          <li>
            Run the BrewMDM agent on the Mac. It creates an enrolment claim.
          </li>
          <li>
            Approve the claim below once it appears. It then asks for a name and
            placement.
          </li>
        </ol>
        <p>
          To enrol Macs without approving each claim,{' '}
          <EnrolmentWorkLink to={consoleHref('enrolment-preauthorisations')}>
            pre-authorise them
          </EnrolmentWorkLink>
          .
        </p>
        {agentInstallerNote()}
        <VerifyAgentCheckIn />
        <h3>Waiting for approval</h3>
        <p>
          Macs that completed enrolment proof and are waiting for a name and
          placement.
        </p>
      </>
    )

  return (
    <>
      {mode === undefined ? (
        <p>
          The console cannot confirm how this deployment accepts new Mac agents.
        </p>
      ) : (
        <>
          <p>
            This deployment uses a separate agent address. That address does not
            accept interactive enrolment claims. Starting the agent without
            pre-authorisation will not add the Mac to the approval queue.
          </p>
          {mode === 'pre-authorisation-required' ? (
            <p>
              Before running the agent, issue a token in{' '}
              <EnrolmentWorkLink
                to={consoleHref('enrolment-preauthorisations')}
              >
                Pre-authorisations
              </EnrolmentWorkLink>{' '}
              and supply it through the protected provisioning file for the Mac.
            </p>
          ) : (
            <p>
              Agent enrolment needs pre-authorisation, but pre-authorisations
              are not available on this deployment. Ask the server administrator
              to configure pre-authorised enrolment.
            </p>
          )}
        </>
      )}
      {agentInstallerNote()}
      <VerifyAgentCheckIn />
      <h3>Review existing claims</h3>
      <p>Macs that completed enrolment proof can still be reviewed below.</p>
    </>
  )
}

const installSteps: Readonly<Record<ApplePlatform, readonly string[]>> = {
  mac: [
    'Download the profile below.',
    'Open it on the Mac and install it from System Settings.',
    'The Mac enrols over MDM and appears in All devices.',
  ],
  ios: [
    'Download the profile below.',
    'Open the profile on the iPhone or iPad. In Settings, tap Profile Downloaded or Enrol in [organisation name], then Install.',
    'The device enrols over MDM and appears in All devices.',
  ],
  tv: [
    'Download the profile below.',
    'Install it on the Apple TV with Apple Configurator, or from Settings at an address the Apple TV can reach.',
    'The Apple TV enrols over MDM and appears in All devices.',
  ],
  vision: [
    'Download the profile below.',
    'Send it to the Apple Vision and open it, then install it from Settings.',
    'The device enrols over MDM and appears in All devices.',
  ],
}

const deviceNames: Readonly<
  Record<ApplePlatform, { readonly one: string; readonly many: string }>
> = {
  mac: { one: 'a Mac', many: 'Macs' },
  ios: { one: 'an iPhone or iPad', many: 'iPhones and iPads' },
  tv: { one: 'an Apple TV', many: 'Apple TVs' },
  vision: { one: 'an Apple Vision', many: 'Apple Vision devices' },
}

const accountDrivenSteps: Readonly<Record<'mac' | 'ios', readonly string[]>> = {
  mac: [
    'On the Mac, open System Settings › General › Device Management.',
    'Choose Sign In to Work or School Account, enter the Managed Apple Account and follow the prompts.',
    'Confirm that the Mac checks in and appears under its own enrolment.',
  ],
  ios: [
    'On the iPhone or iPad, open Settings › General › VPN & Device Management.',
    'Choose Sign In to Work or School Account, enter the Managed Apple Account and follow the prompts.',
    'Confirm that the device checks in and appears under its own enrolment.',
  ],
}

function AccountDrivenSettingLinks({
  platform,
}: {
  readonly platform: 'mac' | 'ios'
}) {
  if (platform === 'mac') {
    return (
      <>
        {' '}
        Check which option you offer in{' '}
        <EnrolmentWorkLink to={settingHref('mdm.accountDriven.mac')}>
          Mac enrolment settings
        </EnrolmentWorkLink>
        .
      </>
    )
  }
  return (
    <>
      {' '}
      Check which option you offer in{' '}
      <EnrolmentWorkLink to={settingHref('mdm.accountDriven.iphone')}>
        iPhone enrolment settings
      </EnrolmentWorkLink>{' '}
      or{' '}
      <EnrolmentWorkLink to={settingHref('mdm.accountDriven.ipad')}>
        iPad enrolment settings
      </EnrolmentWorkLink>
      .
    </>
  )
}

function AppleEnrolmentScope({
  platform,
}: {
  readonly platform: 'mac' | 'ios'
}) {
  const session = useCapabilities()
  const mayReadSettings = consoleLinkVisible('runtime-settings', session)
  const mayReadEnrolments = consoleLinkVisible('fleet', session)
  return (
    <p>
      The manual profile uses Device Enrolment. For a personal device,
      account-driven User Enrolment keeps work data separate. The user starts in{' '}
      {platform === 'mac' ? 'System Settings' : 'Settings'} with a Managed Apple
      Account.
      {mayReadSettings ? (
        <AccountDrivenSettingLinks platform={platform} />
      ) : null}
      {mayReadEnrolments ? (
        <>
          {' '}
          <Link
            className="ui-inline-link"
            to={consoleHref('fleet', undefined, {
              enrolmentType: 'user-enrollment-device',
            })}
          >
            View existing User Enrolment records
          </Link>
          .
        </>
      ) : null}
    </p>
  )
}

// Issuing a profile requires an Owner or Admin with a fresh session on the server; the
// download component offers it only to a session that holds the capability.
function ProfileMethod({ platform }: { readonly platform: ApplePlatform }) {
  const mayIssue = useCapability('identity.manage')
  const mayReadEnrolments = consoleLinkVisible(
    'mdm-enrolments',
    useCapabilities(),
  )
  const name = deviceNames[platform].one
  return (
    <Panel>
      <section
        className="add-device__panel"
        aria-labelledby="add-device-profile"
      >
        <h2 id="add-device-profile">Enrol {name} with a manual MDM profile</h2>
        {platform === 'mac' || platform === 'ios' ? (
          <AppleEnrolmentScope platform={platform} />
        ) : null}
        <ol className="add-device__steps">
          {(platform === 'mac' || platform === 'ios') && mayIssue ? (
            <li>
              <EnrolmentWorkLink to={consoleHref('mdm-onboarding')}>
                Check the Apple push certificate
              </EnrolmentWorkLink>{' '}
              before you download the profile.
            </li>
          ) : null}
          {installSteps[platform].map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
        {mayIssue ? (
          <div className="add-device__actions">
            <MDMEnrolmentProfileDownloads
              platform={profilePlatformFor(platform)}
            />
          </div>
        ) : (
          <p role="status">
            Your current role does not include permission to issue enrolment
            profiles.
          </p>
        )}
        {mayReadEnrolments ? (
          <p>
            For devices without a linked BrewMDM agent, open{' '}
            <EnrolmentWorkLink to={consoleHref('mdm-enrolments')}>
              MDM-only enrolments
            </EnrolmentWorkLink>{' '}
            after the device has checked in. Downloading a profile only issues
            it.
          </p>
        ) : null}
      </section>
    </Panel>
  )
}

function PortalMethod() {
  const mayReadSettings = consoleLinkVisible(
    'runtime-settings',
    useCapabilities(),
  )
  return (
    <Panel>
      <section
        className="add-device__panel"
        aria-labelledby="add-device-portal"
      >
        <h2 id="add-device-portal">Let people enrol their own Mac</h2>
        <AppleEnrolmentScope platform="mac" />
        <p>
          Share the page address with the person enrolling the Mac. They open it
          on that Mac, sign in with their work account and follow the steps for
          the downloads available to them.
        </p>
        <p>
          <a className="ui-inline-link" href={enrolPagePath}>
            Open the Mac enrolment page
          </a>
        </p>
        {mayReadSettings ? (
          <p>
            Check whether the page is open and who can use it in{' '}
            <EnrolmentWorkLink to={settingHref('enrolmentPage.enabled')}>
              Features
            </EnrolmentWorkLink>
            . Set the name and help desk details people see after signing in
            under{' '}
            <EnrolmentWorkLink to={consoleHref('organisation')}>
              Organisation
            </EnrolmentWorkLink>
            .
          </p>
        ) : null}
      </section>
    </Panel>
  )
}

function AccountDrivenMethod({
  platform,
}: {
  readonly platform: 'mac' | 'ios'
}) {
  const session = useCapabilities()
  const mayReadSettings = consoleLinkVisible('runtime-settings', session)
  const mayReadEnrolments = consoleLinkVisible('fleet', session)
  const name = deviceNames[platform].one
  return (
    <Panel>
      <section
        className="add-device__panel"
        aria-labelledby="add-device-account-driven"
      >
        <h2 id="add-device-account-driven">
          Account-driven enrolment for {name}
        </h2>
        <p>
          People enrol directly from{' '}
          {platform === 'mac' ? 'System Settings' : 'Settings'} with a Managed
          Apple Account whose domain is federated with your directory and
          provisioned by SCIM. User Enrolment is the default for personal
          devices, while Device Enrolment covers organisation devices outside
          ADE.{platform === 'ios' ? ' Shared iPad is excluded.' : ''}
          {mayReadSettings ? (
            <AccountDrivenSettingLinks platform={platform} />
          ) : null}
        </p>
        <p>
          <DocumentationLink href={connectorGuideHrefs.accountDriven}>
            Check account-driven enrolment setup
          </DocumentationLink>{' '}
          for your account domain, directory and discovery before advertising
          sign-in.
        </p>
        <ol className="add-device__steps">
          {accountDrivenSteps[platform].map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
        {mayReadEnrolments ? (
          <p>
            <Link
              className="ui-inline-link"
              to={consoleHref('fleet', undefined, {
                enrolmentType: 'user-enrollment-device',
              })}
            >
              View existing User Enrolment records
            </Link>
            {consoleLinkVisible('mdm-enrolments', session) ? (
              <>
                {' '}
                or open{' '}
                <EnrolmentWorkLink to={consoleHref('mdm-enrolments')}>
                  MDM-only enrolments
                </EnrolmentWorkLink>
              </>
            ) : null}
            .
          </p>
        ) : null}
      </section>
    </Panel>
  )
}

// Apple Business assigns the device to this service; local lists show the
// last sync, while completed enrolment comes from device evidence.
function AutomatedMethod({ platform }: { readonly platform: ApplePlatform }) {
  const mayReadEnrolments = consoleLinkVisible('ade-devices', useCapabilities())
  const name = deviceNames[platform].many
  return (
    <Panel>
      <section
        className="add-device__panel"
        aria-labelledby="add-device-automated"
      >
        <h2 id="add-device-automated">Automated enrolment for {name}</h2>
        <p>
          Assign the device to this server in Apple Business, then assign an
          enrolment profile before the device reaches Setup Assistant.
        </p>
        <p>
          To connect or renew a server token, an Owner can choose Manage ADE
          token on the Automated page.
        </p>
        {mayReadEnrolments ? (
          <p>
            Devices the last ADE sync found are listed under{' '}
            <EnrolmentWorkLink to={consoleHref('ade-devices')}>
              Automated
            </EnrolmentWorkLink>
            . Check the device record for confirmed enrolment after setup.
          </p>
        ) : null}
      </section>
    </Panel>
  )
}
