import { useState } from 'react'
import { Link } from 'react-router'
import { Button, QueryBoundary, Timestamp } from '../../components'
import { consoleHref } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import { installWaitingReasons } from './install-waiting-reasons'
import type { AssetKey } from './AppsCataloguePage'
import type {
  AppsAssignmentDevice,
  AppsAssignmentDevices,
  AppsAssignmentInstall,
  AppsCatalogueAPI,
} from './apps-catalogue-api'

const licenceLabels: Record<AppsAssignmentDevice['licence'], string> = {
  assigned: 'Licence assignment recorded',
  released: 'Licence release recorded',
  uncertain: 'Current licence state uncertain',
  unrecorded: 'No licence confirmation recorded',
  'not-device-enrolment':
    'Personal device - only the management app is licensed here',
  'identity-unavailable': 'Device or account identity unavailable',
  'identity-ambiguous': 'Device serial shared by multiple active channels',
}
const requestLabels: Record<
  NonNullable<AppsAssignmentDevice['request']>['state'],
  string
> = {
  prepared: 'Submission unconfirmed',
  pending: 'Acceptance recorded',
  confirmed: 'Confirmation recorded',
  failed: 'Failed for this device',
  abandoned: 'Not submitted or rejected',
  unconfirmed: 'Event ended without a confirmed result for this device',
}

const automationLabels: Record<
  NonNullable<AppsAssignmentDevice['licenceAutomation']>,
  string
> = {
  queued: 'Waiting for reconciliation',
  pending: 'Waiting for an Apple outcome',
  assigned: 'Licence available',
  withdrawn: 'No longer covered by this licence assignment',
  'device-ineligible': 'Not an eligible iPhone, iPad or Mac device enrolment',
  'install-right-missing':
    'The enrolment was not issued app installation permission',
  'asset-unavailable':
    'No recent evidence that this asset can be licensed to devices',
  'location-unavailable': 'The Apps and Books location is unavailable',
  'licence-outcome-unknown':
    'Apple’s outcome is not known - do not assume the licence changed',
  'licence-conflict':
    'Another licence request or device identity is in the way',
  'retry-exhausted': 'The licence request reached its retry limit',
  'management-app-only':
    'On a personal iPhone or iPad, only the management app named in Settings can be licensed',
  'managed-account-pending':
    'Waiting for Apple to associate the person’s Managed Apple Account',
}

const installLabels: Record<
  NonNullable<AppsAssignmentDevice['install']>['state'],
  string
> = {
  'awaiting-bundle': 'Waiting for a verified bundle identifier',
  'awaiting-licence': 'Waiting for a licence',
  'awaiting-delivery': 'Licence recorded, install not yet queued',
  blocked: 'Install blocked',
  'licence-rejected': 'Licence request rejected',
  'licence-failed': 'Licence request failed',
  'install-queued': 'Install queued',
  'install-acknowledged': 'Install accepted by the device',
  'install-failed': 'Install failed on the device',
  'install-parked': 'Install parked',
  'install-result-unavailable': 'Install sent, result no longer recorded',
  'declaration-assigned': 'App declaration sent, no device report yet',
  'declaration-reported': 'Device reports the app',
  installed: 'Installed and managed, reported by the device',
}

const optionalNeedsOSReason = /^optional-needs-os-(\d+(?:\.\d+)*)$/

/** The one wording for an Optional offer held back below Apple's OS floor. */
export function optionalNeedsOSText(minimumVersion: string): string {
  return `Optional apps need iOS ${minimumVersion} or later`
}

function installReasonLabel(reason: string): string {
  const needsOS = optionalNeedsOSReason.exec(reason)
  if (needsOS !== null) return optionalNeedsOSText(needsOS[1] ?? '')
  return Object.hasOwn(installWaitingReasons, reason)
    ? (installWaitingReasons[reason] ?? reason)
    : reason
}

// Apple's update-state values for a managed app.
const updateStateLabels: Readonly<Record<string, string>> = {
  available: 'update available, not installed yet',
  'prompting-for-update': 'waiting for the person to allow the update',
  'prompting-for-update-login': 'waiting for the person to sign in to update',
  updating: 'updating now',
  failed: 'the last update failed',
}

/** What the device says about a managed app's version and update. */
export function appUpdateText({
  reason,
  reportedVersion,
}: Pick<AppsAssignmentInstall, 'reason' | 'reportedVersion'>): string {
  const version =
    reportedVersion === undefined
      ? 'version not reported'
      : `version ${reportedVersion}`
  const update =
    reason === null
      ? 'no update reported'
      : Object.hasOwn(updateStateLabels, reason)
        ? updateStateLabels[reason]
        : reason
  return `${version}, ${update}`
}

/** Why a declared app has not changed to the mode the assignment now asks for. */
export function modeChangeText({
  installMode,
  modeChangeReason,
}: Partial<
  Pick<AppsAssignmentInstall, 'installMode' | 'modeChangeReason'>
>): string {
  return modeChangeReason === undefined
    ? ''
    : `. Still ${installMode}: ${installReasonLabel(modeChangeReason)}`
}

export function installOutcomeText(
  install: Pick<AppsAssignmentInstall, 'state' | 'reason' | 'reportedVersion'> &
    Partial<Pick<AppsAssignmentInstall, 'installMode' | 'modeChangeReason'>>,
): string {
  return `${deliveryText(install)}${modeChangeText(install)}`
}

function deliveryText(
  install: Pick<AppsAssignmentInstall, 'state' | 'reason' | 'reportedVersion'>,
): string {
  const label = installLabels[install.state]
  if (install.state === 'installed')
    return `${label} (${appUpdateText(install)})`
  if (install.state === 'declaration-reported') {
    if (install.reason === 'optional')
      return 'Optional offer reported by the device, installation unconfirmed'
    if (install.reason === 'prompting-for-management')
      return 'Waiting for the person to let the organisation manage the existing app'
  }
  return install.reason === null
    ? label
    : `${label} (${installReasonLabel(install.reason)})`
}

/**
 * Optional offers need the management app on an iPhone or iPad. Counts the
 * targeted devices without confirmation and links to them.
 */
export function OptionalWithoutManagementApp({
  page,
}: {
  readonly page: AppsAssignmentDevices
}) {
  const gap = page.optionalWithoutManagementApp
  if (gap === undefined || gap.count === 0) return null
  const more = gap.count - gap.enrolmentIds.length
  return (
    <p role="status">
      {gap.count === 1
        ? '1 targeted iPhone or iPad lacks confirmation of the management app.'
        : `${gap.count} targeted iPhones and iPads lack confirmation of the management app.`}{' '}
      Check its bundle ID in Settings and assign it as Required. Check the
      licence for each Optional app separately.{' '}
      {gap.enrolmentIds.map((enrolmentId, index) => (
        <span key={enrolmentId}>
          {index === 0 ? null : ', '}
          <Link to={consoleHref('mdm-enrolment-detail', { enrolmentId })}>
            {enrolmentId}
          </Link>
        </span>
      ))}
      {more > 0 ? ` and ${more} more` : null}
    </p>
  )
}

export function AssignmentDeviceLicenceRows({
  page,
}: {
  readonly page: AppsAssignmentDevices
}) {
  return (
    <>
      <OptionalWithoutManagementApp page={page} />
      <p>
        Snapshot <Timestamp value={{ kind: 'rfc3339', value: page.asOf }} />.
        This view shows licence evidence and the install outcome. An install the
        device accepted is not confirmed from device inventory; an app sent as a
        declaration shows what the device last reported for it.
      </p>
      {page.optionalHeldBack === undefined ? null : (
        <p>
          {page.optionalHeldBack.count === 1
            ? '1 device is'
            : `${page.optionalHeldBack.count} devices are`}{' '}
          held back from this Optional offer.{' '}
          {optionalNeedsOSText(page.optionalHeldBack.minimumVersion)}; the offer
          is published when the device reports that version, with no admin
          action.
        </p>
      )}
      {page.devices.length === 0 ? (
        <p>No device licence targets on this page.</p>
      ) : (
        <ul>
          {page.devices.map(
            ({
              enrolmentId,
              licence,
              licenceAt,
              request,
              licenceAutomation,
              install,
            }) => (
              <li key={enrolmentId}>
                <Link to={consoleHref('mdm-enrolment-detail', { enrolmentId })}>
                  {enrolmentId}
                </Link>
                {' - '}
                {licenceLabels[licence]}
                {licenceAt === null ? null : (
                  <>
                    {' '}
                    ·{' '}
                    <Timestamp value={{ kind: 'rfc3339', value: licenceAt }} />
                  </>
                )}
                {licenceAutomation === undefined ? null : (
                  <>
                    {' '}
                    {' · '} {automationLabels[licenceAutomation]}
                  </>
                )}
                {request === null ? null : (
                  <>
                    {' · '}
                    {request.operation === 'ASSOCIATE'
                      ? 'Allocation'
                      : 'Release'}
                    : {requestLabels[request.state]} ·{' '}
                    <Timestamp value={{ kind: 'rfc3339', value: request.at }} />
                  </>
                )}
                {install === null ? null : (
                  <>
                    {' · '}
                    {install.installMode} · Install:{' '}
                    {installOutcomeText(install)}
                    {install.bundleIdentifier === null
                      ? null
                      : ` · ${install.bundleIdentifier}`}{' '}
                    ·{' '}
                    <Timestamp value={{ kind: 'rfc3339', value: install.at }} />
                  </>
                )}
              </li>
            ),
          )}
        </ul>
      )}
    </>
  )
}

export function AssignmentDeviceLicences({
  asset,
  api,
}: {
  readonly asset: AssetKey
  readonly api: AppsCatalogueAPI
}) {
  const [cursors, setCursors] = useState<readonly (string | null)[]>([null])
  const after = cursors.at(-1) ?? null
  const query = useConsoleQuery({
    key: JSON.stringify([
      asset.unitId,
      asset.adamId,
      asset.pricingParam,
      after,
    ]),
    load: () => api.readAssignmentDevices(asset, after),
    missing: 'Current device licence evidence',
    count: (page) => page.devices.length,
  })
  return (
    <section>
      <h3>Device licence evidence</h3>
      <QueryBoundary
        state={query.state}
        subject="Device licence evidence"
        capability="fleet.read"
        unchanged="No licence or installation conclusion can be drawn from this failure."
        onRetry={query.reload}
        empty={{ when: () => false, view: null }}
      >
        {(page) => (
          <>
            <AssignmentDeviceLicenceRows page={page} />
            {cursors.length <= 1 ? null : (
              <Button
                variant="outline"
                size="sm"
                onClick={() => setCursors(cursors.slice(0, -1))}
              >
                Previous devices
              </Button>
            )}
            {page.nextAfter === null ? null : (
              <Button
                variant="outline"
                size="sm"
                onClick={() => setCursors([...cursors, page.nextAfter])}
              >
                Next devices
              </Button>
            )}
          </>
        )}
      </QueryBoundary>
    </section>
  )
}
