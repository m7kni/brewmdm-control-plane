import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleLinkVisible } from '../../lib/console-links'
import { settingHref } from '../runtime-settings/runtime-settings-model'
import type {
  DeviceAppInstalls,
  ManagementAppState,
} from './apps-catalogue-api'

/** Apple shows an Optional app on an iPhone or iPad only inside a management app. */
export const managementAppKey = 'mdm.managementApp.bundleId'

/** Plain words for the state, without the next step. */
export const managementAppText: Record<ManagementAppState, string> = {
  'not-configured':
    'Optional apps need a management app on iPhone and iPad. Settings names none, so BrewMDM cannot check for it.',
  'not-reported':
    'The management app named in Settings is not in this device’s current managed app report as installed and managed.',
  installed:
    'The management app named in Settings is installed and managed on this device. Check each Optional app below for its licence and delivery status.',
}

/** Whether the device carries at least one Optional app offer. */
export function hasOptionalOffer(page: Pick<DeviceAppInstalls, 'installs'>) {
  return page.installs.some(({ installMode }) => installMode === 'Optional')
}

/**
 * The device can report the management app even while an Optional assignment
 * is waiting for a licence. It cannot confirm that the person saw an offer.
 */
export function ManagementAppAdvice({
  page,
}: {
  readonly page: DeviceAppInstalls
}) {
  const session = useCapabilities()
  const state = page.managementApp
  if (state === undefined || !hasOptionalOffer(page)) return null
  const canOpenSettings = consoleLinkVisible('runtime-settings', session)
  return (
    <p role="status">
      {managementAppText[state]}
      {state !== 'installed' && canOpenSettings ? (
        <>
          {' '}
          <Link to={settingHref(managementAppKey)}>
            Name the management app in Settings
          </Link>
          {state === 'not-configured'
            ? ', then assign '
            : ' if it is the wrong app, or assign '}
          the management app to this device as Required.
        </>
      ) : null}{' '}
      The report cannot confirm the app’s Managed App Installation UI
      entitlement.
    </p>
  )
}
