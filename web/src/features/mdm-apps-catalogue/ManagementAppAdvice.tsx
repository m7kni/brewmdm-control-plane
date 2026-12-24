import { Link } from 'react-router'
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
    'An iPhone or iPad shows Optional apps only inside a management app, and Settings names none, so this device cannot show them yet.',
  'not-reported':
    'An iPhone or iPad shows Optional apps only inside a management app. The one named in Settings is not in this device’s current managed app report, so this device cannot show them yet.',
  installed:
    'The management app named in Settings is installed and managed on this device, so its Optional apps appear inside it.',
}

/** Whether the device carries at least one Optional app offer. */
export function hasOptionalOffer(page: Pick<DeviceAppInstalls, 'installs'>) {
  return page.installs.some(({ installMode }) => installMode === 'Optional')
}

/**
 * The management app state for a device that has an Optional app offer. It is
 * advice: the offer is published and appears once the app arrives.
 */
export function ManagementAppAdvice({
  page,
}: {
  readonly page: DeviceAppInstalls
}) {
  const state = page.managementApp
  if (state === undefined || !hasOptionalOffer(page)) return null
  return (
    <p role="status">
      {managementAppText[state]}
      {state === 'installed' ? null : (
        <>
          {' '}
          <Link to={settingHref(managementAppKey)}>
            Name the management app in Settings
          </Link>
          {state === 'not-configured'
            ? ', or assign '
            : ' if it is the wrong app, or assign '}
          the management app to this device as Required.
        </>
      )}
    </p>
  )
}
