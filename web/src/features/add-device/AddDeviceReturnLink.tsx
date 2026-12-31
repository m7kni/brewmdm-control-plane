import { Link, useLocation } from 'react-router'

import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import {
  addDeviceHref,
  addDeviceMethods,
  addDevicePlatforms,
  addDeviceSelectionFromSetup,
  parseAddDeviceSelection,
} from './add-device'

/** Return to the platform and method that opened a setup page. */
export function AddDeviceReturnLink() {
  const location = useLocation()
  const session = useCapabilities()
  if (
    !location.pathname.startsWith('/settings/') ||
    !consoleLinkVisible('fleet-enrollment', session)
  )
    return null
  const state: unknown = location.state
  // An in-console visit keeps the previous return address. A fresh tab can
  // recover just the validated platform and method carried by the setup link.
  const legacySearch =
    state !== null &&
    typeof state === 'object' &&
    'addDeviceSearch' in state &&
    typeof state.addDeviceSearch === 'string' &&
    state.addDeviceSearch.startsWith('?')
      ? state.addDeviceSearch
      : null
  const selection =
    legacySearch === null
      ? addDeviceSelectionFromSetup(location.pathname, location.search)
      : parseAddDeviceSelection(new URLSearchParams(legacySearch))
  if (selection === null) return null
  const { platform, method } = selection
  const name = addDevicePlatforms.find(({ id }) => id === platform)?.label
  if (name === undefined || method === undefined) return null

  return (
    <Link
      className="ui-inline-link"
      to={
        legacySearch === null
          ? addDeviceHref(selection)
          : { pathname: consoleHref('fleet-enrollment'), search: legacySearch }
      }
    >
      Back to {name} · {addDeviceMethods[method].label}
    </Link>
  )
}
