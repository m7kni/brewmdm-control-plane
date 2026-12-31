import { Link, useLocation } from 'react-router'

import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import {
  addDeviceMethods,
  addDevicePlatforms,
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
  if (
    state === null ||
    typeof state !== 'object' ||
    !('addDeviceSearch' in state) ||
    typeof state.addDeviceSearch !== 'string' ||
    !state.addDeviceSearch.startsWith('?')
  )
    return null

  const search = state.addDeviceSearch
  const { platform, method } = parseAddDeviceSelection(
    new URLSearchParams(search),
  )
  const name = addDevicePlatforms.find(({ id }) => id === platform)?.label
  if (name === undefined || method === undefined) return null

  return (
    <Link
      className="ui-inline-link"
      to={{ pathname: consoleHref('fleet-enrollment'), search }}
    >
      Back to {name} · {addDeviceMethods[method].label}
    </Link>
  )
}
