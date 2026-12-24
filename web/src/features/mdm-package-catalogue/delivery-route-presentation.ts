import { OwnerApiError } from '../../admin-api'
import type { DeliveryRoute } from './package-catalogue-api'

// One delivery route owns each catalogue title (issue 1710). The administrator
// picks it, and the other routes refuse to act on the title.
export const deliveryRouteText: Record<DeliveryRoute, string> = {
  command: 'Install command',
  declaration: 'Apple declaration',
  patcher: 'App Auto-Patch',
}

export const deliveryRouteHelp: Record<DeliveryRoute, string> = {
  command:
    'BrewMDM sends the MDM install command: standing assignments, one-off installs and BrewMDM Self Service requests.',
  declaration:
    'BrewMDM publishes an optional Apple package declaration to a selected supervised Mac. Withdrawing the offer leaves the installed app in place.',
  patcher:
    'Reserve this title for App Auto-Patch. This choice does not enable the patcher or assign any Macs. BrewMDM sends no native install command or declaration for this title.',
}

/** The message for a refusal the server names with a closed code, or null for any other failure. */
export function catalogueRefusal(error: unknown): string | null {
  if (!(error instanceof OwnerApiError) || error.status !== 409) return null
  const cause = error.failure?.cause
  if (cause?.kind !== 'http-status') return null
  if (cause.code === 'delivery-route')
    return "Another delivery route owns this item. Change the item's delivery route first. Nothing changed."
  if (cause.code === 'delivery-route-held')
    return 'The current delivery route still holds this item. Withdraw its assignments and self-service offers, then wait for any native install or App Auto-Patch withdrawal to settle before trying again. Nothing changed.'
  if (cause.code === 'scripts-attached')
    return 'This item runs scripts, and only the install command can run them. On the other routes the Mac installs without asking BrewMDM first. Detach the scripts first. Nothing changed.'
  if (cause.code === 'script-approval-needed')
    return 'A script of this item changed or was archived. Approve its new version on the item first. Nothing was sent.'
  if (cause.code === 'script-agent-needed')
    return 'This Mac cannot run scripts. It needs a current BrewMDM agent that trusts this server. Nothing was sent.'
  if (cause.code === 'uninstall-script-missing')
    return 'This item has no uninstall script. Choose one on the item first. Nothing was sent.'
  if (cause.code === 'assigned')
    return 'This item is assigned to this Mac, so BrewMDM would install it again. Withdraw the assignment or take the Mac out of its group first. Nothing was sent.'
  if (cause.code === 'script-changed')
    return 'That script has a newer version. Read it, then choose the new version. Nothing changed.'
  if (cause.code === 'script-unavailable')
    return 'That script cannot run around a package. It may be archived, not set to run as root, or have too many parameters. Nothing changed.'
  if (cause.code === 'os-below-minimum')
    return 'The macOS version on this Mac is below the minimum that the package needs. Update the Mac first. Nothing changed.'
  if (cause.code === 'os-inventory-unavailable')
    return 'The package needs a minimum macOS version, and this Mac has not reported its version. Refresh its inventory, then try again. Nothing changed.'
  // The server's own reason, unless it is the general one that says nothing.
  if (
    cause.code === 'invalid-state' &&
    cause.detail !== null &&
    cause.detail !== 'The request conflicts with current state.'
  )
    return `${cause.detail} Nothing changed.`
  return null
}
