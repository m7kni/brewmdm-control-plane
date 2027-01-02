import type { MDMEnrolmentProfilePlatform } from '../../admin-api'
import { consoleHref } from '../../lib/console-links'

/** What kind of device is being added. */
export type ApplePlatform = 'mac' | 'ios' | 'tv' | 'vision'
export type AddDevicePlatform = ApplePlatform | 'linux'

/**
 * How it gets enrolled. The sign-in page is for Macs only; account-driven
 * enrolment is for Mac, iPhone and iPad.
 */
export type AddDeviceMethod =
  'agent' | 'profile' | 'portal' | 'account-driven' | 'automated'

export interface AddDeviceSelection {
  readonly platform?: AddDevicePlatform
  readonly method?: AddDeviceMethod
}

export const addDevicePlatforms: readonly {
  readonly id: AddDevicePlatform
  readonly label: string
  readonly summary: string
}[] = [
  { id: 'mac', label: 'Mac', summary: 'macOS computers.' },
  {
    id: 'ios',
    label: 'iPhone or iPad',
    summary: 'iOS and iPadOS devices.',
  },
  { id: 'tv', label: 'Apple TV', summary: 'tvOS devices.' },
  { id: 'vision', label: 'Apple Vision', summary: 'visionOS devices.' },
  { id: 'linux', label: 'Linux', summary: 'Ubuntu and Fedora machines.' },
]

// The order is the order the methods are offered in.
export const addDeviceMethods: Readonly<
  Record<AddDeviceMethod, { readonly label: string; readonly summary: string }>
> = {
  agent: {
    label: 'Agent',
    summary:
      'Manage Homebrew on a Mac. The agent alone does not enrol the Mac in MDM.',
  },
  profile: {
    label: 'Manual MDM profile',
    summary: 'Download an enrolment profile and install it on the device.',
  },
  portal: {
    label: 'Sign-in page',
    summary: 'Eligible people sign in with their work account to enrol a Mac.',
  },
  'account-driven': {
    label: 'Account-driven enrolment',
    summary:
      'People sign in with a Managed Apple Account in System Settings or Settings.',
  },
  automated: {
    label: 'Automated',
    summary:
      'Apple assigns the device to this server and it enrols during setup.',
  },
}

const methodsByPlatform: Readonly<
  Record<AddDevicePlatform, readonly AddDeviceMethod[]>
> = {
  mac: ['agent', 'profile', 'portal', 'account-driven', 'automated'],
  ios: ['profile', 'account-driven', 'automated'],
  // Automated enrolment of these is not offered by the server yet.
  tv: ['profile'],
  vision: ['profile'],
  linux: ['agent'],
}

/** Preferred method on platforms that support manual enrolment. */
export const defaultAddDeviceMethod: AddDeviceMethod = 'profile'

export function methodsForPlatform(
  platform: AddDevicePlatform,
): readonly AddDeviceMethod[] {
  return methodsByPlatform[platform]
}

const profilePlatforms: Readonly<
  Record<ApplePlatform, MDMEnrolmentProfilePlatform>
> = {
  mac: 'macOS',
  ios: 'iOS',
  tv: 'tvOS',
  vision: 'visionOS',
}

/** The platform name the enrolment profile route takes. */
export function profilePlatformFor(
  platform: ApplePlatform,
): MDMEnrolmentProfilePlatform {
  return profilePlatforms[platform]
}

/**
 * The selection an address names. An unknown platform selects nothing; a
 * missing or unusable method falls back to the platform default. Parameters
 * that belong to a method's own list (such as the claim filters) are ignored.
 */
export function parseAddDeviceSelection(
  parameters: URLSearchParams,
): AddDeviceSelection {
  const platform = addDevicePlatforms.find(
    (candidate) => candidate.id === parameters.get('platform'),
  )?.id
  if (platform === undefined) return {}
  return selectionForPlatform(platform, parameters.get('method') ?? undefined)
}

/**
 * The selection after choosing a platform: the method in hand when the new
 * platform has it, otherwise its default.
 */
export function selectionForPlatform(
  platform: AddDevicePlatform,
  current: string | undefined,
): AddDeviceSelection {
  const method =
    methodsForPlatform(platform).find((candidate) => candidate === current) ??
    (platform === 'linux' ? 'agent' : defaultAddDeviceMethod)
  return { platform, method }
}

/** Where a selection lives. Nothing selected is the first screen. */
export function addDeviceHref(selection: AddDeviceSelection): string {
  return consoleHref('fleet-enrollment', undefined, {
    platform: selection.platform,
    method: selection.platform === undefined ? undefined : selection.method,
  })
}

const setupReturnPaths = new Set([
  consoleHref('mdm-onboarding'),
  consoleHref('organisation'),
  consoleHref('runtime-settings'),
])

function explicitAddDeviceSelection(
  parameters: URLSearchParams,
  platformKey: string,
  methodKey: string,
): AddDeviceSelection | null {
  const platformValues = parameters.getAll(platformKey)
  const methodValues = parameters.getAll(methodKey)
  if (platformValues.length !== 1 || methodValues.length !== 1) return null
  const platform = addDevicePlatforms.find(
    ({ id }) => id === platformValues[0],
  )?.id
  if (platform === undefined) return null
  const method = methodsForPlatform(platform).find(
    (value) => value === methodValues[0],
  )
  return method === undefined ? null : { platform, method }
}

function supportsSetupReturn(path: string, parameters: URLSearchParams) {
  return (
    setupReturnPaths.has(path) ||
    (path === consoleHref('mdm-enrolments') &&
      parameters.get('view') === 'links')
  )
}

/** Carry only the method chosen on Add a device into supported setup pages. */
export function addDeviceSetupHref(href: string, search: string): string {
  const path = href.split(/[?#]/u, 1)[0]
  const url = new URL(href, 'https://console.invalid')
  if (path === undefined || !supportsSetupReturn(path, url.searchParams))
    return href
  const selected = explicitAddDeviceSelection(
    new URLSearchParams(search),
    'platform',
    'method',
  )
  if (selected?.platform === undefined || selected.method === undefined)
    return href
  url.searchParams.set('fromPlatform', selected.platform)
  url.searchParams.set('fromMethod', selected.method)
  return `${url.pathname}${url.search}${url.hash}`
}

export function addDeviceSelectionFromSetup(
  pathname: string,
  search: string,
): AddDeviceSelection | null {
  const parameters = new URLSearchParams(search)
  return supportsSetupReturn(pathname, parameters)
    ? explicitAddDeviceSelection(parameters, 'fromPlatform', 'fromMethod')
    : null
}
