import {
  addDeviceHref,
  type AddDeviceSelection,
  type AddDevicePlatform,
} from './add-device'

export const enrolmentSituations = [
  {
    id: 'bought',
    label: 'Bought through Apple or a reseller',
    summary: 'Enrol a device assigned in Apple Business during setup.',
    platforms: ['mac', 'ios'],
  },
  {
    id: 'in-use',
    label: 'Already in use',
    summary: 'Let someone enrol the Apple device they already use.',
    platforms: ['mac', 'ios'],
  },
  {
    id: 'manual',
    label: 'No Apple Business account',
    summary: 'Install a manual MDM profile on an Apple device.',
    platforms: ['mac', 'ios', 'tv', 'vision'],
  },
  {
    id: 'linux',
    label: 'Linux',
    summary: 'Install the BrewMDM agent on Ubuntu or Fedora.',
    platforms: ['linux'],
  },
] as const satisfies readonly {
  readonly id: string
  readonly label: string
  readonly summary: string
  readonly platforms: readonly AddDevicePlatform[]
}[]

export type EnrolmentSituation = (typeof enrolmentSituations)[number]['id']

export function situationFor(
  parameters: URLSearchParams,
  selection: AddDeviceSelection,
) {
  if (selection.platform === 'linux') return 'linux'
  switch (selection.method) {
    case 'automated':
      return 'bought'
    case 'portal':
    case 'account-driven':
    case 'agent':
      return 'in-use'
    case 'profile':
      return 'manual'
    default:
      return enrolmentSituations.find(
        (situation) => situation.id === parameters.get('situation'),
      )?.id
  }
}

export function situationHref(situation: EnrolmentSituation) {
  return situation === 'linux'
    ? addDeviceHref({ platform: 'linux', method: 'agent' })
    : `${addDeviceHref({})}?situation=${situation}`
}

export function situationPlatformHref(
  situation: EnrolmentSituation,
  platform: AddDevicePlatform,
  current: AddDeviceSelection,
) {
  if (current.platform === platform) return addDeviceHref(current)
  if (situation === 'bought')
    return addDeviceHref({ platform, method: 'automated' })
  if (situation === 'in-use')
    return addDeviceHref({
      platform,
      method: platform === 'mac' ? 'portal' : 'account-driven',
    })
  return addDeviceHref({ platform, method: 'profile' })
}
