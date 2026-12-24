import { OwnerApiError } from '../../admin-api'
import type { RuntimeSetting } from '../runtime-settings/runtime-settings-api'
import type {
  AgentDeliveryReceipt,
  PackageDeliveryRequest,
} from './package-delivery-api'

// Fresh-Mac sequence pin parsing and request construction (#3418). The server
// still verifies every delivery against its persisted Settings; this shapes
// the console's review and error words around the same closed contract.

export const homebrewInstallerPinKey = 'mdm.homebrewInstaller.pin'
export const freshMacPreparationPackageKey = 'mdm.freshMac.preparationPackage'
export const freshMacAgentPackageKey = 'mdm.freshMac.agentPackage'
export const freshMacReleaseChannelKey = 'mdm.freshMac.releaseChannel'

export const homebrewBundleIdentifier = 'sh.brew.homebrew'
export const preparationBundleSuffix = '.homebrew-preparation'

export type FreshMacStep = 'preparation' | 'homebrew' | 'agent'

export interface HomebrewPin {
  readonly version: string
  readonly sha256: string
  readonly size: number
  readonly url: string
}

export interface FreshMacPackagePin {
  readonly bundleIdentifier: string
  readonly expectedVersion: string
  readonly sha256: string
  readonly size: number
  readonly packageUrl: string
}

export interface ApprovedFreshMacPins {
  readonly channel: 'latest' | 'latest -1' | 'latest -2' | null
  readonly preparation: FreshMacPackagePin | null
  readonly homebrew: HomebrewPin | null
  readonly agent: FreshMacPackagePin | null
}

export interface PackageDeliveryFormValues {
  readonly packageUrl: string
  readonly sha256: string
  readonly size: string
  readonly chunkSize: string
  readonly chunkSHA256s: string
  readonly bundleIdentifier: string
  readonly expectedVersion: string
}

export const emptyPackageDeliveryForm: PackageDeliveryFormValues = {
  packageUrl: '',
  sha256: '',
  size: '',
  chunkSize: '',
  chunkSHA256s: '',
  bundleIdentifier: '',
  expectedVersion: '',
}

const maxChunkSizeBytes = 2_147_483_647
const maxUrlBytes = 2048
const maxFieldBytes = 255
const zeroDigest = '0'.repeat(64)
const bundlePattern = /^[A-Za-z0-9][A-Za-z0-9.-]*$/
const sha256Pattern = /^[0-9a-f]{64}$/
const sizePattern = /^[1-9][0-9]{0,10}$/
const visibleAsciiPattern = /^[!-~]+$/
const homebrewPinPattern =
  /^([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}) ([0-9a-f]{64}) ([1-9][0-9]{0,10})$/

export function sequenceStepOf(bundleIdentifier: string): FreshMacStep {
  if (bundleIdentifier === homebrewBundleIdentifier) return 'homebrew'
  if (
    bundleIdentifier.length > preparationBundleSuffix.length &&
    bundleIdentifier.endsWith(preparationBundleSuffix)
  )
    return 'preparation'
  return 'agent'
}

export function homebrewInstallerUrl(version: string): string {
  return `https://github.com/Homebrew/brew/releases/download/${version}/Homebrew.pkg`
}

export function parseHomebrewInstallerPin(value: string): HomebrewPin | null {
  const match = homebrewPinPattern.exec(value)
  if (match === null) return null
  const [, version, sha256, sizeText] = match
  if (version === undefined || sha256 === undefined || sizeText === undefined)
    return null
  if (sha256 === zeroDigest) return null
  const size = Number(sizeText)
  if (!Number.isSafeInteger(size) || size < 1 || size > maxChunkSizeBytes)
    return null
  return {
    version,
    sha256,
    size,
    url: homebrewInstallerUrl(version),
  }
}

export function parseFreshMacPackagePin(
  value: string,
  preparation: boolean,
): FreshMacPackagePin | null {
  if (value === '' || value.length > 2640) return null
  const parts = value.split(' ')
  if (parts.length !== 5) return null
  const [bundleIdentifier, expectedVersion, sha256, sizeText, packageUrl] =
    parts
  if (
    bundleIdentifier === undefined ||
    expectedVersion === undefined ||
    sha256 === undefined ||
    sizeText === undefined ||
    packageUrl === undefined
  )
    return null
  if (
    bundleIdentifier.length === 0 ||
    bundleIdentifier.length > maxFieldBytes ||
    !bundlePattern.test(bundleIdentifier)
  )
    return null
  const isPrep =
    bundleIdentifier.length > preparationBundleSuffix.length &&
    bundleIdentifier.endsWith(preparationBundleSuffix)
  if (preparation && !isPrep) return null
  if (!preparation && (bundleIdentifier === homebrewBundleIdentifier || isPrep))
    return null
  if (
    expectedVersion.length === 0 ||
    expectedVersion.length > maxFieldBytes ||
    !visibleAsciiPattern.test(expectedVersion)
  )
    return null
  if (!sha256Pattern.test(sha256) || sha256 === zeroDigest) return null
  if (!sizePattern.test(sizeText)) return null
  const size = Number(sizeText)
  if (!Number.isSafeInteger(size) || size < 1 || size > maxChunkSizeBytes)
    return null
  if (packageUrl.length === 0 || packageUrl.length > maxUrlBytes) return null
  let parsed: URL
  try {
    parsed = new URL(packageUrl)
  } catch {
    return null
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname === '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    parsed.pathname === '' ||
    parsed.toString() !== packageUrl ||
    packageUrl.includes('?') ||
    packageUrl.includes('#')
  )
    return null
  return {
    bundleIdentifier,
    expectedVersion,
    sha256,
    size,
    packageUrl,
  }
}

export function approvedFreshMacPins(
  settings: readonly RuntimeSetting[],
): ApprovedFreshMacPins {
  const textOf = (key: string): string => {
    const found = settings.find((setting) => setting.key === key)
    return typeof found?.value === 'string' ? found.value : ''
  }
  const channel = textOf(freshMacReleaseChannelKey)
  return {
    channel:
      channel === 'latest' || channel === 'latest -1' || channel === 'latest -2'
        ? channel
        : null,
    preparation: parseFreshMacPackagePin(
      textOf(freshMacPreparationPackageKey),
      true,
    ),
    homebrew: parseHomebrewInstallerPin(textOf(homebrewInstallerPinKey)),
    agent: parseFreshMacPackagePin(textOf(freshMacAgentPackageKey), false),
  }
}

export function homebrewDeliveryRequest(
  enrolmentId: string,
  pin: HomebrewPin,
): PackageDeliveryRequest {
  return {
    enrolmentId,
    packageUrl: pin.url,
    sha256: pin.sha256,
    size: pin.size,
    chunkSize: pin.size,
    chunkSHA256s: [pin.sha256],
    bundleIdentifier: homebrewBundleIdentifier,
    expectedVersion: pin.version,
  }
}

export function freshMacPackageDeliveryRequest(
  enrolmentId: string,
  pin: FreshMacPackagePin,
): PackageDeliveryRequest {
  return {
    enrolmentId,
    packageUrl: pin.packageUrl,
    sha256: pin.sha256,
    size: pin.size,
    chunkSize: pin.size,
    chunkSHA256s: [pin.sha256],
    bundleIdentifier: pin.bundleIdentifier,
    expectedVersion: pin.expectedVersion,
  }
}

export function buildPackageDeliveryRequest(
  enrolmentId: string,
  form: PackageDeliveryFormValues,
): PackageDeliveryRequest | string {
  let url: URL
  try {
    url = new URL(form.packageUrl.trim())
  } catch {
    return 'Enter the package URL as an HTTPS address.'
  }
  if (url.protocol !== 'https:') return 'The package URL must use HTTPS.'
  const sha256 = form.sha256.trim().toLowerCase()
  if (!sha256Pattern.test(sha256))
    return 'Enter the SHA-256 as 64 hexadecimal characters.'
  const size = Number(form.size.trim())
  if (!Number.isSafeInteger(size) || size < 1)
    return 'Enter the package size in bytes.'
  const chunkSHA256s = form.chunkSHA256s
    .split(/\s+/)
    .map((line) => line.trim().toLowerCase())
    .filter((line) => line !== '')
  const chunkSize =
    form.chunkSize.trim() === '' ? 0 : Number(form.chunkSize.trim())
  if (!Number.isSafeInteger(chunkSize) || chunkSize < 0)
    return 'Enter the chunk size in bytes, or leave it empty.'
  if ((chunkSize === 0) !== (chunkSHA256s.length === 0))
    return 'Give a chunk size and chunk hashes together, or neither.'
  if (!chunkSHA256s.every((line) => sha256Pattern.test(line)))
    return 'Enter each chunk hash as 64 hexadecimal characters, one per line.'
  const bundleIdentifier = form.bundleIdentifier.trim()
  const expectedVersion = form.expectedVersion.trim()
  if (bundleIdentifier === '' || bundleIdentifier.length > maxFieldBytes)
    return 'Enter the bundle identifier inventory will report.'
  if (expectedVersion === '' || expectedVersion.length > maxFieldBytes)
    return 'Enter the version inventory will report.'
  return {
    enrolmentId,
    packageUrl: url.toString(),
    sha256,
    size,
    chunkSize,
    chunkSHA256s,
    bundleIdentifier,
    expectedVersion,
  }
}

export function agentDeliveryReceiptNotice(
  receipt: AgentDeliveryReceipt,
): string {
  switch (receipt.state) {
    case 'held':
      return 'Delivery recorded and held. The server will publish it automatically once the Mac reports the step before it installed.'
    case 'declared':
      return 'Package declaration published for this Mac. Check Setup tasks and Agent package status once the Mac syncs.'
    case 'pending':
      return 'Delivery queued on the command route. Acknowledgement is not installation: inventory verification follows.'
  }
}

export function agentDeliveryRefusal(
  error: unknown,
  step: FreshMacStep,
): { readonly text: string; readonly retry: boolean } {
  const code = error instanceof OwnerApiError ? error.status : null
  const nothing = 'Nothing was sent.'
  switch (code) {
    case 400:
      return {
        text: `The server refused the package details or Mac eligibility (such as unknown supervision or a macOS version without package declarations). ${nothing}`,
        retry: false,
      }
    case 401:
      return {
        text: `Your session ended. Sign in again. ${nothing}`,
        retry: false,
      }
    case 403:
      return {
        text: `Not eligible: this needs the software.manage capability with a recent sign-in, and issued access rights on this Mac that allow installing an application and listing installed applications. ${nothing}`,
        retry: false,
      }
    case 404:
      return {
        text: `Not eligible: this enrolment is unknown, disabled, checked out, or has no issued access rights. ${nothing}`,
        retry: false,
      }
    case 409:
      return {
        text:
          step === 'homebrew'
            ? `Refused: Homebrew needs the exact approved release in Settings, declarative management enabled on a supervised Mac, and a preparation package requested in this enrolment (or this key was reused for another request). ${nothing}`
            : `Refused: declarative management is not enabled on this supervised Mac, this version is already declared without a confirmed failure to retry, or this key was reused for another request. ${nothing}`,
        retry: false,
      }
    case 503:
      return {
        text: 'Not ready yet: this Mac has not reported current-generation supervision or declarative package support yet. Wait for it to check in, then try again.',
        retry: true,
      }
    default:
      return {
        text: 'The outcome is unknown. Check Setup tasks and Agent package status; retrying sends the same request with the same key, which the server accepts at most once.',
        retry: true,
      }
  }
}
