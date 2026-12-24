import {
  type ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'

export const profileRejectionMessages = {
  'profile-uuid-reused':
    'Rejected: this PayloadUUID was already used with different profile bytes on this device. Export the changed profile with a fresh PayloadUUID.',
  'profile-invalid-for-target':
    'Rejected: this profile did not pass validation for this device. Check that its payloads are supported by the device OS and enrolment type.',
  'interactive-profile-overlap':
    'Rejected: this profile may overlap an interactive offer on this device. Withdraw the offer and wait for the device to confirm it is absent.',
} as const

export type ProfileRejectionReason = keyof typeof profileRejectionMessages

export function isProfileRejectionReason(
  value: unknown,
): value is ProfileRejectionReason {
  return (
    typeof value === 'string' && Object.hasOwn(profileRejectionMessages, value)
  )
}

// The profile and editor save routes refuse a key the target cannot take with a
// 400 whose cause is one of three closed reasons, naming the key (`parameter`),
// the payload type that carries it and, for a removed key, its replacement.
// These are rendered here so a refusal reads as a sentence, not as its code.

type KeyRefusalCause =
  'unavailable-on-platform' | 'removed-at-os' | 'unknown-key'

const keyRefusalCauses: readonly string[] = [
  'unavailable-on-platform',
  'removed-at-os',
  'unknown-key',
]

// A key path longer than this keeps its first headCharacters and the rest of
// its tail around an ellipsis: the payload-side root says where the key lives
// and the leaf says which key it is, and the middle segments are the part a
// reader can do without.
export const keyDisplayLimit = 128
const headCharacters = 40

export function shortenKeyPath(key: string): string {
  if (key.length <= keyDisplayLimit) return key
  const tail = keyDisplayLimit - headCharacters - 1
  return `${key.slice(0, headCharacters)}…${key.slice(key.length - tail)}`
}

function isKeyRefusalCause(value: string | null): value is KeyRefusalCause {
  return value !== null && keyRefusalCauses.includes(value)
}

// A key the client could not read (a name outside the bounded character set)
// is still a key refusal, never a whole-payload one: the server names a whole
// payload by its own payload type, which always reads.
function subject(key: string | null, payloadType: string | null): string {
  if (key === null) {
    return payloadType === null
      ? 'A key in this profile'
      : `A key in ${payloadType}`
  }
  if (key === payloadType) return `The ${payloadType} payload`
  const named = shortenKeyPath(key)
  return payloadType === null
    ? `The key ${named}`
    : `The key ${named} in ${payloadType}`
}

// The sentence for a raw-key refusal, or null when the error is anything else.
export function profileKeyRefusalMessage(
  error: ConsoleAPIError,
): string | null {
  const cause = error.cause
  if (
    cause.kind !== 'http-status' ||
    cause.status !== 400 ||
    cause.code !== 'invalid-request' ||
    !isKeyRefusalCause(cause.detail)
  ) {
    return null
  }
  const what = subject(cause.parameterText, cause.payloadType)
  switch (cause.detail) {
    case 'unavailable-on-platform':
      return `${what} isn't available on this device's platform. Remove it and try again.`
    case 'removed-at-os':
      return cause.replacement === null
        ? `${what} was removed in this device's OS version. Remove it and try again.`
        : `${what} was removed in this device's OS version. Use ${cause.replacement} instead.`
    case 'unknown-key':
      return `${what} isn't defined in Apple's schema. Remove it and try again.`
  }
}

// An upload may carry PayloadEnabled only as true.
export function payloadEnabledRefusalMessage(
  error: ConsoleAPIError,
): string | null {
  const cause = error.cause
  return cause.kind === 'http-status' &&
    cause.status === 400 &&
    cause.code === 'invalid-request' &&
    cause.detail === 'payload-enabled-not-true'
    ? `PayloadEnabled in ${cause.payloadType ?? 'this profile'} isn't true. Apple documents no such key, so the device could still apply these settings. Remove the key, or remove the settings you don't want to send.`
    : null
}

// The patcher's domains are written only by their own settings page.
export function patcherDomainRefusalMessage(
  error: ConsoleAPIError,
): string | null {
  const cause = error.cause
  return cause.kind === 'http-status' &&
    cause.status === 400 &&
    cause.code === 'invalid-request' &&
    cause.detail === 'reserved-patcher-domain'
    ? "A profile or custom preference can't carry patcher settings. Use the App Auto-Patch settings in Settings, Third-Party-Patcher instead."
    : null
}

// The custom preference route refuses a domain Apple already types.
export function appleDomainRefusalMessage(
  error: ConsoleAPIError,
): string | null {
  const cause = error.cause
  return cause.kind === 'http-status' &&
    cause.status === 400 &&
    cause.code === 'invalid-request' &&
    cause.detail === 'apple-domain'
    ? 'That domain belongs to Apple. Use the matching Apple policy editor or a domain outside com.apple. instead.'
    : null
}

export function profileUUIDRefusalMessage(
  error: ConsoleAPIError,
): string | null {
  const cause = error.cause
  return cause.kind === 'http-status' &&
    cause.status === 409 &&
    cause.code === 'invalid-state' &&
    cause.detail === 'profile-uuid-reused'
    ? 'This PayloadUUID was already used with different bytes on a target. Export the changed profile with a fresh PayloadUUID and try again.'
    : null
}

export function profileAPIErrorMessage(error: ConsoleAPIError): string {
  return (
    profileUUIDRefusalMessage(error) ??
    profileKeyRefusalMessage(error) ??
    payloadEnabledRefusalMessage(error) ??
    patcherDomainRefusalMessage(error) ??
    appleDomainRefusalMessage(error) ??
    consoleAPIErrorMessage(error)
  )
}
