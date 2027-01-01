import {
  ConsoleAPIError,
  payloadRefusalText,
} from '../../lib/console-api-error'
import { deviceCountText } from '../../lib/device-count-text'
import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import type { Library, LibraryItem } from './builder-client'
import { displayName, shortType } from './library-presentation'

// Error frames (frozen frame BuilderErrors). Copy is the mock's; bracketed
// parts are filled from server data. The server's status and parameter decide
// the frame; nothing here guesses a field the server did not name.

const editBlockMessages = {
  'group-managed':
    'This configuration is published through a group. Edit its workload from the group assignment.',
  'unsupported-editor':
    'The builder does not support editing this configuration.',
  'protected-values':
    'This configuration contains a protected value. It cannot be opened in this editor.',
} as const

type EditBlockReason = keyof typeof editBlockMessages

export type SaveFailure =
  | {
      readonly kind: 'field'
      readonly parameter: string
      readonly message: string
    }
  | {
      readonly kind: 'refused'
      readonly message: string
    }
  | {
      readonly kind: 'capability'
      readonly pppc: boolean
    }
  | {
      readonly kind: 'identifier-taken'
      readonly message: string
    }
  | {
      readonly kind: 'asset-too-large'
      readonly message: string
    }
  | {
      readonly kind: 'host-unavailable'
    }
  | {
      readonly kind: 'failed'
    }
  | {
      // A 409 the server did not classify further: its body carries only
      // error "invalid-state" and a fixed cause, so the console shows that
      // cause and claims no reason the server did not give.
      readonly kind: 'conflict'
      readonly cause: string | null
    }
  | {
      // A 409 whose cause names a stored display name that must be renamed or
      // cleared before any revision can be saved.
      readonly kind: 'name-needs-repair'
    }
  | {
      readonly kind: 'deadline'
      readonly code: string
    }
  | {
      readonly kind: 'fresh-owner'
    }
  | {
      readonly kind: 'not-editable'
      readonly reason?: EditBlockReason
    }
  | {
      // An unassign the server refused part way: what was withdrawn, what is
      // still assigned, and only the cause the server gave.
      readonly kind: 'withdraw-failed'
      readonly withdrawn: number
      readonly remaining: number
      readonly cause: string | null
      readonly code: string | undefined
    }
  | {
      readonly kind: 'partial'
      readonly revisionId: string
      readonly assigned: number
      readonly code: string | undefined
    }
  | {
      // An assignment run of an unchanged revision that stopped part way: the
      // devices assigned before the refusal stay assigned.
      readonly kind: 'assign-partial'
      readonly assigned: number
      readonly failed: number
      readonly code: string | undefined
    }

// The server's cause token for a save blocked by a stored display name that the
// name rule now refuses.
export const nameNeedsRepairCause = 'display-name-needs-repair'
export const nameNeedsRepairMessage =
  'The name of this configuration has characters that are no longer allowed. Rename or clear the name first. Nothing was saved.'

export const refusedSummary = 'The server refused the save; nothing was saved.'

const bytesPerMebibyte = 1024 * 1024

export function mebibytes(bytes: number): string {
  return `${(bytes / bytesPerMebibyte).toFixed(1)} MiB`
}

// A limit in whole mebibytes, as the limits file sets it.
export function limitMebibytes(bytes: number): number {
  return bytes / bytesPerMebibyte
}

export function assetTooLarge(
  fileName: string,
  bytes: number,
  limitBytes: number = adminLimits.declarationAssetBytes,
): SaveFailure {
  return {
    kind: 'asset-too-large',
    message: `${fileName} is ${mebibytes(bytes)}. A file of this type can be at most ${limitMebibytes(limitBytes)} MiB. Nothing was saved.`,
  }
}

// Why replacing an asset file failed, from the status alone: the server never
// echoes the file or a credential in a refusal.
export function replaceFileFailure(error: unknown): string {
  if (!(error instanceof ConsoleAPIError) || error.cause.kind !== 'http-status')
    return 'The file could not be replaced. Nothing was changed. Try again.'
  switch (error.cause.status) {
    case 400:
      return 'The server refused this file for the asset. Check its content type and size. Nothing was changed.'
    case 401:
    case 403:
      return 'You cannot replace asset files in this session. Nothing was changed.'
    case 409:
      return 'This asset changed or was removed since the page loaded. Reload and try again. Nothing was changed.'
    case 413:
      return 'The file is larger than this asset type allows. Nothing was changed.'
    default:
      return 'The file could not be replaced. Nothing was changed. Try again.'
  }
}

export function identifierTaken(
  identifier: string,
  library: readonly LibraryItem[],
): string {
  const owner = library.find((item) => item.identifier === identifier)
  if (owner === undefined)
    return 'Identifiers are never reused across types. Choose another.'
  const kind =
    owner.kind === 'profile'
      ? 'profile'
      : `${shortType(owner.type ?? owner.class)} declaration`
  return `Already used by ${displayName(owner)}, a ${kind}. Identifiers are never reused across types. Choose another.`
}

export function saveFailure(
  error: unknown,
  context: {
    readonly family: 'declaration' | 'profile'
    readonly pppc: boolean
    readonly identifier: string
    readonly library: readonly LibraryItem[]
    readonly asset?: { readonly name: string; readonly bytes: number }
  },
): SaveFailure {
  if (!(error instanceof ConsoleAPIError)) return { kind: 'failed' }
  const cause = error.cause
  if (cause.kind !== 'http-status') return { kind: 'failed' }
  switch (cause.status) {
    case 400: {
      const message =
        payloadRefusalText({
          cause: cause.detail,
          parameter: cause.parameterText,
          declarationIdentifier: cause.declarationIdentifier,
        }) ?? refusedSummary
      if (cause.parameter !== null && cause.parameter !== 'payloadType')
        return { kind: 'field', parameter: cause.parameter, message }
      return { kind: 'refused', message }
    }
    case 401:
    case 403:
      return { kind: 'capability', pppc: context.pppc }
    case 409:
      // Classified by the server's error code, never by message text.
      if (cause.code === 'update-deadline-acknowledgement-required')
        return { kind: 'deadline', code: cause.code }
      if (cause.detail === nameNeedsRepairCause)
        return { kind: 'name-needs-repair' }
      return { kind: 'conflict', cause: cause.detail }
    case 413:
      return context.asset === undefined
        ? { kind: 'refused', message: refusedSummary }
        : assetTooLarge(context.asset.name, context.asset.bytes)
    case 503:
      return context.family === 'profile'
        ? { kind: 'host-unavailable' }
        : { kind: 'failed' }
    default:
      return { kind: 'failed' }
  }
}

export function withdrawFailure(
  error: unknown,
  withdrawn: number,
  remaining: number,
): SaveFailure {
  const http =
    error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
      ? error.cause
      : null
  return {
    kind: 'withdraw-failed',
    withdrawn,
    remaining,
    cause: http?.detail ?? null,
    code: http === null ? undefined : (http.code ?? String(http.status)),
  }
}

export function withdrawNote(unticked: number): string {
  return `Publishing withdraws this configuration from ${unticked} unticked ${unticked === 1 ? 'device' : 'devices'}.`
}

export const capabilityMessage =
  "You can't save MDM configuration. It needs the operations.create capability and a recent sign-in. Your edits are kept on this page."
export const pppcCapabilityMessage =
  'Privacy preferences changes need a recent sign-in confirmed with your identity provider. An API token does not count. Your edits are kept on this page.'
export const hostUnavailableMessage =
  'The profile host could not confirm this request. Retry the save to check the outcome.'
export const failedMessage = 'Nothing was saved.'
// After some devices were assigned, "Nothing was saved" would be false.
export function assignPartialMessage(assigned: number, failed: number): string {
  return `Saved for ${deviceCountText(assigned)}; ${failed} failed.`
}
export const conflictFallback = 'The request conflicts with current state.'
export const freshOwnerEditMessage =
  'Editing this configuration needs a recent sign-in confirmed with your identity provider. An API token does not count.'
export const notEditableMessage =
  'This configuration cannot be opened in the builder.'

export function editBlockMessage(reason: EditBlockReason | undefined): string {
  return reason === undefined ? notEditableMessage : editBlockMessages[reason]
}
export const devicesFailedMessage =
  'The device list could not be loaded. Nothing was changed.'
export const groupsFailedMessage =
  'The group list could not be loaded. Nothing was changed.'
export const targetsUnknownMessage =
  "This configuration's current targets could not be read in full, so they can't be changed here."
export const loadFailedMessage =
  'The configuration could not be loaded. Nothing was changed.'

// The edit read is a read: its failures never say anything about saving.
export function editReadFailure(error: unknown): SaveFailure | 'not-found' {
  if (!(error instanceof ConsoleAPIError) || error.cause.kind !== 'http-status')
    return { kind: 'failed' }
  switch (error.cause.status) {
    case 401:
    case 403:
      return { kind: 'fresh-owner' }
    case 404: {
      const reason = error.cause.reason
      return reason !== undefined && Object.hasOwn(editBlockMessages, reason)
        ? { kind: 'not-editable', reason: reason as EditBlockReason }
        : 'not-found'
    }
    case 409:
      return { kind: 'not-editable' }
    default:
      return { kind: 'failed' }
  }
}

export function editMissingFailure(
  library: Library,
  id: string,
): SaveFailure | 'not-found' {
  return library.items.some(
    (item) => item.kind === 'declaration' && item.id === id,
  )
    ? { kind: 'not-editable' }
    : 'not-found'
}

// A rename is its own request, apart from saving a revision; every failure
// says the name was not changed and none guesses a cause the server did not
// name.
export const renameRefusedMessage =
  "The server refused that name. The name was not changed. Names can't start or end with a space."
export const renameCapabilityMessage =
  "You can't rename MDM configuration. It needs the operations.create capability and a recent sign-in. The name was not changed."
export const renameConflictMessage =
  'The request conflicts with current state. The name was not changed.'
export const renameFailedMessage = 'The name was not changed.'

export function renameFailure(error: unknown): string {
  if (!(error instanceof ConsoleAPIError) || error.cause.kind !== 'http-status')
    return renameFailedMessage
  switch (error.cause.status) {
    case 400:
      return renameRefusedMessage
    case 401:
    case 403:
      return renameCapabilityMessage
    case 409:
      return renameConflictMessage
    default:
      return renameFailedMessage
  }
}

export function unsavedMessage(fields: number): string {
  return `You have unsaved changes to ${fields} ${fields === 1 ? 'field' : 'fields'}. Leaving discards them.`
}
