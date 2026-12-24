import generated from './profile-baseline-editor-descriptors.generated.json'
import {
  baselineDescriptorErrors,
  type BaselineDescriptor,
  type BaselinePayload,
} from './baseline-form'

export type ProfileBaselineKind =
  'firewall' | 'gatekeeper' | 'managed_login_items' | 'notifications'
export const profileBaselineKinds: readonly ProfileBaselineKind[] = [
  'firewall',
  'gatekeeper',
  'managed_login_items',
  'notifications',
]
export const profileBaselineTitles: Readonly<
  Record<ProfileBaselineKind, string>
> = {
  firewall: 'Firewall',
  gatekeeper: 'Gatekeeper',
  managed_login_items: 'Managed login items',
  notifications: 'Notifications',
}
export const profileBaselineDescriptors: Readonly<
  Record<ProfileBaselineKind, BaselineDescriptor>
> = generated

// This console authors Mac profiles. Keep all authoritative metadata in the
// generated descriptor; only hide fields Apple explicitly marks unavailable on
// macOS. Version, enrollment, channel and scope qualification stays server-owned.
export function profileBaselineDescriptor(
  kind: ProfileBaselineKind,
): BaselineDescriptor {
  const descriptor = profileBaselineDescriptors[kind]
  return {
    ...descriptor,
    fields: descriptor.fields.filter((field) =>
      field.support.some(
        (rule) => rule.OS === 'macOS' && rule.Introduced !== 'n/a',
      ),
    ),
  }
}
export function profileBaselineErrors(
  kind: ProfileBaselineKind,
  payload: BaselinePayload,
): string[] {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload))
    return ['Profile payload must be a dictionary.']
  return baselineDescriptorErrors(profileBaselineDescriptor(kind), payload)
}
export interface ProfileBaselineIdentity {
  readonly identifier: string
  readonly displayName: string
  readonly profileUuid: string
  readonly payloadUuid: string
}

function xmlText(value: string): string {
  // XML 1.0 cannot represent these controls or lone surrogate code points.
  if (
    Array.from(value).some((character) => {
      const point = character.codePointAt(0)!
      return (
        (point < 0x20 && ![0x09, 0x0a, 0x0d].includes(point)) ||
        (point >= 0xd800 && point <= 0xdfff) ||
        point === 0xfffe ||
        point === 0xffff
      )
    })
  )
    throw new Error('Profile text contains unsupported XML characters.')
  return value
    .replace(/&/gu, '&amp;')
    .replace(/</gu, '&lt;')
    .replace(/>/gu, '&gt;')
    .replace(/"/gu, '&quot;')
    .replace(/'/gu, '&apos;')
    .replaceAll(String.fromCharCode(13), '&#13;')
}
function plistValue(value: unknown): string {
  if (typeof value === 'boolean') return value ? '<true/>' : '<false/>'
  if (typeof value === 'number' && Number.isSafeInteger(value))
    return `<integer>${value}</integer>`
  if (typeof value === 'string') return `<string>${xmlText(value)}</string>`
  if (Array.isArray(value))
    return `<array>${value.map(plistValue).join('')}</array>`
  if (value !== null && typeof value === 'object')
    return `<dict>${Object.entries(value)
      .map(([key, entry]) => `<key>${xmlText(key)}</key>${plistValue(entry)}`)
      .join('')}</dict>`
  throw new Error('Unsupported profile value.')
}

// Safari controls reuse unsigned-profile custody; no new editor source or
// delivery authority is introduced. Per-key target validation remains server-owned.
export function safariRestrictionsBytes(
  payload: Record<string, unknown>,
  identity: ProfileBaselineIdentity,
  scope: 'System' | 'User',
): Uint8Array {
  const document = {
    PayloadType: 'Configuration',
    PayloadVersion: 1,
    PayloadScope: scope,
    PayloadIdentifier: identity.identifier,
    PayloadUUID: identity.profileUuid,
    PayloadDisplayName: identity.displayName,
    PayloadContent: [
      {
        ...payload,
        PayloadType: 'com.apple.applicationaccess',
        PayloadVersion: 1,
        PayloadIdentifier: `${identity.identifier}.payload`,
        PayloadUUID: identity.payloadUuid,
      },
    ],
  }
  return new TextEncoder().encode(
    `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">${plistValue(document)}</plist>`,
  )
}

// Serialize only validated fields; envelope keys are never caller-controlled
// payload data. Stable identity is retained for retries, revisions and reuse on
// another enrollment through the existing upload/assignment API.
export function profileBaselineBytes(
  kind: ProfileBaselineKind,
  payload: BaselinePayload,
  identity: ProfileBaselineIdentity,
): Uint8Array {
  if (
    profileBaselineErrors(kind, payload).length > 0 ||
    !identity.identifier.trim() ||
    !identity.displayName.trim()
  )
    throw new Error('Profile validation failed.')
  const document = {
    PayloadType: 'Configuration',
    PayloadVersion: 1,
    PayloadScope: 'System',
    PayloadIdentifier: identity.identifier,
    PayloadUUID: identity.profileUuid,
    PayloadDisplayName: identity.displayName,
    PayloadContent: [
      {
        ...payload,
        PayloadType: profileBaselineDescriptors[kind].payloadType,
        PayloadVersion: 1,
        PayloadIdentifier: `${identity.identifier}.payload`,
        PayloadUUID: identity.payloadUuid,
      },
    ],
  }
  return new TextEncoder().encode(
    `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">${plistValue(document)}</plist>`,
  )
}
