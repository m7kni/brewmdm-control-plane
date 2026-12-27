import { downloadMDMSavedProfile } from '../mdm-profiles/mdm-profiles-api'
import { inlineMember, maskedMember, maskedValue } from './schema-facts'

function unavailable(): never {
  throw new Error('Profile settings unavailable')
}

function dictionary(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

// Only accept plist values that the JSON form can represent. Never turn an
// unsupported member into an omission or an empty set of settings.
function readValue(node: Element): unknown {
  const children = Array.from(node.children)
  if (node.tagName === 'array') return children.map(readValue)
  if (node.tagName === 'dict') {
    const result: Record<string, unknown> = Object.create(null)
    for (let i = 0; i < children.length; i += 2) {
      const key = children[i]
      const value = children[i + 1]
      if (
        key.tagName !== 'key' ||
        !key.textContent ||
        !value ||
        Object.hasOwn(result, key.textContent)
      )
        unavailable()
      result[key.textContent] = readValue(value)
    }
    return result
  }
  if (children.length) unavailable()
  const text = node.textContent ?? ''
  switch (node.tagName) {
    case 'true':
    case 'false':
      return node.tagName === 'true'
    case 'string':
    case 'date':
      return text
    case 'integer':
    case 'real': {
      const number = Number(text)
      if (
        !text.trim() ||
        !Number.isFinite(number) ||
        (node.tagName === 'integer' && !Number.isSafeInteger(number))
      )
        unavailable()
      return number
    }
    default:
      return unavailable()
  }
}

// The saved-file route already withholds credentials. Also refuse masked
// drafts and credential references rather than saving placeholders as values.
export function safeCopySettings(value: unknown, type: string): boolean {
  if (Array.isArray(value))
    return value.every((item) => safeCopySettings(item, type))
  if (dictionary(value))
    return Object.entries(value).every(
      ([key, item]) =>
        !maskedMember(value, key, type) &&
        !inlineMember(value, key, type) &&
        !/asset.*reference|^encryptedpayloadcontent$|^(?:private|redacted|sensitive)$/iu.test(
          key,
        ) &&
        safeCopySettings(item, type),
    )
  if (typeof value === 'string')
    return (
      value !== maskedValue &&
      !/^(?:\[redacted\]|<redacted>|redacted|\*{3,}|•{3,})$/iu.test(
        value.trim(),
      )
    )
  return (
    typeof value === 'boolean' ||
    (typeof value === 'number' && Number.isFinite(value))
  )
}

// Match the settings-form envelope and the fields the server regenerates
// when rendering a form revision. Do not flatten a custom profile.
const envelope = new Set([
  'PayloadContent',
  'PayloadDisplayName',
  'PayloadIdentifier',
  'PayloadScope',
  'PayloadType',
  'PayloadUUID',
  'PayloadVersion',
])
const metadata = new Set([
  'PayloadType',
  'PayloadVersion',
  'PayloadIdentifier',
  'PayloadUUID',
  'PayloadDisplayName',
  'PayloadEnabled',
  'PayloadDescription',
  'PayloadOrganization',
])

export async function loadProfileCopy(
  profileId: string,
  identifier: string,
  type: string,
  signal: AbortSignal,
) {
  const { bytes } = await downloadMDMSavedProfile(profileId, signal)
  const xml = new TextDecoder('utf-8', { fatal: true }).decode(
    await bytes.arrayBuffer(),
  )
  const root = new DOMParser().parseFromString(
    xml,
    'application/xml',
  ).documentElement
  if (root.tagName !== 'plist' || root.children.length !== 1) unavailable()
  const profile = readValue(root.children[0])
  if (
    !dictionary(profile) ||
    Object.keys(profile).some((key) => !envelope.has(key)) ||
    profile.PayloadType !== 'Configuration' ||
    profile.PayloadIdentifier !== identifier ||
    !Array.isArray(profile.PayloadContent) ||
    profile.PayloadContent.length !== 1
  )
    unavailable()
  const payload = profile.PayloadContent[0]
  const scope = profile.PayloadScope ?? 'System'
  if (
    !dictionary(payload) ||
    payload.PayloadType !== type ||
    (payload.PayloadEnabled !== undefined && payload.PayloadEnabled !== true) ||
    (scope !== 'User' && scope !== 'System') ||
    !safeCopySettings(payload, type)
  )
    unavailable()
  const settings = Object.fromEntries(
    Object.entries(payload).filter(([key]) => !metadata.has(key)),
  )
  return { scope, text: JSON.stringify(settings, null, 2) } as const
}
