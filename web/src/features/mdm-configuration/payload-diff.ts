import {
  managementPropertiesView,
  managementPropertySource,
} from './management-property-json'
import {
  diffValueIsMasked,
  inlineMember,
  maskedMember,
  maskedValue,
  maskInlineDeclarations,
  maskSecrets,
} from './schema-facts'

// Local key-path difference between the loaded and the edited payload (edit
// mode, unsaved-changes count). The values are shown masked with the same
// rule as the preview: a change whose path crosses a masked member (by name,
// or by payload type plus key for certificate and key data) on either side
// never appears. If either shown value holds masked members, both values
// are withheld: retyping or resizing a list must not reveal the other side.

export interface PayloadChange {
  readonly path: string
  readonly keys: readonly string[]
  readonly before: unknown
  readonly after: unknown
  readonly masked: boolean
  // The value is an inline declarations member: its base64 items are decoded
  // and masked item by item, not shown as blobs.
  readonly inline: boolean
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

// payloadType is the selected builder type, the type of the top-level
// payload; a nested object answers only to its own PayloadType.
export function payloadChanges(
  before: unknown,
  after: unknown,
  payloadType?: string,
): PayloadChange[] {
  return collect(before, after, [], payloadType, false, false)
}

// Exact drafts compare the source, but display only the parsed, masked view.
// A lexical-only edit still needs to reach the server: it might be a duplicate
// member or invalid escape that the browser's JSON parser would normalise.
export function managementPropertyChanges(
  before: Record<string, unknown>,
  after: Record<string, unknown>,
  payloadType: string,
): PayloadChange[] {
  const left = managementPropertiesView(before)
  const right = managementPropertiesView(after)
  const keys = [
    ...new Set([...Object.keys(left), ...Object.keys(right)]),
  ].sort()
  return keys.flatMap((key) => {
    if (
      managementPropertySource(before[key]) ===
      managementPropertySource(after[key])
    )
      return []
    return collect(
      Object.hasOwn(left, key) ? left[key] : undefined,
      Object.hasOwn(right, key) ? right[key] : undefined,
      [key],
      undefined,
      maskedMember(left, key, payloadType) ||
        maskedMember(right, key, payloadType),
      inlineMember(left, key, payloadType) ||
        inlineMember(right, key, payloadType),
      true,
    )
  })
}

function collect(
  before: unknown,
  after: unknown,
  path: readonly string[],
  payloadType: string | undefined,
  crossed: boolean,
  inline: boolean,
  changedSource = false,
): PayloadChange[] {
  // An inline declarations member is a leaf: changeText decodes and masks it
  // item by item, or masks it whole when it is not an array.
  if (!changedSource && !inline && isObject(before) && isObject(after)) {
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])]
    keys.sort()
    return keys.flatMap((key) =>
      collect(
        before[key],
        after[key],
        [...path, key],
        undefined,
        crossed ||
          maskedMember(before, key, payloadType) ||
          maskedMember(after, key, payloadType),
        inlineMember(before, key, payloadType) ||
          inlineMember(after, key, payloadType),
      ),
    )
  }
  if (!changedSource && JSON.stringify(before) === JSON.stringify(after))
    return []
  return [
    {
      path: path.join('.'),
      keys: path,
      before,
      after,
      masked:
        crossed ||
        diffValueIsMasked(before, inline) ||
        diffValueIsMasked(after, inline),
      inline,
    },
  ]
}

export function valueText(value: unknown): string {
  if (value === undefined) return 'not set'
  return typeof value === 'string' ? value : JSON.stringify(value)
}

// The text a change shows for one side. An unset side stays "not set" (it
// reveals presence only); a set value under a masked member is masked, and a
// container holding a masked member is withheld on both sides.
export function changeText(change: PayloadChange, side: 'before' | 'after') {
  const value = change[side]
  if (value === undefined) return valueText(value)
  if (change.masked) return valueText(maskedValue)
  return valueText(
    change.inline ? maskInlineDeclarations(value) : maskSecrets(value),
  )
}
