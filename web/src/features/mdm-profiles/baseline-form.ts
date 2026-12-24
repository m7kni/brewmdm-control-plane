import generated from './baseline-editor-descriptors.generated.json'
import type { PPPCSupport } from './mdm-profiles-api'

export type BaselineKind =
  'passcode' | 'diskmanagement' | 'background_tasks' | 'extensible_sso'
export type BaselinePayload = Readonly<Record<string, unknown>>
export interface BaselineField {
  readonly path: string
  readonly wireKey: string
  readonly title: string
  readonly help: string
  readonly valueType: string
  readonly required: boolean
  readonly default?: string
  readonly minimum?: string
  readonly maximum?: string
  readonly range?: readonly string[]
  readonly support: readonly PPPCSupport[]
}
export interface BaselineDescriptor {
  readonly appleRevision: string
  readonly payloadType: string
  readonly fields: readonly BaselineField[]
  readonly support: readonly PPPCSupport[]
  readonly deprecatedProfile?: {
    readonly payloadType: string
    readonly support: readonly PPPCSupport[]
  }
}
export const baselineDescriptors: Readonly<
  Record<BaselineKind, BaselineDescriptor>
> = generated
export const baselineTitles: Readonly<Record<BaselineKind, string>> = {
  passcode: 'Passcode settings',
  diskmanagement: 'Disk management settings',
  background_tasks: 'Background tasks',
  extensible_sso: 'Platform SSO',
}
export function baselineChildren(descriptor: BaselineDescriptor, path = '') {
  const prefix = path ? `${path}.` : ''
  return descriptor.fields.filter(
    (field) =>
      field.path.startsWith(prefix) &&
      !field.path.slice(prefix.length).includes('.'),
  )
}
export function baselineObject(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

// Local shape checks aid authoring, not target qualification: the existing API
// validates OS, channel, enrollment and scope for every actual assignment.
export function baselineErrors(
  kind: BaselineKind,
  payload: BaselinePayload,
): string[] {
  const errors = baselineDescriptorErrors(baselineDescriptors[kind], payload)
  if (
    kind === 'background_tasks' &&
    payload.ExecutableAssetReference === undefined &&
    payload.LaunchdConfigurations === undefined
  )
    errors.push(
      'Specify an executable asset reference or at least one launchd configuration.',
    )
  if (kind === 'extensible_sso') {
    if (payload.Type === 'Credential' && !Array.isArray(payload.Hosts))
      errors.push('Hosts is required for Credential type.')
    if (payload.Type === 'Redirect' && !Array.isArray(payload.URLs))
      errors.push('URLs is required for Redirect type.')
  }
  return errors
}

// Only the schema-defined localized passcode descriptions have a language editor.
// Other wildcard dictionaries have no provider authoring contract here.
export function baselineFieldUnavailable(
  descriptor: BaselineDescriptor,
  field: BaselineField,
): boolean {
  return (
    !['dictionary', 'array', 'string', 'integer', 'boolean'].includes(
      field.valueType,
    ) ||
    (field.valueType === 'dictionary' &&
      field.path !== 'CustomRegex.Description' &&
      baselineChildren(descriptor, field.path).some(
        (child) => child.wireKey === 'ANY',
      ))
  )
}

export function baselineDescriptorErrors(
  descriptor: BaselineDescriptor,
  payload: BaselinePayload,
): string[] {
  const errors: string[] = []
  const check = (
    fields: readonly BaselineField[],
    value: Record<string, unknown>,
    label: string,
  ) => {
    const dynamic = fields.find((field) => field.wireKey === 'ANY')
    for (const key of Object.keys(value)) {
      if (!dynamic && !fields.some((field) => field.wireKey === key))
        errors.push(`${label}${key}: unknown field.`)
    }
    for (const field of fields) {
      const entries =
        field.wireKey === 'ANY'
          ? Object.entries(value)
          : ([[field.wireKey, value[field.wireKey]]] as const)
      for (const [key, input] of entries) {
        const name = `${label}${key}`
        if (input === undefined) {
          if (field.required) errors.push(`${name} is required.`)
          continue
        }
        if (field.valueType === 'dictionary') {
          if (
            input === null ||
            typeof input !== 'object' ||
            Array.isArray(input)
          )
            errors.push(`${name} must be a dictionary.`)
          else
            check(
              baselineChildren(descriptor, field.path),
              baselineObject(input),
              `${name}.`,
            )
        } else if (field.valueType === 'array') {
          if (!Array.isArray(input) || input.length === 0)
            errors.push(`${name} must contain at least one item.`)
          else {
            const item = baselineChildren(descriptor, field.path)[0]
            input.forEach((entry, index) => {
              if (!item)
                errors.push(`${name} has no supported item descriptor.`)
              else
                check(
                  [{ ...item, wireKey: 'item', required: true }],
                  { item: entry },
                  `${name} ${index + 1}.`,
                )
            })
          }
        } else if (field.valueType === 'integer') {
          if (
            !Number.isSafeInteger(input) ||
            (field.minimum !== undefined &&
              Number(input) < Number(field.minimum)) ||
            (field.maximum !== undefined &&
              Number(input) > Number(field.maximum))
          )
            errors.push(
              `${name} must be a whole number${field.minimum !== undefined ? ` at least ${field.minimum}` : ''}${field.maximum !== undefined ? ` at most ${field.maximum}` : ''}.`,
            )
          else if (field.range && !field.range.includes(String(input)))
            errors.push(`${name} must be one of ${field.range.join(', ')}.`)
        } else if (field.valueType === 'any') {
          // Opaque provider values remain untouched; the server owns validation.
          continue
        } else if (field.valueType === 'data') {
          if (typeof input !== 'string') errors.push(`${name} must be data.`)
        } else if (typeof input !== field.valueType)
          errors.push(`${name} must be ${field.valueType}.`)
        else if (typeof input === 'string' && !input.trim())
          errors.push(`${name} must not be empty.`)
        else if (field.range && !field.range.includes(String(input)))
          errors.push(`${name} must be one of ${field.range.join(', ')}.`)
      }
    }
  }
  check(baselineChildren(descriptor), baselineObject(payload), '')
  return errors
}
export function baselineUpdate(
  value: BaselinePayload,
  key: string,
  input: unknown,
): BaselinePayload {
  const next = { ...value }
  if (input === undefined) delete next[key]
  else
    Object.defineProperty(next, key, {
      value: input,
      enumerable: true,
      configurable: true,
      writable: true,
    })
  return next
}
