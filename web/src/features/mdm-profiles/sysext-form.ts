export const systemExtensionsPayloadType = 'com.apple.system-extension-policy'

export interface SystemExtensionsEditorField {
  readonly path: string
  readonly wireKey: string
  readonly title: string
  readonly help: string
  readonly valueType: string
  readonly required: boolean
  readonly default?: string
  readonly range?: readonly string[]
  readonly arrayItem?: string
  readonly support: readonly unknown[]
  readonly available: boolean
  readonly reason?: string
}
export interface SystemExtensionsEditorSchema {
  readonly appleRevision: string
  readonly payloadType: string
  readonly target?: {
    readonly OS: string
    readonly OSVersion: string
    readonly Channel: string
    readonly Enrollment: string
    readonly Scope: string
  }
  readonly fields: readonly SystemExtensionsEditorField[]
}
export type SystemExtensionsPayload = Readonly<
  Record<
    string,
    boolean | readonly string[] | Readonly<Record<string, readonly string[]>>
  >
>
export interface SystemExtensionsTeamRow {
  readonly team: string
  readonly values: string
}
export type SystemExtensionsFormValue =
  boolean | string | readonly SystemExtensionsTeamRow[] | undefined
export type SystemExtensionsForm = Readonly<
  Record<string, SystemExtensionsFormValue>
>

export function sysextFields(schema: SystemExtensionsEditorSchema) {
  return schema.payloadType === systemExtensionsPayloadType
    ? schema.fields.filter((field) => !field.path.includes('.'))
    : []
}
export function sysextItemField(
  schema: SystemExtensionsEditorSchema,
  field: SystemExtensionsEditorField,
) {
  return schema.fields.find(
    (item) =>
      item.path.startsWith(`${field.path}.`) && item.valueType === 'string',
  )
}
export function sysextDefaults(
  schema: SystemExtensionsEditorSchema,
): SystemExtensionsForm {
  return Object.fromEntries(
    sysextFields(schema)
      .filter(
        (field) =>
          field.available &&
          field.valueType === 'boolean' &&
          field.default !== undefined,
      )
      .map((field) => [field.wireKey, field.default === 'true']),
  )
}
export function sysextFromPayload(
  schema: SystemExtensionsEditorSchema,
  payload: SystemExtensionsPayload,
): SystemExtensionsForm {
  return Object.fromEntries(
    sysextFields(schema)
      .filter((field) => Object.hasOwn(payload, field.wireKey))
      .map((field) => {
        const value = payload[field.wireKey]
        if (typeof value === 'boolean') return [field.wireKey, value]
        if (Array.isArray(value)) return [field.wireKey, value.join('\n')]
        return [
          field.wireKey,
          Object.entries(
            value as Readonly<Record<string, readonly string[]>>,
          ).map(([team, values]) => ({ team, values: values.join('\n') })),
        ]
      }),
  )
}
const lines = (value: string) =>
  value
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)

// Browser feedback is advisory. Retain every saved field; never silently erase
// unknown/unavailable fields while the pinned descriptor or target changes.
export function sysextMap(
  schema: SystemExtensionsEditorSchema,
  form: SystemExtensionsForm,
  retained: SystemExtensionsPayload = {},
): { payload: SystemExtensionsPayload; errors: readonly string[] } {
  const payload: Record<
    string,
    boolean | readonly string[] | Readonly<Record<string, readonly string[]>>
  > = { ...retained }
  const errors: string[] = []
  const fields = sysextFields(schema)
  if (schema.payloadType !== systemExtensionsPayloadType)
    errors.push('The server did not return the system-extensions descriptor.')
  for (const field of fields) {
    const value = form[field.wireKey]
    if (value === undefined) {
      delete payload[field.wireKey]
      if (field.required) errors.push(`${field.title} is required.`)
      continue
    }
    if (!field.available)
      errors.push(
        `${field.title}: ${field.reason ?? 'Unavailable for this target.'}`,
      )
    const item = sysextItemField(schema, field)
    const check = (entries: readonly string[]) => {
      if (item?.range && entries.some((entry) => !item.range?.includes(entry)))
        errors.push(
          `${field.title}: choose values from ${item.range.join(', ')}.`,
        )
    }
    if (field.valueType === 'boolean' && typeof value === 'boolean')
      payload[field.wireKey] = value
    else if (field.valueType === 'array' && typeof value === 'string') {
      const entries = lines(value)
      check(entries)
      payload[field.wireKey] = entries
    } else if (field.valueType === 'dictionary' && Array.isArray(value)) {
      const dictionary = new Map<string, readonly string[]>()
      for (const row of value) {
        const team = row.team.trim()
        if (!team || dictionary.has(team))
          errors.push(
            `${field.title}: each team identifier must be present and unique.`,
          )
        const entries = lines(row.values)
        check(entries)
        dictionary.set(team, entries)
      }
      payload[field.wireKey] = Object.fromEntries(dictionary)
    } else errors.push(`${field.title}: unsupported form value.`)
  }
  for (const key of Object.keys(payload))
    if (!fields.some((field) => field.wireKey === key))
      errors.push(`${key}: retained field is not in the current descriptor.`)
  return { payload, errors }
}
