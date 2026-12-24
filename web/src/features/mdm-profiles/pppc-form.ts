import type {
  PPPCEditorField,
  PPPCEditorSchema,
  PPPCEntry,
  PPPCPayload,
} from './mdm-profiles-api'

export function pppcServices(
  schema: PPPCEditorSchema,
): readonly PPPCEditorField[] {
  return schema.fields.filter(
    (field) =>
      field.path.split('.').length === 2 &&
      field.path.startsWith('Services.') &&
      field.valueType === 'array',
  )
}

export function pppcFields(
  schema: PPPCEditorSchema,
  service: string,
): readonly PPPCEditorField[] {
  const prefix = `Services.${service}.`
  const entry = schema.fields.find(
    (field) =>
      field.path.startsWith(prefix) &&
      field.path.split('.').length === 3 &&
      field.valueType === 'dictionary',
  )
  return entry
    ? schema.fields.filter(
        (field) =>
          field.path.startsWith(`${entry.path}.`) &&
          field.path.split('.').length === 4,
      )
    : []
}

export function pppcDefaults(
  schema: PPPCEditorSchema,
  service: string,
): PPPCEntry {
  return Object.fromEntries(
    pppcFields(schema, service)
      .filter((field) => field.available && field.default !== undefined)
      .map((field) => [
        field.wireKey,
        field.valueType === 'boolean'
          ? field.default === 'true'
          : (field.default ?? ''),
      ]),
  )
}

// Mirrors Apple's prose-only cross-field rules for feedback. The server still
// validates the exact profile bytes and current target before saving intent.
export function pppcErrors(
  schema: PPPCEditorSchema,
  payload: PPPCPayload,
): readonly string[] {
  const errors: string[] = []
  const services = pppcServices(schema)
  for (const [name, entries] of Object.entries(payload.Services)) {
    const service = services.find((field) => field.wireKey === name)
    if (!service?.available)
      errors.push(`${name}: ${service?.reason ?? 'Service is unavailable.'}`)
    const fields = pppcFields(schema, name)
    for (const [index, entry] of entries.entries()) {
      const prefix = `${name}, entry ${index + 1}: `
      for (const field of fields) {
        const value = entry[field.wireKey]
        if (
          field.required &&
          (value === undefined ||
            (typeof value === 'string' && value.trim() === ''))
        )
          errors.push(`${prefix}${field.title} is required.`)
        if (
          value !== undefined &&
          (!field.available ||
            (field.valueType === 'boolean'
              ? typeof value !== 'boolean'
              : typeof value !== 'string') ||
            (typeof value === 'string' &&
              field.range &&
              !field.range.includes(value)))
        )
          errors.push(`${prefix}${field.title} is not valid for this target.`)
      }
      if (
        Object.keys(entry).some(
          (key) => !fields.some((field) => field.wireKey === key),
        )
      )
        errors.push(
          `${prefix}An existing field is not in the current schema; it has been retained.`,
        )
      if (
        Object.hasOwn(entry, 'Allowed') ===
        Object.hasOwn(entry, 'Authorization')
      )
        errors.push(`${prefix}Choose exactly one of Allowed or Authorization.`)
      if (
        entry.Authorization === 'AllowStandardUserToSetSystemService' &&
        name !== 'ListenEvent' &&
        name !== 'ScreenCapture'
      )
        errors.push(
          `${prefix}Standard-user authorisation is not supported for this service.`,
        )
      if (
        service &&
        ["can't grant access", 'can only deny', "can't be given"].some((text) =>
          service.help.includes(text),
        ) &&
        (entry.Allowed === true || entry.Authorization === 'Allow')
      )
        errors.push(`${prefix}This service can only deny access.`)
      const receiver = [
        'AEReceiverIdentifier',
        'AEReceiverIdentifierType',
        'AEReceiverCodeRequirement',
      ]
      if (
        name === 'AppleEvents'
          ? receiver.some(
              (key) =>
                typeof entry[key] !== 'string' || !String(entry[key]).trim(),
            )
          : receiver.some((key) => Object.hasOwn(entry, key))
      )
        errors.push(
          `${prefix}Receiver identity is required only for AppleEvents.`,
        )
      if (
        typeof entry.CodeRequirement === 'string' &&
        !entry.CodeRequirement.trim()
      )
        errors.push(`${prefix}CodeRequirement must not be blank.`)
    }
  }
  if (Object.values(payload.Services).every((entries) => entries.length === 0))
    errors.push('Add at least one privacy policy entry.')
  return errors
}
