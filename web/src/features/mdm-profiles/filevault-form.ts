import type { PPPCSupport, FileVaultEditorPayload } from './mdm-profiles-api'

export const fileVaultEditableFields = {
  location: ['com.apple.security.FDERecoveryKeyEscrow', 'Location', 'string'],
  deferForceAtUserLoginMaxBypassAttempts: [
    'com.apple.MCX.FileVault2',
    'DeferForceAtUserLoginMaxBypassAttempts',
    'integer',
  ],
  deferDontAskAtUserLogout: [
    'com.apple.MCX.FileVault2',
    'DeferDontAskAtUserLogout',
    'boolean',
  ],
  showRecoveryKey: ['com.apple.MCX.FileVault2', 'ShowRecoveryKey', 'boolean'],
} as const
export type FileVaultInputKey = keyof typeof fileVaultEditableFields
export interface FileVaultEditorField {
  readonly inputKey: FileVaultInputKey
  readonly payloadType: string
  readonly path: string
  readonly wireKey: string
  readonly title: string
  readonly help: string
  readonly valueType: 'string' | 'integer' | 'boolean'
  readonly required: boolean
  readonly default?: string
  readonly minimum?: string
  readonly maximum?: string
  readonly range?: readonly string[]
  readonly support: readonly PPPCSupport[]
  readonly available: boolean
  readonly reason?: string
}
export interface FileVaultEditorSchema {
  readonly appleRevision: string
  readonly target?: {
    readonly OS: string
    readonly OSVersion: string
    readonly Channel: string
    readonly Enrollment: string
    readonly Scope: string
  }
  readonly payloadTypes: readonly string[]
  readonly mode: readonly FileVaultEditorPayload['mode'][]
  readonly fields: readonly FileVaultEditorField[]
}
export type FileVaultValues = Readonly<
  Partial<Record<FileVaultInputKey, string | number | boolean>>
>

export function fileVaultDefaults(
  schema: FileVaultEditorSchema,
): FileVaultValues {
  const values: Partial<Record<FileVaultInputKey, string | number | boolean>> =
    {}
  for (const field of schema.fields) {
    if (!field.available) continue
    if (field.default !== undefined)
      values[field.inputKey] =
        field.valueType === 'boolean'
          ? field.default === 'true'
          : field.valueType === 'integer'
            ? Number(field.default)
            : field.default
    // Preserve the established custody policy over Apple's optional defaults:
    // require encryption at next login and suppress local recovery-key display.
    if (field.inputKey === 'location') values.location = 'Managed by BrewMDM'
    if (field.inputKey === 'deferForceAtUserLoginMaxBypassAttempts')
      values.deferForceAtUserLoginMaxBypassAttempts = 0
    if (field.inputKey === 'showRecoveryKey') values.showRecoveryKey = false
  }
  return values
}

export function fileVaultValues(
  payload: FileVaultEditorPayload,
): FileVaultValues {
  const { mode: _mode, ...values } = payload
  return values
}

export function fileVaultErrors(
  schema: FileVaultEditorSchema,
  mode: FileVaultEditorPayload['mode'],
  values: FileVaultValues,
): string[] {
  const errors: string[] = []
  if (!schema.mode.includes(mode)) errors.push('This mode is unavailable.')
  for (const field of schema.fields) {
    const value = values[field.inputKey]
    const active = field.inputKey === 'location' || mode === 'enforce'
    if (!field.available) {
      if (value !== undefined || (active && field.required))
        errors.push(`${field.title} is unavailable: ${field.reason}`)
      continue
    }
    if (!active) continue
    if (value === undefined) {
      if (field.required) errors.push(`${field.title} is required.`)
      continue
    }
    if (
      (field.valueType === 'string' &&
        (typeof value !== 'string' || !value.trim() || value.includes('\0'))) ||
      (field.valueType === 'boolean' && typeof value !== 'boolean') ||
      (field.valueType === 'integer' &&
        (!Number.isSafeInteger(value) ||
          (field.minimum !== undefined &&
            Number(value) < Number(field.minimum)) ||
          (field.maximum !== undefined &&
            Number(value) > Number(field.maximum)))) ||
      (field.range !== undefined && !field.range.includes(String(value)))
    )
      errors.push(`${field.title} has an invalid value.`)
  }
  // Instance editor bound, independent of Apple's schema scalar metadata.
  if (typeof values.location === 'string' && values.location.length > 256)
    errors.push('Location must be at most 256 characters.')
  return errors
}

export function fileVaultPayload(
  mode: FileVaultEditorPayload['mode'],
  values: FileVaultValues,
): FileVaultEditorPayload {
  return {
    mode,
    location: String(values.location ?? ''),
    ...(mode === 'enforce'
      ? Object.fromEntries(
          Object.entries(values).filter(
            ([key, value]) => key !== 'location' && value !== undefined,
          ),
        )
      : {}),
  }
}
