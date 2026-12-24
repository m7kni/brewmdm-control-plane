import type { SettingField } from './app-manifest'
import type { CustomPreferenceValueTypes } from './custom-preference-form'

export interface SettingEntry {
  readonly id: string
  readonly name: string
  readonly field: SettingField
  readonly value: SettingValue
}

type SettingValue = string | null | readonly SettingEntry[]

export function newSetting(
  field: SettingField,
  name = field.name,
): SettingEntry {
  return {
    id: crypto.randomUUID(),
    name,
    field,
    value: field.kind === 'array' || field.kind === 'dictionary' ? [] : null,
  }
}

const integer = /^[+-]?[0-9]+$/u
const real = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/u

function numeric(field: SettingField, text: string): string | undefined {
  if (field.kind === 'integer') {
    if (!integer.test(text)) return undefined
    const value = BigInt(text)
    if (
      field.min !== undefined &&
      integer.test(field.min) &&
      value < BigInt(field.min)
    )
      return undefined
    if (
      field.max !== undefined &&
      integer.test(field.max) &&
      value > BigInt(field.max)
    )
      return undefined
    return value.toString()
  }
  const value = Number(text)
  if (!real.test(text) || !Number.isFinite(value)) return undefined
  if (field.min !== undefined && value < Number(field.min)) return undefined
  if (field.max !== undefined && value > Number(field.max)) return undefined
  return /[.eE]/u.test(text) ? text : `${text}.0`
}

function isDate(text: string): boolean {
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u.test(text)) return false
  const date = new Date(text)
  return (
    Number.isFinite(date.valueOf()) &&
    date.toISOString() === `${text.slice(0, -1)}.000Z`
  )
}

function isData(text: string): boolean {
  try {
    return btoa(atob(text)) === text
  } catch {
    return false
  }
}

function pointerKey(key: string): string {
  return key.replaceAll('~', '~0').replaceAll('/', '~1')
}

function encodeList(
  entries: readonly SettingEntry[],
  dictionary: boolean,
  pointer: string,
  types: Record<string, 'date' | 'data'>,
): string | undefined {
  const seen = new Set<string>()
  const items: string[] = []
  for (const [index, { name, field, value }] of entries.entries()) {
    if (dictionary && (name.trim() === '' || seen.has(name))) return undefined
    seen.add(name)
    const path = `${pointer}/${dictionary ? pointerKey(name) : index}`
    const encoded = encodeValue(field, value, path, types)
    if (encoded === undefined) return undefined
    items.push(dictionary ? `${JSON.stringify(name)}:${encoded}` : encoded)
  }
  return dictionary ? `{${items.join(',')}}` : `[${items.join(',')}]`
}

function encodeValue(
  field: SettingField,
  value: SettingValue,
  path: string,
  types: Record<string, 'date' | 'data'>,
): string | undefined {
  if (value === null) return undefined
  if (typeof value !== 'string')
    return encodeList(value, field.kind === 'dictionary', path, types)
  if (
    field.choices &&
    !field.allowOther &&
    !field.choices.some(({ value: choice }) => choice === value)
  )
    return undefined
  switch (field.kind) {
    case 'string':
      return JSON.stringify(value)
    case 'boolean':
      return value === 'true' || value === 'false' ? value : undefined
    case 'integer':
    case 'real':
      return numeric(field, value)
    case 'date':
      if (!isDate(value)) return undefined
      types[path] = field.kind
      return JSON.stringify(value)
    case 'data':
      if (!isData(value)) return undefined
      types[path] = field.kind
      return JSON.stringify(value)
    default:
      return undefined
  }
}

// Preserve integer precision and real kind all the way to the existing API.
// JSON alone has no date or data leaf, so use the writer's JSON Pointer map.
export function appSettingValues(entries: readonly SettingEntry[]):
  | {
      readonly valuesText: string
      readonly valueTypes?: CustomPreferenceValueTypes
    }
  | undefined {
  if (entries.length === 0) return undefined
  const types = Object.create(null) as Record<string, 'date' | 'data'>
  const valuesText = encodeList(entries, true, '', types)
  if (valuesText === undefined) return undefined
  return Object.keys(types).length
    ? { valuesText, valueTypes: types }
    : { valuesText }
}
