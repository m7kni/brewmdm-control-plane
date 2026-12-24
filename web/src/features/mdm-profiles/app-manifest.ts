import customPreferenceLimits from '../../../../internal/mdm/custompref/custompref-limits.v1.json' with { type: 'json' }
import { appManifestCatalogue } from '../mdm-configuration/app-manifest-catalogue'

const manifests = import.meta.glob<string>(
  '../../../../tools/profilemanifests/manifests/*.plist',
  { query: '?raw', import: 'default' },
)

// The form cannot change the manifest domain. Only offer macOS domains that
// meet the writer's minimum label count.
export const macAppSettings = appManifestCatalogue.types.filter(
  ({ domain, platforms }) =>
    platforms.includes('macOS') &&
    domain.split('.').length >= customPreferenceLimits.domainLabelsMinimum,
)

const kinds = [
  'string',
  'integer',
  'real',
  'boolean',
  'date',
  'data',
  'array',
  'dictionary',
] as const

type Kind = (typeof kinds)[number]

export interface SettingField {
  readonly name: string
  readonly title: string
  readonly kind: Kind
  readonly help?: string
  readonly defaultText?: string
  readonly choices?: readonly {
    readonly value: string
    readonly title: string
  }[]
  readonly allowOther?: boolean
  readonly inverted?: boolean
  readonly sensitive?: boolean
  readonly min?: string
  readonly max?: string
  readonly children: readonly SettingField[]
}

export interface AppSettings {
  readonly domain: string
  readonly fields: readonly SettingField[]
}

export const entryTypes: readonly SettingField[] = kinds.map((kind) => ({
  name: kind,
  title: kind,
  kind,
  children: [],
}))

function array(node: Element | undefined): Element[] {
  return node?.tagName === 'array' ? Array.from(node.children) : []
}

function dictionary(node: Element | undefined): Map<string, Element> {
  const result = new Map<string, Element>()
  if (node?.tagName !== 'dict') return result
  for (let key = node.firstElementChild; key; key = key.nextElementSibling) {
    const value = key.nextElementSibling
    if (key.tagName !== 'key' || !value || result.has(key.textContent ?? ''))
      return new Map()
    result.set(key.textContent ?? '', value)
    key = value
  }
  return result
}

function string(node: Element | undefined): string | undefined {
  return node?.tagName === 'string' ? (node.textContent ?? '') : undefined
}

function scalar(node: Element | undefined, kind: Kind): string | undefined {
  if (kind === 'boolean') {
    const tag = node?.tagName
    return tag === 'true' || tag === 'false' ? tag : undefined
  }
  if (node?.tagName !== kind) return undefined
  const text = node.textContent ?? ''
  if (kind === 'data') return text.replace(/\s/gu, '')
  return kind === 'string' ? text : text.trim()
}

function rangeBound(node: Element | undefined, kind: Kind): string | undefined {
  // A real setting can declare a whole-number bound as a plist integer.
  return (
    scalar(node, kind) ??
    (kind === 'real' ? scalar(node, 'integer') : undefined)
  )
}

function showDefault(
  node: Element | undefined,
  kind: Kind,
): string | undefined {
  if (kind === 'array' && node?.tagName === 'array') {
    const items = Array.from(node.children, plistPreview)
    return `[${items.join(', ')}]`
  }
  if (kind === 'dictionary' && node?.tagName === 'dict')
    return plistPreview(node)
  return scalar(node, kind)
}

function plistPreview(node: Element): string {
  if (node.tagName === 'array')
    return `[${Array.from(node.children, plistPreview).join(', ')}]`
  if (node.tagName === 'dict') {
    return `{${Array.from(dictionary(node), ([key, value]) => `${JSON.stringify(key)}: ${plistPreview(value)}`).join(', ')}}`
  }
  if (node.tagName === 'true' || node.tagName === 'false') return node.tagName
  if (node.tagName === 'integer' || node.tagName === 'real')
    return node.textContent ?? ''
  return JSON.stringify(node.textContent ?? '')
}

function field(node: Element): SettingField[] {
  const fields = dictionary(node)
  const kind = kinds.find((item) => item === string(fields.get('pfm_type')))
  const hidden = fields.get('pfm_hidden')
  if (
    !kind ||
    hidden?.tagName === 'true' ||
    string(hidden) === 'all' ||
    string(hidden) === 'hidden' ||
    fields.has('pfm_segments')
  )
    return []
  const name = string(fields.get('pfm_name')) ?? ''
  const title =
    string(fields.get('pfm_title'))?.trim() ||
    name ||
    (kind === 'dictionary' ? 'Dictionary' : 'Item')
  const help =
    [string(fields.get('pfm_description')), string(fields.get('pfm_note'))]
      .filter(Boolean)
      .join(' ') || undefined
  const defaultText = showDefault(fields.get('pfm_default'), kind)
  const titles = array(fields.get('pfm_range_list_titles')).map(string)
  const choices = array(fields.get('pfm_range_list')).flatMap(
    (value, index) => {
      const text = scalar(value, kind)
      return text === undefined
        ? []
        : [{ value: text, title: titles[index] || text }]
    },
  )
  const min = rangeBound(fields.get('pfm_range_min'), kind)
  const max = rangeBound(fields.get('pfm_range_max'), kind)
  return [
    {
      name,
      title,
      kind,
      ...(help === undefined ? {} : { help }),
      ...(defaultText === undefined ? {} : { defaultText }),
      ...(choices.length ? { choices } : {}),
      ...(fields.get('pfm_range_list_allow_custom_value')?.tagName === 'true'
        ? { allowOther: true }
        : {}),
      ...(kind === 'boolean' &&
      fields.get('pfm_value_inverted')?.tagName === 'true'
        ? { inverted: true }
        : {}),
      ...(fields.get('pfm_sensitive')?.tagName === 'true'
        ? { sensitive: true }
        : {}),
      ...(min === undefined ? {} : { min }),
      ...(max === undefined ? {} : { max }),
      children: array(fields.get('pfm_subkeys')).flatMap(field),
    },
  ]
}

const profileMetadata = new Set([
  'PayloadDescription',
  'PayloadDisplayName',
  'PayloadIdentifier',
  'PayloadOrganization',
  'PayloadType',
  'PayloadUUID',
  'PayloadVersion',
])

// Fixed dictionary keys must be unambiguous. Do not guess between two
// definitions for the same preference. Manual JSON is still available.
export function namedFields(
  fields: readonly SettingField[],
): readonly SettingField[] {
  const counts = new Map<string, number>()
  for (const { name } of fields) counts.set(name, (counts.get(name) ?? 0) + 1)
  return fields.filter(({ name }) => name && counts.get(name) === 1)
}

export async function loadAppSettings(schema: string): Promise<AppSettings> {
  const entry = macAppSettings.find((item) => item.schema === schema)
  const load =
    manifests[`../../../../tools/profilemanifests/manifests/${schema}.plist`]
  if (!entry || !load) throw new Error('Unknown app settings manifest')
  const source = (await load()).replace(
    /^<!DOCTYPE plist PUBLIC [^\r\n]*>$/mu,
    '',
  )
  const { documentElement: plist } = new DOMParser().parseFromString(
    source,
    'application/xml',
  )
  const root = dictionary(
    plist.tagName === 'plist'
      ? (plist.firstElementChild ?? undefined)
      : undefined,
  )
  const domain = string(root.get('pfm_domain'))
  const fields = namedFields(
    array(root.get('pfm_subkeys')).flatMap(field),
  ).filter(({ name }) => !profileMetadata.has(name))
  if (domain !== entry.domain || fields.length === 0)
    throw new Error('Unsupported app settings manifest')
  return { domain, fields }
}
