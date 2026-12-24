import type { BuilderType } from '../mdm-declarations/builder-api'

export const managementPropertiesType = 'com.apple.management.properties'

export function isManagementProperties(type: BuilderType): boolean {
  const field = type.fields[0]
  return (
    type.family === 'declaration' &&
    type.schema === 'properties' &&
    type.class === 'management' &&
    type.payloadType === managementPropertiesType &&
    type.fields.length === 1 &&
    field.path === 'ANY' &&
    field.wireKey === 'ANY' &&
    field.valueType === 'any' &&
    !field.required &&
    !field.arrayItem
  )
}

// The browser supplies the original number token to the reviver. The raw
// primitive serialises as that token, not as its rounded JS Number. Only this
// editor calls the reviver; its input still goes through the native JSON grammar.
const exactJSON = JSON as JSON & {
  rawJSON?: (source: string) => object
  isRawJSON?: (value: unknown) => boolean
}

export function isManagementPropertyNumber(value: unknown): boolean {
  return exactJSON.isRawJSON?.(value) === true
}

export function parseManagementPropertyJSON(source: string): unknown {
  const reviveNumber = (
    _key: string,
    value: unknown,
    context?: { readonly source?: string },
  ): unknown => {
    if (typeof value !== 'number') return value
    if (context?.source === undefined || exactJSON.rawJSON === undefined)
      throw new SyntaxError('Exact JSON numbers are unavailable.')
    return exactJSON.rawJSON(context.source)
  }
  return JSON.parse(source, reviveNumber) as unknown
}

// Keep the authored source even for incomplete input. Use the parsed view
// for preview/masking only: rewriting the source would silently discard e.g.
// duplicate members before the existing save route could refuse them.
export class ManagementPropertyJSON {
  readonly source: string
  readonly parsed: unknown

  constructor(source: string) {
    this.source = source
    try {
      // TextEncoder would replace a literal lone surrogate rather than send
      // what was typed. Escaped sequences are sent intact for server validation.
      if (!/[\uD800-\uDFFF]/u.test(source))
        this.parsed = parseManagementPropertyJSON(source)
    } catch {
      this.parsed = undefined
    }
  }
}

export function managementPropertySource(value: unknown): string | undefined {
  return value instanceof ManagementPropertyJSON ? value.source : undefined
}

export function managementPropertiesView(
  payload: Record<string, unknown>,
): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(payload).map(([name, value]) => [
      name,
      value instanceof ManagementPropertyJSON ? value.parsed : value,
    ]),
  )
}

export function managementPropertiesValid(
  payload: Record<string, unknown>,
): boolean {
  return Object.values(payload).every(
    (value) =>
      value instanceof ManagementPropertyJSON && value.parsed !== undefined,
  )
}

export function managementPropertiesWire(
  payload: Record<string, unknown>,
): string | undefined {
  if (!managementPropertiesValid(payload)) return undefined
  return `{${Object.entries(payload)
    .map(
      ([name, value]) =>
        `${JSON.stringify(name)}:${managementPropertySource(value)}`,
    )
    .join(',')}}`
}
