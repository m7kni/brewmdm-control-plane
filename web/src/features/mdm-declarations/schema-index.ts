import type { BuilderField } from './builder-api'

// The relations between a schema's keys, read once per field list. A form
// renders every control on every key press, so a scan per control is quadratic.

export interface SchemaIndex {
  /** The first field at each path. */
  readonly byPath: ReadonlyMap<string, BuilderField>
  /** Fields under each parent path, in schema order. */
  readonly children: ReadonlyMap<string, readonly BuilderField[]>
  /** Paths of array items, whose descendants have no payload path. */
  readonly arrayItems: ReadonlySet<string>
}

const indexes = new WeakMap<readonly BuilderField[], SchemaIndex>()

export function parentPath(field: BuilderField): string {
  return field.path === field.wireKey
    ? ''
    : field.path.slice(0, -field.wireKey.length - 1)
}

/** The index of a field list, which must not change after its first use. */
export function schemaIndex(fields: readonly BuilderField[]): SchemaIndex {
  const known = indexes.get(fields)
  if (known !== undefined) return known
  const byPath = new Map<string, BuilderField>()
  const children = new Map<string, BuilderField[]>()
  const arrayItems = new Set<string>()
  for (const field of fields) {
    if (!byPath.has(field.path)) byPath.set(field.path, field)
    const parent = parentPath(field)
    const siblings = children.get(parent)
    if (siblings === undefined) children.set(parent, [field])
    else siblings.push(field)
    if (field.arrayItem) arrayItems.add(field.path)
  }
  const index = { byPath, children, arrayItems }
  indexes.set(fields, index)
  return index
}
