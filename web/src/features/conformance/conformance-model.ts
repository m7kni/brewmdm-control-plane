import type { ConformanceFinding } from './conformance-api'

export type ConformanceFindingKind = ConformanceFinding['finding']

export const conformanceFindingKinds: readonly ConformanceFindingKind[] = [
  'forbidden-package',
  'forbidden-licence',
  'licence-coverage-gap',
  'tap-not-allowed',
]

export const conformanceFindingLabels: Readonly<
  Record<ConformanceFindingKind, string>
> = {
  'forbidden-package': 'Forbidden package',
  'forbidden-licence': 'Forbidden licence',
  'licence-coverage-gap': 'Licence evidence gap',
  'tap-not-allowed': 'Tap not allowed',
}

/** The finding kind a URL asks for; anything else is no filter. */
export function conformanceFindingKind(
  value: string | null,
): ConformanceFindingKind | null {
  return conformanceFindingKinds.find((kind) => kind === value) ?? null
}

/** The observed fact the finding rests on. A missing fact is never a pass. */
export function conformanceEvidence(
  item: Pick<ConformanceFinding, 'finding' | 'tap' | 'licenceExpression'>,
): string {
  switch (item.finding) {
    case 'forbidden-package':
      return 'Package denied by the active terms'
    case 'forbidden-licence':
    case 'licence-coverage-gap':
      return item.licenceExpression === null
        ? 'No licence observed'
        : `Licence: ${item.licenceExpression}`
    case 'tap-not-allowed':
      return item.tap === null ? 'No tap observed' : `Tap: ${item.tap}`
  }
}

export function conformanceRowKey(
  item: Pick<ConformanceFinding, 'deviceId' | 'kind' | 'identity' | 'finding'>,
): string {
  return `${item.deviceId}:${item.kind}:${item.identity}:${item.finding}`
}

export function filterConformanceFindings(
  items: readonly ConformanceFinding[],
  kind: ConformanceFindingKind | null,
  search: string,
): readonly ConformanceFinding[] {
  const wanted = search.trim().toLowerCase()
  return items.filter(
    (item) =>
      (kind === null || item.finding === kind) &&
      (wanted === '' ||
        [
          item.identity,
          item.deviceId,
          item.tap ?? '',
          item.licenceExpression ?? '',
        ].some((value) => value.toLowerCase().includes(wanted))),
  )
}
