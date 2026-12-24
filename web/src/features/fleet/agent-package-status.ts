export interface AgentPackageStatus {
  readonly deliveryId: string
  readonly declarationIdentifier: string
  readonly requestedBundleIdentifier: string
  readonly declaredVersion: string
  readonly intentCurrent: boolean
  readonly intentState: 'current' | 'replaced' | 'historical'
  readonly observation: 'unknown' | 'observed' | 'unavailable'
  readonly packageIdentifier: string | null
  readonly packageState: string | null
  readonly installedVersion: string | null
  readonly observedAt: string | null
  readonly reportId: string | null
}

// The public reader separates unknown values from installed observations.
export function isAgentPackageStatus(
  value: unknown,
): value is AgentPackageStatus {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return false
  const row = value as Record<string, unknown>
  const keys = [
    'deliveryId',
    'declarationIdentifier',
    'requestedBundleIdentifier',
    'declaredVersion',
    'intentCurrent',
    'intentState',
    'observation',
    'packageIdentifier',
    'packageState',
    'installedVersion',
    'observedAt',
    'reportId',
  ]
  if (
    Object.keys(row).length !== keys.length ||
    !keys.every((key) => Object.hasOwn(row, key))
  )
    return false
  const text = (value: unknown): value is string =>
    typeof value === 'string' && value.length > 0
  const uuid = (value: unknown) =>
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      value,
    )
  if (
    !uuid(row.deliveryId) ||
    !text(row.declarationIdentifier) ||
    !text(row.requestedBundleIdentifier) ||
    !text(row.declaredVersion) ||
    !['current', 'replaced', 'historical'].includes(
      row.intentState as string,
    ) ||
    row.intentCurrent !== (row.intentState === 'current')
  )
    return false
  if (
    !['unknown', 'observed', 'unavailable'].includes(row.observation as string)
  )
    return false
  if (row.observation !== 'observed')
    return [
      'packageIdentifier',
      'packageState',
      'installedVersion',
      'observedAt',
      'reportId',
    ].every((key) => row[key] === null)
  if (
    !row.intentCurrent ||
    !text(row.packageIdentifier) ||
    !uuid(row.reportId) ||
    typeof row.observedAt !== 'string' ||
    !Number.isFinite(Date.parse(row.observedAt))
  )
    return false
  if (
    row.packageState !== null &&
    ![
      'optional',
      'queued',
      'prompting-for-consent',
      'downloading',
      'installing',
      'installed',
      'failed',
    ].includes(row.packageState as string)
  )
    return false
  return (
    row.installedVersion === null ||
    (row.packageState === 'installed' && text(row.installedVersion))
  )
}
