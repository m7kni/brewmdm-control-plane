import { ConsoleAPIError } from '../../lib/console-api-error.ts'

// Strict client for GET /api/v1/system/nodes: the control plane processes that serve this
// deployment. A healthy single node reads as one row without warnings.
export type ControlPlaneNodeState = 'starting' | 'serving' | 'draining'
export type ControlPlaneNodeWarning =
  | 'mixed-release'
  | 'configuration-differs'
  | 'no-lease-holder'
  | 'superseded-waiting'
  | 'storage-not-verified'
  | keyof typeof localWarningMessages

export const localWarningMessages = {
  'tls-unobserved':
    'The server could not verify all TLS certificates. Check the console, device and asset origins, including any client certificate requirement.',
  'issuer-renewal-due':
    'The issuing CA has stopped issuing device identities or will stop within 60 days. Check Enrolment identity issuer in Setup and renew the CA.',
  'device-path-unavailable':
    'The device service is unavailable here or its SCEP check failed. Check the enrolment authority, DNS, TLS and the proxy or tunnel.',
  'clock-step':
    'The server clock jumped or disagrees with PostgreSQL. Check time synchronisation on both hosts.',
  'sign-in-discovery-unavailable':
    'This node could not verify the sign-in provider’s discovery document. New sign-ins may fail. Check the provider, DNS and TLS from this node.',
  'database-disk-full':
    'PostgreSQL reported a full disk since this node started. Check data and WAL volumes and tablespaces. Free space or extend storage, then verify writes.',
  'package-store-full':
    'The package store has no room. Free space or increase its quota, then retry the upload.',
  'package-store-unwritable':
    'The package store cannot be written. Check the mount, permissions and bucket access, then retry the upload.',
} as const

export type ControlPlaneNode = {
  nodeId: string
  hostLabel: string
  releaseVersion: string
  state: ControlPlaneNodeState
  live: boolean
  startedAt: string
  lastSeenAt: string
  schemaCurrent: boolean
  configurationMatches: boolean
  holdsMaintenanceLease: boolean
}
export type ControlPlaneNodes = {
  committedSchemaDigest: string
  maintenanceLease: { holderNodeId: string | null; expiresAt: string | null }
  nodes: ControlPlaneNode[]
  refusedDeviceCount?: number
  warnings: ControlPlaneNodeWarning[]
}
export type ControlPlaneNodesTransport = (path: string) => Promise<unknown>

const viewFields = [
  'committedSchemaDigest',
  'maintenanceLease',
  'nodes',
  'warnings',
]
const leaseFields = ['holderNodeId', 'expiresAt']
const nodeFields = [
  'nodeId',
  'hostLabel',
  'releaseVersion',
  'state',
  'live',
  'startedAt',
  'lastSeenAt',
  'schemaCurrent',
  'configurationMatches',
  'holdsMaintenanceLease',
]
const states = ['starting', 'serving', 'draining']
export const controlPlaneNodeWarnings: readonly ControlPlaneNodeWarning[] = [
  'mixed-release',
  'configuration-differs',
  'no-lease-holder',
  'superseded-waiting',
  'sign-in-discovery-unavailable',
  'storage-not-verified',
  'package-store-full',
  'package-store-unwritable',
  'database-disk-full',
  'clock-step',
  'device-path-unavailable',
  'issuer-renewal-due',
  'tls-unobserved',
]
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u

function closedRecord(
  value: unknown,
  fields: readonly string[],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== fields.length ||
    fields.some((field) => !(field in record))
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}

function parseNode(value: unknown): ControlPlaneNode {
  const node = closedRecord(value, nodeFields)
  if (
    typeof node.nodeId !== 'string' ||
    !uuid.test(node.nodeId) ||
    typeof node.hostLabel !== 'string' ||
    node.hostLabel === '' ||
    typeof node.releaseVersion !== 'string' ||
    node.releaseVersion === '' ||
    typeof node.state !== 'string' ||
    !states.includes(node.state) ||
    typeof node.live !== 'boolean' ||
    !timestamp(node.startedAt) ||
    !timestamp(node.lastSeenAt) ||
    typeof node.schemaCurrent !== 'boolean' ||
    typeof node.configurationMatches !== 'boolean' ||
    typeof node.holdsMaintenanceLease !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return node as unknown as ControlPlaneNode
}

export function parseControlPlaneNodes(value: unknown): ControlPlaneNodes {
  const hasCount =
    value !== null && typeof value === 'object' && 'refusedDeviceCount' in value
  const view = closedRecord(
    value,
    hasCount ? [...viewFields, 'refusedDeviceCount'] : viewFields,
  )
  const count = view.refusedDeviceCount
  if (
    hasCount &&
    (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 1)
  )
    throw ConsoleAPIError.invalidResponse()
  const lease = closedRecord(view.maintenanceLease, leaseFields)
  const held = lease.holderNodeId !== null
  if (
    typeof view.committedSchemaDigest !== 'string' ||
    !/^[0-9a-f]{64}$/u.test(view.committedSchemaDigest) ||
    !Array.isArray(view.nodes) ||
    !Array.isArray(view.warnings) ||
    (held &&
      (typeof lease.holderNodeId !== 'string' ||
        !uuid.test(lease.holderNodeId) ||
        !timestamp(lease.expiresAt))) ||
    (!held && lease.expiresAt !== null)
  )
    throw ConsoleAPIError.invalidResponse()
  const warnings = view.warnings as unknown[]
  if (
    new Set(warnings).size !== warnings.length ||
    warnings.some(
      (warning) =>
        !controlPlaneNodeWarnings.includes(warning as ControlPlaneNodeWarning),
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    committedSchemaDigest: view.committedSchemaDigest,
    maintenanceLease: {
      holderNodeId: lease.holderNodeId as string | null,
      expiresAt: lease.expiresAt as string | null,
    },
    nodes: (view.nodes as unknown[]).map(parseNode),
    ...(typeof count === 'number' ? { refusedDeviceCount: count } : {}),
    warnings: warnings as ControlPlaneNodeWarning[],
  }
}

// The root supplies the owner client's read transport; no fetch or auth lives here.
export function createControlPlaneNodesAPI(read: ControlPlaneNodesTransport) {
  return {
    async read() {
      return parseControlPlaneNodes(await read('/api/v1/system/nodes'))
    },
  }
}
export type ControlPlaneNodesAPI = ReturnType<typeof createControlPlaneNodesAPI>
