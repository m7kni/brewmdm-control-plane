import type {
  DeviceSummary,
  MDMFleetEnrolment,
  OwnerApiClient,
} from '../../admin-api'
import { mdmEnrolmentName } from '../fleet/all-devices-model'
import {
  groupPageLimit,
  loadMDMOnlyEnrolments,
  mdmPageLimit,
} from '../fleet/all-devices-sources'
import type { DeviceGroupsAPI } from '../fleet/device-groups-api'
import { loadDeviceMDMIdentity } from './load-device-mdm-identity'

export type ImportDeviceOption =
  | {
      readonly key: string
      readonly name: string
      readonly via: 'agent'
      readonly deviceId: string
    }
  | {
      readonly key: string
      readonly name: string
      readonly via: 'enrolment'
      readonly enrolmentId: string
    }

export interface ImportGroupOption {
  readonly key: string
  readonly id: string
  readonly name: string
}

export interface ImportTargets {
  readonly devices: readonly ImportDeviceOption[]
  readonly groups: readonly ImportGroupOption[]
  // A list stopped at its page bound, so more exist than are offered.
  readonly truncated: boolean
  readonly devicesFailed: boolean
  // One device read failed and the other did not, so some devices are missing.
  readonly devicesPartial: boolean
  readonly groupsFailed: boolean
}

/** A correlated device channel or a standing group selector. */
export type ResolvedImportTarget =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'device'
      readonly name: string
      readonly enrolmentId: string
    }
  | {
      readonly kind: 'group'
      readonly name: string
      readonly groupId: string
    }

export const noImportTarget: ResolvedImportTarget = { kind: 'none' }

function byName<T extends { readonly name: string }>(
  left: T,
  right: T,
): number {
  return left.name.localeCompare(right.name)
}

/**
 * Devices an operator can name: agent devices with an enrolled MDM channel by
 * their own name, and every other active enrolment by its model and id (the
 * list carries no device name). An enrolment an agent device already names is
 * listed once, under the agent's name.
 */
export function buildImportDevices(
  agents: readonly DeviceSummary[],
  enrolments: readonly MDMFleetEnrolment[],
): readonly ImportDeviceOption[] {
  const named = new Set<string>()
  const options: ImportDeviceOption[] = []
  for (const agent of agents) {
    if (agent.authorityStatus !== 'active') continue
    if (agent.mdmEnrolment?.status !== 'enrolled') continue
    if (agent.ddmFacts !== null) named.add(agent.ddmFacts.enrolmentId)
    options.push({
      key: `agent:${agent.id}`,
      name: agent.name,
      via: 'agent',
      deviceId: agent.id,
    })
  }
  for (const enrolment of enrolments) {
    if (enrolment.state !== 'active' || named.has(enrolment.enrolmentId))
      continue
    options.push({
      key: `enrolment:${enrolment.enrolmentId}`,
      name: mdmEnrolmentName(enrolment),
      via: 'enrolment',
      enrolmentId: enrolment.enrolmentId,
    })
  }
  return options.sort(byName)
}

async function loadAgents(
  api: Pick<OwnerApiClient, 'listDevices'>,
): Promise<{ readonly items: readonly DeviceSummary[]; truncated: boolean }> {
  const items: DeviceSummary[] = []
  let cursor: string | undefined
  for (let page = 0; page < mdmPageLimit; page++) {
    const next = await api.listDevices(
      cursor === undefined ? undefined : { cursor },
    )
    items.push(...next.items)
    if (next.nextCursor === null) return { items, truncated: false }
    cursor = next.nextCursor
  }
  return { items, truncated: true }
}

async function loadGroups(api: Pick<DeviceGroupsAPI, 'list'>): Promise<{
  readonly items: readonly ImportGroupOption[]
  truncated: boolean
}> {
  const items: ImportGroupOption[] = []
  let cursor: string | undefined
  for (let page = 0; page < groupPageLimit; page++) {
    const next = await api.list(cursor === undefined ? {} : { cursor })
    for (const group of next.items)
      items.push({ key: `group:${group.id}`, id: group.id, name: group.name })
    if (next.nextCursor === null) return { items, truncated: false }
    cursor = next.nextCursor
  }
  return { items, truncated: true }
}

/** Reads the names an operator can import to; each list is bounded and a failed one is flagged, not hidden. */
export async function loadImportTargets(
  owner: Pick<OwnerApiClient, 'listDevices' | 'getMDMEnrolments'>,
  groups: Pick<DeviceGroupsAPI, 'list'>,
): Promise<ImportTargets> {
  const [agents, enrolments, groupList] = await Promise.allSettled([
    loadAgents(owner),
    loadMDMOnlyEnrolments(owner, 'active'),
    loadGroups(groups),
  ])
  const agentItems = agents.status === 'fulfilled' ? agents.value.items : []
  const enrolmentItems =
    enrolments.status === 'fulfilled' ? enrolments.value.items : []
  return {
    devices: buildImportDevices(agentItems, enrolmentItems),
    groups:
      groupList.status === 'fulfilled'
        ? [...groupList.value.items].sort(byName)
        : [],
    truncated:
      (agents.status === 'fulfilled' && agents.value.truncated) ||
      (enrolments.status === 'fulfilled' && enrolments.value.truncated) ||
      (groupList.status === 'fulfilled' && groupList.value.truncated),
    devicesFailed:
      agents.status === 'rejected' && enrolments.status === 'rejected',
    devicesPartial:
      (agents.status === 'rejected') !== (enrolments.status === 'rejected'),
    groupsFailed: groupList.status === 'rejected',
  }
}

/** The MDM device channel for a chosen device, or null when it has none. */
async function resolveDeviceEnrolment(
  owner: Pick<OwnerApiClient, 'getDeviceMDM'>,
  option: ImportDeviceOption,
): Promise<string | null> {
  return option.via === 'enrolment'
    ? option.enrolmentId
    : loadDeviceMDMIdentity(owner, option.deviceId)
}

/** Resolve one device channel; a named group never needs a membership read. */
export async function resolveImportSelection(
  owner: Pick<OwnerApiClient, 'getDeviceMDM'>,
  selection: ImportDeviceOption | ImportGroupOption,
): Promise<ResolvedImportTarget | { readonly refusal: string }> {
  if ('id' in selection)
    return { kind: 'group', groupId: selection.id, name: selection.name }
  const enrolmentId = await resolveDeviceEnrolment(owner, selection)
  return enrolmentId === null
    ? {
        refusal: `${selection.name} has no MDM device channel, so a profile cannot be queued for it.`,
      }
    : { kind: 'device', name: selection.name, enrolmentId }
}
