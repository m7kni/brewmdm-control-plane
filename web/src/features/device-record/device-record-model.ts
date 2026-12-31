import type { ReactNode } from 'react'

import {
  deviceListPlatformLabels,
  type DeviceListPlatform,
} from '../fleet/all-devices-model'
import type { DeviceRecordSource } from './device-record-addressing'
import {
  deviceRecordTabApplicability,
  deviceRecordTabs,
  type DeviceRecordTabApplicability,
  type DeviceRecordTabId,
} from './device-record-tabs'

export const deviceRecordFactLimit = 6

export interface DeviceRecordFact {
  readonly id: string
  readonly label: string
  readonly value: ReactNode
  /** Lower numbers show first. */
  readonly priority: number
}

export interface DeviceRecordIdentifier {
  readonly label:
    'Device ID' | 'Enrolment ID' | 'ADE record ID' | 'Serial number'
  readonly value: string
}

export interface DeviceRecordTab {
  readonly id: DeviceRecordTabId
  readonly label: string
  readonly applicability: DeviceRecordTabApplicability
}

export type DeviceRecordManagement = 'agent' | 'mdm' | 'ade' | 'ade-pending'

const recordManagement: Readonly<
  Record<DeviceRecordSource, DeviceRecordManagement>
> = {
  agent: 'agent',
  enrolment: 'mdm',
  automated: 'ade',
}

declare const builtModel: unique symbol

/** Built only by createDeviceRecordModel, so its limits always hold. */
export interface DeviceRecordModel {
  readonly source: DeviceRecordSource
  readonly id: string
  readonly title: string
  readonly subtitle: ReactNode
  readonly platform: DeviceListPlatform | null
  readonly platformLabel: string
  readonly managementChannels: readonly DeviceRecordManagement[]
  readonly facts: readonly DeviceRecordFact[]
  readonly moreFacts: readonly DeviceRecordFact[]
  readonly identifiers: readonly DeviceRecordIdentifier[]
  readonly tabs: readonly DeviceRecordTab[]
  readonly actions: ReactNode
  readonly [builtModel]: true
}

export interface DeviceRecordModelInput {
  readonly source: DeviceRecordSource
  readonly id: string
  readonly title: string
  readonly subtitle: ReactNode
  /** Resolve with mdmPlatform or adePlatform: an iPad reports as ios. */
  readonly platform: DeviceListPlatform | null
  /** Channels known to this record. Do not infer management from a stale link. */
  readonly managementChannels?: readonly DeviceRecordManagement[]
  readonly facts: readonly DeviceRecordFact[]
  readonly identifiers?: readonly DeviceRecordIdentifier[]
  readonly actions?: ReactNode
}

export function createDeviceRecordModel(
  input: DeviceRecordModelInput,
): DeviceRecordModel {
  const facts = [...input.facts].sort(
    (left, right) => left.priority - right.priority,
  )
  return {
    source: input.source,
    id: input.id,
    title: input.title,
    subtitle: input.subtitle,
    platform: input.platform,
    platformLabel:
      input.platform === null
        ? 'Platform not reported'
        : deviceListPlatformLabels[input.platform],
    managementChannels: input.managementChannels ?? [
      recordManagement[input.source],
    ],
    facts: facts.slice(0, deviceRecordFactLimit),
    moreFacts: facts.slice(deviceRecordFactLimit),
    identifiers: input.identifiers ?? [],
    tabs: deviceRecordTabs.map((tab) => ({
      ...tab,
      applicability: deviceRecordTabApplicability(input.source, tab.id),
    })),
    actions: input.actions ?? null,
  } as unknown as DeviceRecordModel
}
