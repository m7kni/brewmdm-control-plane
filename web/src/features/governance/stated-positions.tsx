import type { MaintenanceHealthDomain, RetentionPolicy } from '../../admin-api'
import { StatusWord, Timestamp, type FactListItem } from '../../components'
import { humanDuration } from '../../lib/timestamps'
import type { StatedRetentionPolicyModel } from '../retention-policy/StatedRetentionPolicy'
import {
  healthyReading,
  maintenanceReading,
  summarizeMaintenanceHealth,
} from '../system/SystemPage'

export type PositionReadState =
  'loading' | 'ready' | 'failed' | 'partial-failed'

export type StatedPositionInput = {
  readonly stated: StatedRetentionPolicyModel | null
  readonly statedState: PositionReadState
  readonly runtime: RetentionPolicy | null
  readonly runtimeState: PositionReadState
  readonly maintenance: readonly MaintenanceHealthDomain[] | null
  readonly maintenanceState: PositionReadState
}

// A fact that was never read says so. It is never a zero, a dash or a pass.
function pending(state: PositionReadState): string {
  return state === 'loading' ? 'Loading' : 'Unavailable'
}

/**
 * The stated positions that sit above the records: what the retention policy
 * says and how maintenance is keeping to it. Facts only, no inferred totals.
 */
export function statedPositionFacts(
  input: StatedPositionInput,
): readonly FactListItem[] {
  return [
    {
      key: 'revision',
      label: 'Retention policy revision',
      value:
        input.stated === null
          ? pending(input.statedState)
          : String(input.stated.revision),
    },
    {
      key: 'effective',
      label: 'Retention policy effective',
      value:
        input.stated === null ? (
          pending(input.statedState)
        ) : (
          <Timestamp
            value={{ kind: 'rfc3339', value: input.stated.updatedAt }}
          />
        ),
    },
    {
      key: 'cadence',
      label: 'Maintenance cadence',
      value:
        input.runtime === null
          ? pending(input.runtimeState)
          : `Every ${humanDuration(input.runtime.maintenanceCadenceSeconds).replace(/^1 /, '')}`,
    },
    {
      key: 'maintenance',
      label: 'Maintenance status',
      value:
        input.maintenance === null ? (
          pending(input.maintenanceState)
        ) : (
          <StatusWord
            {...healthyReading(
              maintenanceReading(summarizeMaintenanceHealth(input.maintenance)),
            )}
          />
        ),
    },
  ]
}
