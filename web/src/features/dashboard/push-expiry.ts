import type { FleetDashboard } from '../../admin-api'
import type { CredentialAlarm } from '../../app/platform-health-api'
import type { ShellHealthReads } from '../../app/shell-health-reads'

type PushExpiryEvidence = {
  readonly expiresAt: string
  readonly observedAt: string
  readonly source: 'Push certificate record' | 'Credential alarm'
  readonly window?: CredentialAlarm['window']
}

export interface PushExpiryDecision {
  readonly evidence: PushExpiryEvidence | 'conflict' | 'unconfirmed' | undefined
  readonly window: CredentialAlarm['window'] | undefined
}

/** Pick one observation and warning for all mounted views of push expiry. */
export function decidePushExpiry(
  tile: FleetDashboard['mdmPushExpiry'],
  alarms: ShellHealthReads['alarms'] | undefined,
  now: Date | null,
): PushExpiryDecision {
  const evidence = resolvePushExpiry(tile, alarms)
  return {
    evidence,
    window:
      typeof evidence !== 'object'
        ? undefined
        : now !== null && Date.parse(evidence.expiresAt) <= now.getTime()
          ? 'expired'
          : evidence.window,
  }
}

function resolvePushExpiry(
  tile: FleetDashboard['mdmPushExpiry'],
  alarms: ShellHealthReads['alarms'] | undefined,
): PushExpiryDecision['evidence'] {
  if (alarms?.kind === 'denied') return undefined
  const active = alarms?.kind === 'ready' ? alarms.value : undefined
  const alarm = active?.alarms.find(({ kind }) => kind === 'push-certificate')
  const record = tile && { ...tile, source: 'Push certificate record' as const }
  if (alarm === undefined) {
    // The alarm endpoint includes only claims for the current credential.
    // Once it no longer confirms an older expired record, wait for current
    // metadata instead of telling the operator to renew again. Absence alone
    // does not establish a new expiry or that the credential is healthy.
    if (record !== undefined && active !== undefined) {
      const asOf = Date.parse(active.asOf)
      if (
        asOf > Date.parse(record.observedAt) &&
        asOf >= Date.parse(record.expiresAt)
      )
        return 'unconfirmed'
    }
    return record
  }

  if (
    record !== undefined &&
    Date.parse(record.expiresAt) !== Date.parse(alarm.expiresAt)
  ) {
    const order = Date.parse(record.observedAt) - Date.parse(alarm.recordedAt)
    if (order > 0) return record
    if (!(order < 0)) return 'conflict'
  }
  return {
    expiresAt: alarm.expiresAt,
    observedAt: alarm.recordedAt,
    source: 'Credential alarm',
    window: alarm.window,
  }
}
