import type { MDMSecretRevealReasonCode } from '../../admin-api'

export const reasonLabels: Record<MDMSecretRevealReasonCode, string> = {
  user_locked_out: 'A user is locked out of the device',
  device_recovery: 'Recovering the device',
  security_investigation: 'Security investigation',
  other: 'Other',
}
