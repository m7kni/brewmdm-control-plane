import type { DeviceUpdateRing } from '../auth-client'
import { ringName } from './releases/release-presentation'
import { Badge } from '../components'

export type EndpointUpdateVariant = 'test' | 'production'

export function EndpointUpdateVariantBadge({
  variant,
}: {
  readonly variant: EndpointUpdateVariant
}) {
  return (
    <Badge tone="outline">
      {variant === 'test' ? 'Test device' : 'Production'}
    </Badge>
  )
}

export function UpdateRingBadge({
  ring,
}: {
  readonly ring: DeviceUpdateRing | undefined
}) {
  return ring === undefined ? (
    'Not reported'
  ) : (
    <Badge tone="outline">{ringName(ring)}</Badge>
  )
}
