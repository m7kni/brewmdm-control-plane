import { Badge } from '../components'

export type EndpointUpdateVariant = 'test' | 'production'

export function EndpointUpdateVariantBadge({
  variant,
}: {
  readonly variant: EndpointUpdateVariant
}) {
  return (
    <Badge tone={variant === 'test' ? 'warn' : 'neutral'}>
      {variant === 'test' ? 'Test device' : 'Production'}
    </Badge>
  )
}
