import { buttonVariants, cn } from '@m7kni/ui'

type ActionOptions = Parameters<typeof buttonVariants>[0]

/**
 * The published button classes for a trigger or link that cannot render the
 * Button itself. The bare variants leave both a transparent and a strong
 * border colour on an outline button, and the transparent one wins; merging
 * them the way the published Button does keeps the strong border.
 */
export function actionClassName(options?: ActionOptions): string {
  return cn(buttonVariants(options))
}
