import { createContext, useContext, type RefCallback } from 'react'

/** How a page's own heading reaches the shell, so that only one is drawn. */
export const PageHeaderSlot = createContext<{
  /**
   * The shell's heading position on a section tab destination. A page anywhere
   * else keeps its heading in place.
   */
  readonly target?: HTMLDivElement | null
  /** Below the tabs, where such a page's action buttons go. */
  readonly actionsTarget?: HTMLDivElement | null
  readonly onHeader: RefCallback<HTMLElement>
} | null>(null)

/** The ref for a heading that is not a `PageHeader`. */
export function useOwnHeading() {
  return useContext(PageHeaderSlot)?.onHeader
}
