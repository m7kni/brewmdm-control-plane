import { useEffect, useState } from 'react'
import { listBuilderTypes } from '../mdm-declarations/builder-api'

/** Catalogue titles for the Apple types in overlap and clash evidence. */
export function useOverlapPayloadTitles(needed: boolean) {
  const [titles, setTitles] = useState<ReadonlyMap<string, string>>()
  useEffect(() => {
    if (!needed) return
    const controller = new AbortController()
    void listBuilderTypes(controller.signal).then(
      (types) => {
        if (controller.signal.aborted) return
        setTitles(
          new Map(
            types.flatMap(({ payloadType, title }) =>
              title.trim() === '' ? [] : [[payloadType, title]],
            ),
          ),
        )
      },
      () => {}, // Unknown or unavailable catalogue entries keep the Apple type.
    )
    return () => controller.abort()
  }, [needed])
  return titles
}
