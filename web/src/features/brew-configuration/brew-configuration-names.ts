import { useEffect, useState } from 'react'

import { createOwnerApiClient } from '../../admin-api'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'

/** The most list pages read to resolve names; a larger fleet shows an ID. */
const maximumPages = 10

const noNames: ReadonlyMap<string, string> = new Map()

/**
 * Names for endpoint and saved-group identifiers. A name is presentation only:
 * a failed or partial read leaves the identifier showing, and never hides the
 * configuration facts the page reads separately.
 */
export function useEndpointNames(needed = true): ReadonlyMap<string, string> {
  const [names, setNames] = useState(noNames)
  useEffect(() => {
    if (!needed) return
    let active = true
    async function load() {
      const found = new Map<string, string>()
      let cursor: string | null = null
      for (let pages = 0; pages < maximumPages && active; pages += 1) {
        const page = await createOwnerApiClient().listDevices(
          cursor === null ? undefined : { cursor },
        )
        for (const device of page.items) found.set(device.id, device.name)
        cursor = page.nextCursor
        if (cursor === null) break
      }
      if (active) setNames(found)
    }
    void load().catch(() => undefined)
    return () => {
      active = false
    }
  }, [needed])
  return needed ? names : noNames
}

export function useGroupNames(needed = true): ReadonlyMap<string, string> {
  const [names, setNames] = useState(noNames)
  useEffect(() => {
    if (!needed) return
    let active = true
    async function load() {
      const found = new Map<string, string>()
      let cursor: string | null = null
      for (let pages = 0; pages < maximumPages && active; pages += 1) {
        const page = await createDeviceGroupsAPI().list(
          cursor === null ? undefined : { cursor },
        )
        for (const group of page.items) found.set(group.id, group.name)
        cursor = page.nextCursor
        if (cursor === null) break
      }
      if (active) setNames(found)
    }
    void load().catch(() => undefined)
    return () => {
      active = false
    }
  }, [needed])
  return names
}
