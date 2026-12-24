import { useEffect, useState } from 'react'
import { createOwnerApiClient, OwnerApiError } from '../../admin-api'
import type { CustomAttributeValue } from './custom-attributes-api'

// Match the existing console budget for a secondary fleet lookup.
const maximumPages = 10
const noNames: ReadonlyMap<string, string> = new Map()
const uuid = /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/iu

interface DeviceNamesRead {
  readonly values: readonly CustomAttributeValue[]
  readonly session: object
  readonly names: ReadonlyMap<string, string>
}

/** Reported values belong to agent endpoints, never to MDM enrolment IDs. */
export function useValueDeviceNames(
  values: readonly CustomAttributeValue[] | null,
  session: object,
): ReadonlyMap<string, string> {
  const [result, setResult] = useState<DeviceNamesRead | null>(null)
  useEffect(() => {
    if (values === null || values.length === 0) return
    const reported = values
    const pending = new Set(reported.map(({ deviceId }) => deviceId))
    const api = createOwnerApiClient()
    let active = true
    async function load() {
      const names = new Map<string, string>()
      let cursor: string | undefined
      try {
        for (let page = 0; active && page < maximumPages; page += 1) {
          const { items, nextCursor } = await api.listDevices({ cursor })
          for (const device of items) {
            if (!pending.delete(device.id)) continue
            for (const candidate of [
              device.deviceName,
              device.name,
              device.logicalName,
            ]) {
              const name = candidate?.trim()
              if (name && !uuid.test(name)) {
                names.set(device.id, name)
                break
              }
            }
          }
          if (pending.size === 0 || nextCursor === null) break
          cursor = nextCursor
        }
      } catch (error) {
        // Keep earlier pages after a partial read, but not after a refusal.
        if (
          error instanceof OwnerApiError &&
          (error.status === 401 || error.status === 403)
        )
          names.clear()
      }
      if (active) setResult({ values: reported, session, names })
    }
    void load()
    return () => {
      active = false
    }
  }, [session, values])
  return result !== null &&
    result.values === values &&
    result.session === session
    ? result.names
    : noNames
}
