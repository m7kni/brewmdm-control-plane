import { createContext, useContext, useEffect } from 'react'
import { useLocation } from 'react-router'
import { parseDeviceRecordHref } from './device-record-addressing'
import type { DeviceRecordModel } from './device-record-model'

// The shell supplies this publisher; isolated record fixtures do not need one.
export const DeviceRecordTitle = createContext<
  ((title: string) => () => void) | null
>(null)

export function useDeviceRecordTitle({ source, id, title }: DeviceRecordModel) {
  const publish = useContext(DeviceRecordTitle)
  const { pathname } = useLocation()
  useEffect(() => {
    if (publish === null) return
    const address = parseDeviceRecordHref(pathname.replace(/\/+$/u, ''))
    if (address?.source === source && address.id === id) return publish(title)
  }, [pathname, id, source, title, publish])
}
