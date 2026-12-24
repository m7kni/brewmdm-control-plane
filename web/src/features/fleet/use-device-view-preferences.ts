import { useRef, useState } from 'react'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  browserDevicePreferencesReviewed,
  markBrowserDevicePreferencesReviewed,
  readColumnPreference,
  readSavedViews,
} from './all-devices-model'
import {
  deviceViewPreferencesAPI,
  type DeviceViewPreferences,
} from './device-view-preferences'

export function useDeviceViewPreferences(
  epoch: number,
  operator: string | null,
  canRead: boolean,
  canShare: boolean,
) {
  const key = JSON.stringify([epoch, operator, canRead, canShare])
  const read = useConsoleQuery({
    key,
    load: (signal) =>
      canRead && operator !== null
        ? deviceViewPreferencesAPI.read(signal)
        : Promise.resolve(null),
  })
  const preferences = read.state.status === 'ready' ? read.state.data : null
  const [reviewed, setReviewed] = useState<string | null>(null)
  const [mutation, setMutation] = useState<{
    readonly key: string
    readonly busy: boolean
    readonly notice: string
  } | null>(null)
  const writing = useRef<string | null>(null)
  const browser =
    operator === null ||
    reviewed === operator ||
    browserDevicePreferencesReviewed(operator)
      ? null
      : {
          views: readSavedViews(operator),
          columns: readColumnPreference(operator),
        }
  const busy =
    (mutation?.key === key && mutation.busy) ||
    (read.state.status === 'ready' && read.state.refreshing)
  const unavailable =
    read.state.status === 'error' || read.state.status === 'partial'

  function reviewBrowser() {
    if (operator === null) return
    markBrowserDevicePreferencesReviewed(operator)
    setReviewed(operator)
  }

  async function save(next: Pick<DeviceViewPreferences, 'columns' | 'views'>) {
    if (preferences === null || busy || writing.current === key) return false
    writing.current = key
    const pending = { key, busy: true, notice: '' }
    setMutation(pending)
    let notice = ''
    try {
      await deviceViewPreferencesAPI.save(preferences, next)
      read.reload()
      return true
    } catch (error) {
      const cause = toConsoleAPIError(error)?.cause
      if (cause?.kind === 'http-status' && cause.status === 409) {
        notice =
          'Preferences changed in another browser. Review the latest version and try again.'
        read.reload()
      } else if (
        cause?.kind === 'http-status' &&
        (cause.status === 401 || cause.status === 403)
      ) {
        notice = 'You no longer have access to change these preferences.'
        read.reload()
      } else {
        notice =
          'Preferences were not saved. Try a shorter view or fewer saved views, or try again later.'
      }
      return false
    } finally {
      if (writing.current === key) writing.current = null
      setMutation((current) =>
        current === pending ? { key, busy: false, notice } : current,
      )
    }
  }

  return {
    preferences,
    browser:
      browser !== null && (browser.columns !== null || browser.views.length > 0)
        ? browser
        : null,
    reviewBrowser,
    canShare: canShare && preferences?.canShare === true,
    busy,
    unavailable,
    reload: read.reload,
    notice: mutation?.key === key ? mutation.notice : '',
    save,
  }
}
