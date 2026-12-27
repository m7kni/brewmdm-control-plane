import { useRef, useState } from 'react'

import profileLimits from '../../../../internal/mdm/enrolmentlife/profile-limits.v1.json' with { type: 'json' }

import {
  createOwnerApiClient,
  OwnerApiError,
  type MDMEnrolmentProfilePlatform,
} from '../../admin-api'
import { Button } from '../../components'
import { useCapabilities, useCapability } from '../../auth/CapabilityContext'
import { useConsoleQuery } from '../../lib/use-console-query'

const ownerApi = createOwnerApiClient()

const downloads = [
  {
    platform: 'macOS',
    label: 'Download macOS enrolment profile',
    filename: 'BrewMDM-Enrolment-macOS.mobileconfig',
  },
  {
    platform: 'iOS',
    label: 'Download iPhone/iPad enrolment profile',
    filename: 'BrewMDM-Enrolment-iPhone-iPad.mobileconfig',
  },
  {
    platform: 'tvOS',
    label: 'Download Apple TV enrolment profile',
    filename: 'BrewMDM-Enrolment-Apple-TV.mobileconfig',
  },
  {
    platform: 'visionOS',
    label: 'Download Apple Vision enrolment profile',
    filename: 'BrewMDM-Enrolment-Apple-Vision.mobileconfig',
  },
] as const satisfies readonly {
  readonly platform: MDMEnrolmentProfilePlatform
  readonly label: string
  readonly filename: string
}[]

export const challengeExpiry = `The enrolment challenge in this profile expires ${profileLimits.profileLifetimeSeconds / 60} minutes after issue.`

const failureNotice =
  'Request was not accepted. Refresh availability and authenticate again if required.'

// Issuance requires an Owner or Admin with a fresh session on the server; the server
// decides. The console only offers the downloads to a session that holds the
// identity-management capability. Each download states its challenge expiry
// beside it. By default every platform is offered; `platform` narrows the
// offer to one, which is how Add a device presents the chosen platform only.
export function MDMEnrolmentProfileDownloads({
  platform,
}: {
  readonly platform?: MDMEnrolmentProfilePlatform
} = {}) {
  const allowed = useCapability('identity.manage')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [lastDownload, setLastDownload] = useState('')
  const inFlight = useRef(false)
  if (!allowed) return null
  const offered = downloads.filter(
    (item) => platform === undefined || item.platform === platform,
  )

  const download = async (item: (typeof downloads)[number]) => {
    if (inFlight.current) return
    inFlight.current = true
    setBusy(true)
    setNotice('')
    try {
      const issued = await ownerApi.issueMDMEnrolmentProfile(item.platform)
      setLastDownload(issued.receipt.issuanceId)
      saveProfile(issued.profile, item.filename)
    } catch (error) {
      setNotice(
        error instanceof OwnerApiError && error.status === 503
          ? 'The profile service is unavailable. Check the Apple push certificate in Settings > Setup, then try again.'
          : failureNotice,
      )
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  return (
    <>
      {offered.map((item) => (
        <div key={item.platform} className="flex min-w-0 flex-col gap-1">
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => void download(item)}
          >
            {item.label}
          </Button>
          <p className="m-0 text-sm text-ink-soft">{challengeExpiry}</p>
        </div>
      ))}
      <p role="status">{notice}</p>
      <LastManualProfileRetry lastDownload={lastDownload} />
    </>
  )
}

function LastManualProfileRetry({
  lastDownload,
}: {
  readonly lastDownload: string
}) {
  const { sessionIdentity } = useCapabilities()
  const operator = (sessionIdentity as { readonly userId?: string }).userId
  const { state, reload } = useConsoleQuery({
    key: `manual-profile-retry:${operator ?? ''}:${lastDownload}`,
    load: () => ownerApi.getMDMIssuedEnrolmentProfiles(),
    missing: 'The manual profile retry time',
  })
  const [ending, setEnding] = useState(false)
  const [endNotice, setEndNotice] = useState('')
  const endKey = useRef<string | undefined>(undefined)
  const checking =
    state.status === 'loading' || ('refreshing' in state && state.refreshing)
  const refused =
    state.status === 'ready' && !state.refreshing
      ? state.data.find((profile) => profile.retryNotBefore !== undefined)
      : undefined
  const deadline = refused?.retryNotBefore
  // An Owner may end a first-enrolment hold early. The same key is reused
  // until the server answers, so a retry after an unknown outcome is applied
  // once.
  const endHold = async (issuanceId: string) => {
    if (ending) return
    setEnding(true)
    setEndNotice('')
    endKey.current ??= crypto.randomUUID()
    try {
      await ownerApi.endMDMEnrolmentHold(issuanceId, endKey.current)
      endKey.current = undefined
      setEndNotice(
        'The hold has ended. Install a freshly issued profile on the device now.',
      )
      reload()
    } catch (error) {
      const status = error instanceof OwnerApiError ? error.status : null
      const refusedNow = status !== null && status >= 400 && status < 500
      if (refusedNow) endKey.current = undefined
      setEndNotice(
        refusedNow
          ? 'The hold was not ended. It may have ended already or no longer match this profile. Refresh the retry time.'
          : 'Could not confirm that the hold ended. Refresh the retry time, then try again.',
      )
    } finally {
      setEnding(false)
    }
  }
  if (
    state.status === 'ready' &&
    !checking &&
    state.data.length === 0 &&
    !lastDownload &&
    !endNotice
  ) {
    return (
      <p>
        Download a separate profile for each device. The device appears in All
        devices after you install the profile and it checks in.
      </p>
    )
  }
  return (
    <section aria-label="Last manual profile retry">
      <h3>Last manual profile retry</h3>
      <p role="status">
        {checking ? (
          'Checking the retry time…'
        ) : deadline !== undefined ? (
          <>
            The last profile was refused. Wait until{' '}
            <time dateTime={deadline}>
              {new Date(deadline).toLocaleString(undefined, {
                dateStyle: 'medium',
                timeStyle: 'long',
              })}
            </time>
            , or end the hold now, then refresh before retrying with a freshly
            issued profile. The refused file cannot be used again.
          </>
        ) : state.status === 'error' || state.status === 'partial' ? (
          'Could not check the retry time. Refresh to try again.'
        ) : (
          'No timed hold is confirmed for your last profile. That does not mean the channel is open.'
        )}
      </p>
      <Button variant="secondary" disabled={checking} onClick={reload}>
        Refresh retry time
      </Button>
      {refused !== undefined && (
        <Button
          variant="secondary"
          disabled={checking || ending}
          onClick={() => void endHold(refused.issuanceId)}
        >
          End hold now
        </Button>
      )}
      <p role="status">{endNotice}</p>
    </section>
  )
}

function saveProfile(base64: string, filename: string) {
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++)
    bytes[index] = binary.charCodeAt(index)
  const url = URL.createObjectURL(
    new Blob([bytes], { type: 'application/x-apple-aspen-config' }),
  )
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.style.display = 'none'
  document.body.appendChild(link)
  try {
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}
