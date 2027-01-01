import { useCallback, useEffect, useRef, useState } from 'react'
import {
  createOwnerApiClient,
  type MDMFleetEnrolmentDetail,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { useConsolePoll } from '../../lib/use-console-poll'

const api = createOwnerApiClient()
type Source = 'agent' | 'enrolment'

type Link =
  | { readonly kind: 'unmatched' | 'uncertain' }
  | {
      readonly kind: 'verified'
      readonly deviceId: string
      readonly mdm: MDMFleetEnrolmentDetail
    }

function activeMac(detail: MDMFleetEnrolmentDetail['enrolment']) {
  return (
    detail.platform === 'macos' &&
    detail.enrolmentType === 'device' &&
    detail.state === 'active'
  )
}

async function readLink(
  source: Source,
  id: string,
  options: ConsoleReadOptions,
): Promise<Link> {
  const forward =
    source === 'agent' ? await api.getDeviceMDMIdentity(id, options) : null
  const enrolmentId = source === 'enrolment' ? id : forward?.enrolmentId
  if (!enrolmentId) return { kind: 'unmatched' }
  const reverse = await api.getMDMEnrolment(enrolmentId, {
    ...options,
    view: 'eligibility',
  })
  const deviceId = reverse.verifiedAgentDeviceId
  if (!deviceId || !activeMac(reverse.enrolment)) return { kind: 'uncertain' }
  const identity =
    forward ?? (await api.getDeviceMDMIdentity(deviceId, options))
  if (identity.deviceId !== deviceId || identity.enrolmentId !== enrolmentId)
    return { kind: 'uncertain' }
  const mdm = await api.getMDMEnrolment(enrolmentId, options)
  if (!activeMac(mdm.enrolment) || mdm.enrolment.correlation !== 'verified')
    return { kind: 'uncertain' }
  return { kind: 'verified', deviceId, mdm }
}

/** Join only the current reads for the current route and session. */
export function useVerifiedDeviceWorkspace(
  source: Source,
  id: string | undefined,
  currentRecord: object | null,
  reviewVisit?: string,
) {
  const { sessionIdentity } = useCapabilities()
  const visit = useRef(0)
  const [result, setResult] = useState<{
    source: Source
    id: string
    session: object
    record: object
    reviewVisit?: string
    link: Link
  } | null>(null)
  const read = useCallback(
    async (options: ConsoleReadOptions) => {
      if (id === undefined || currentRecord === null) return
      const request = ++visit.current
      const link = await readLink(source, id, options).catch((): Link => ({
        kind: 'uncertain',
      }))
      if (request === visit.current)
        setResult({
          source,
          id,
          session: sessionIdentity,
          record: currentRecord,
          reviewVisit,
          link,
        })
    },
    [source, id, sessionIdentity, currentRecord, reviewVisit],
  )
  useEffect(() => {
    const invalidate = () => {
      visit.current++
    }
    void read({})
    return invalidate
  }, [read])
  useConsolePoll(read, id !== undefined && currentRecord !== null)
  return result?.source === source &&
    result.id === id &&
    result.session === sessionIdentity &&
    result.reviewVisit === reviewVisit &&
    result.record === currentRecord
    ? result.link
    : null
}
