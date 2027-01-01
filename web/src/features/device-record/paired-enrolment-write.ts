import { useCallback, useLayoutEffect, useRef } from 'react'
import { OwnerApiError, type OwnerApiClient } from '../../admin-api'
import { ConsoleAPIError } from '../../lib/console-api-error'

export const unverifiedPairMessage =
  'The MDM connection could not be verified. Refresh the device before trying again.'

export type EnrolmentQueueRequests = Map<
  string,
  { readonly key: string; uncertain: boolean; inFlight: boolean }
>

export class UnverifiedEnrolmentPair extends OwnerApiError {
  constructor() {
    super(409, ConsoleAPIError.fromHTTPStatus(409))
  }
}

export async function submitForCurrentEnrolmentPair<T>(
  {
    api,
    deviceId,
    enrolmentId,
    isCurrent,
    requiredAction,
    readAgentEnrolment = async () => {
      const identity = await api.getDeviceMDMIdentity(deviceId)
      return identity.deviceId === deviceId ? identity.enrolmentId : null
    },
  }: {
    readonly api: Pick<
      OwnerApiClient,
      'getDeviceMDMIdentity' | 'getMDMEnrolment'
    >
    readonly deviceId: string
    readonly enrolmentId: string
    readonly isCurrent: () => boolean
    readonly requiredAction?: string
    readonly readAgentEnrolment?: () => Promise<string | null>
  },
  submit: () => Promise<T>,
): Promise<T> {
  if (!isCurrent()) throw new UnverifiedEnrolmentPair()
  const [forward, reverse] = await Promise.all([
    readAgentEnrolment().catch(() => null),
    api.getMDMEnrolment(enrolmentId, { view: 'eligibility' }).catch(() => null),
  ])
  if (
    !isCurrent() ||
    forward !== enrolmentId ||
    reverse?.enrolment.enrolmentId !== enrolmentId ||
    reverse.verifiedAgentDeviceId !== deviceId ||
    reverse.enrolment.state !== 'active' ||
    (requiredAction !== undefined &&
      !reverse.actions.some(
        ({ action, available }) => action === requiredAction && available,
      ))
  )
    throw new UnverifiedEnrolmentPair()
  return submit()
}

export function isUncertainLifecycleResult(error: unknown) {
  return (
    !(error instanceof OwnerApiError) ||
    ![400, 401, 403, 409, 429].includes(error.status ?? 0)
  )
}

export function usePairedEnrolmentSubmit(
  api: OwnerApiClient,
  agentId: string | undefined,
  enrolmentId: string | undefined,
  session: object,
  verified: boolean | undefined,
) {
  const binding = useRef<{
    session: object
    agentId: string
    enrolmentId: string
  } | null>(null)
  useLayoutEffect(() => {
    if (!verified || agentId === undefined || enrolmentId === undefined) return
    binding.current = { session, agentId, enrolmentId }
    return () => {
      binding.current = null
    }
  }, [agentId, enrolmentId, session, verified])

  return useCallback(
    <T>(
      write: () => Promise<T>,
      target = enrolmentId,
      requiredAction?: string,
    ) => {
      const current = binding.current
      if (agentId === undefined || enrolmentId === undefined)
        return Promise.reject(new UnverifiedEnrolmentPair())
      return submitForCurrentEnrolmentPair(
        {
          api,
          deviceId: agentId,
          enrolmentId,
          requiredAction,
          isCurrent: () =>
            current?.session === session &&
            current.agentId === agentId &&
            current.enrolmentId === enrolmentId &&
            current === binding.current &&
            target === enrolmentId,
        },
        write,
      )
    },
    [agentId, api, enrolmentId, session],
  )
}
