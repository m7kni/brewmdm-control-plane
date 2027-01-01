import {
  OwnerApiError,
  type MDMEnrolmentChannelRelease,
  type MDMEnrolmentRetirement,
  type MDMFleetEnrolment,
  type OwnerApiClient,
} from '../../admin-api'

export type EnrolmentLifecycleAction = 'release' | 'retire'

export type PendingLifecycleReceipt = {
  readonly action: EnrolmentLifecycleAction
  readonly enrolmentId: string
  readonly key: string
}

export async function recoverEnrolmentLifecycleReceipt(
  api: Pick<
    OwnerApiClient,
    'retireMDMEnrolment' | 'releaseMDMEnrolmentChannel'
  >,
  request: PendingLifecycleReceipt,
): Promise<string> {
  return request.action === 'retire'
    ? enrolmentRetirementSuccess(
        await api.retireMDMEnrolment(request.enrolmentId, request.key, {
          receiptOnly: true,
        }),
      )
    : enrolmentReleaseSuccess(
        await api.releaseMDMEnrolmentChannel(request.enrolmentId, request.key, {
          receiptOnly: true,
        }),
      )
}

export interface EnrolmentLifecycleAvailability {
  readonly available: boolean
  readonly reason: string | null
}

// The console knows only the enrolment's public state, so this can refuse the
// two cases it can prove (already retired, already checked out). Whether the
// channel is an ADE channel or ineligible for retirement is
// decided by the server and reported as an opaque 409.
export function enrolmentLifecycleAvailability(
  action: EnrolmentLifecycleAction,
  state: MDMFleetEnrolment['state'],
): EnrolmentLifecycleAvailability {
  if (state === 'retired')
    return {
      available: false,
      reason:
        action === 'release'
          ? 'Already retired. This record cannot be released, but the device can return with a freshly issued enrolment profile.'
          : 'Already retired. Its old identities are permanently denied. The device can be retired again only after it re-enrols.',
    }
  if (action === 'release' && state === 'checked-out')
    return {
      available: false,
      reason:
        'Already checked out. The device checked out by itself or through an earlier release, so there is nothing to release.',
    }
  return { available: true, reason: null }
}

const verb: Record<EnrolmentLifecycleAction, string> = {
  release: 'release',
  retire: 'retirement',
}

// Every answer is shown in plain words. An answer that does not settle whether
// the server applied the request (a transport failure, an unparseable body, a
// 5xx) is reported as an unknown outcome, never as "not completed". The 409
// for these routes is opaque on purpose (it must not tell a caller which
// channels exist), so the message lists the reasons the server can have and
// points at the refreshed state.
export function enrolmentLifecycleRefusal(
  action: EnrolmentLifecycleAction,
  error: unknown,
): string {
  const name = verb[action]
  const status = error instanceof OwnerApiError ? error.status : null
  if (status === 401)
    return `The ${name} was not completed because this browser session is no longer active. Sign in again with your organisation account, then retry.`
  if (status === 403)
    return `Not authorised. The ${name} needs the Owner or Admin role on a current session.`
  if (status === 409)
    return action === 'release'
      ? 'This channel cannot be released. It may already be retired, it may already be checked out, it may be an Automated Device Enrolment (ADE) channel, which is not released here (an ADE device re-enrols through ADE), or it may have changed since this page loaded. The enrolment state has been refreshed.'
      : 'This enrolment cannot be retired. It may already be retired, its enrolment history may not be eligible for retirement, or it may have changed since this page loaded. The enrolment state has been refreshed.'
  if (status === 400)
    return `The ${name} request was rejected as invalid. Refresh the enrolment and try again.`
  return `The outcome of the ${name} is unknown. The request may or may not have been applied. Use Refresh enrolment to check the enrolment's state first. Retrying sends the same request, which the server applies only once.`
}

function plural(count: number, singular: string, many: string): string {
  return `${count} ${count === 1 ? singular : many}`
}

export function enrolmentReleaseSuccess(
  result: MDMEnrolmentChannelRelease,
): string {
  const { enrolmentCount } = result.receipt
  return `Channel released. ${plural(enrolmentCount, 'enrolment was', 'enrolments were')} checked out and disabled. Install a freshly issued enrolment profile on the device to enrol it again.`
}

export function enrolmentRetirementSuccess(
  result: MDMEnrolmentRetirement,
): string {
  const { enrolmentIds, parkedCommandCount } = result.receipt
  return `Enrolment retired. Old identities for ${plural(enrolmentIds.length, 'enrolment', 'enrolments')} on this channel are permanently denied. ${plural(parkedCommandCount, 'pending command was', 'pending commands were')} parked.`
}
