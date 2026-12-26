import type { ConsoleReadOptions } from '../../lib/console-poll.ts'
import type { MDMDeviceRead, OwnerApiClient } from '../../admin-api.ts'
import { ConsoleAPIError } from '../../lib/console-api-error.ts'

export async function loadDeviceMDMIdentity(
  client: Pick<OwnerApiClient, 'getDeviceMDM'>,
  deviceId: string,
  options?: ConsoleReadOptions,
): Promise<string | null> {
  const read = await missingDeviceMDMAsNull(
    client.getDeviceMDM(deviceId, options),
  )
  return read === null ? null : correlatedMDMEnrolmentId(read.mdm)
}

export async function loadBulkDeviceMDMIdentity(
  client: Pick<OwnerApiClient, 'getDeviceMDMIdentity'>,
  deviceId: string,
): Promise<string | null> {
  const read = await missingDeviceMDMAsNull(
    client.getDeviceMDMIdentity(deviceId),
  )
  return read?.enrolmentId ?? null
}

function missingDeviceMDMAsNull<T>(read: Promise<T>): Promise<T | null> {
  return read.catch((error: unknown) => {
    // Only the identity read's explicit HTTP 404 means MDM is unavailable.
    // Configuration reads and all other failures retain the page's error path.
    if (
      error instanceof Error &&
      'failure' in error &&
      error.failure instanceof ConsoleAPIError &&
      error.failure.cause.kind === 'http-status' &&
      error.failure.cause.status === 404
    )
      return null
    throw error
  })
}

export function correlatedMDMEnrolmentId(
  mdm: MDMDeviceRead['mdm'],
): string | null {
  const channels = mdm.declarative.channels.filter(
    (channel) => channel.channel === 'device',
  )
  // Use only the persisted correlated device channel. Neither a fleet UUID
  // nor the first (possibly user) channel is an enrolment identity.
  const correlated = mdm.correlation?.status === 'verified'
  return mdm.status === 'observed' &&
    correlated &&
    mdm.declarative.status === 'observed' &&
    channels.length === 1
    ? channels[0]!.enrolmentId
    : null
}
