import { ownerReadResponseFixtures } from '../../e2e/fixtures/owner-device-fixture.ts'

// Both directions of one synthetic Mac pairing. The lightweight identity
// lookup is distinct from the inventory and declarative facts request.
export function verifiedMacResponse(url, deviceId, enrolmentId) {
  if (
    url.pathname === '/api/v1/devices/' + deviceId + '/mdm' &&
    url.searchParams.get('view') === 'identity'
  )
    return { deviceId, enrolmentId }
  if (url.pathname !== '/api/v1/mdm/enrolments/' + enrolmentId) return undefined
  const detail = ownerReadResponseFixtures.getMDMEnrolment
  const enrolment = {
    ...detail.enrolment,
    enrolmentId,
    platform: 'macos',
    modelFamily: 'Mac',
    correlation: 'verified',
  }
  return url.searchParams.get('view') === 'eligibility'
    ? {
        enrolment,
        actions: detail.actions,
        lostMode: null,
        verifiedAgentDeviceId: deviceId,
      }
    : {
        ...detail,
        enrolment,
        installedApplications: null,
        lostMode: null,
        settingsCommands: null,
      }
}
