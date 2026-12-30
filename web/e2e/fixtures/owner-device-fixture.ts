import appsCataloguePartial from '../../../internal/httpapi/testdata/apps-catalogue/partial.json' with { type: 'json' }
import adeList from '../../../internal/httpapi/testdata/ade-read/list.json' with { type: 'json' }
import adeDetail from '../../../internal/httpapi/testdata/ade-read/detail.json' with { type: 'json' }
import adeEndpoint from '../../../internal/httpapi/testdata/ade-read/endpoint.json' with { type: 'json' }
import adeEnrolment from '../../../internal/httpapi/testdata/ade-read/enrolment.json' with { type: 'json' }
import mdmReturnApproval from '../../../internal/httpapi/testdata/mdm-enrolment-read/approval.json' with { type: 'json' }
import mdmRebindRefusals from '../../../internal/httpapi/testdata/mdm-enrolment-read/refusals.json' with { type: 'json' }
import mdmEnrolmentList from '../../../internal/httpapi/testdata/mdm-enrolment-read/list.json' with { type: 'json' }
import mdmEnrolmentDetail from '../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json' with { type: 'json' }
import lifecycleDualPrefix from '../../../internal/httpapi/testdata/lifecycle-facts/dual-prefix.json' with { type: 'json' }
import type { DeviceSummary } from '../../src/admin-api'
import ownerDeviceContract from './owner-device-fixture.json' with { type: 'json' }

export type OwnerDeviceFixture = DeviceSummary & Record<string, unknown>

export const ownerDeviceFixture =
  ownerDeviceContract.ownerDevice as unknown as OwnerDeviceFixture
export const ownerReadResponseFixtures = {
  ...ownerDeviceContract.ownerResponses,
  'ade.list': adeList,
  'ade.detail': adeDetail,
  'ade.forDevice': adeEndpoint,
  'ade.forEnrolment': adeEnrolment,
  'appsCatalogue.read': appsCataloguePartial,
  approveMDMEnrolmentReturn: mdmReturnApproval,
  getMDMEnrolmentRebindRefusals: mdmRebindRefusals,
  getMDMEnrolments: mdmEnrolmentList,
  getMDMEnrolment: mdmEnrolmentDetail,
}
// The lifecycle API has a separate client/parser, not an admin-api registry
// operation. Keep its real HTTP/PG capture outside the exact-key fixture map.
// Test-only, normalized by TestLifecycleFactsV2MountedHTTPPersistenceAndOwnerRead.
export const lifecycleDeadlineFixture = lifecycleDualPrefix

export const ownerDeviceWireShape: {
  readonly required: readonly string[]
  readonly optional: readonly string[]
} = ownerDeviceContract.wireShape
