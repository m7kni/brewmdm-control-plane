import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { CatalogueAssignmentsSection } from '../../src/features/mdm-package-catalogue/CatalogueAssignmentsSection'
import {
  createPackageCatalogueAPI,
  type CatalogueAssignmentStatus,
  type PackageCatalogueAPI,
} from '../../src/features/mdm-package-catalogue/package-catalogue-api'

const itemId = '00000000-0000-4000-8000-000000000000'
const enrolmentId = (row: number) => `00000000-0000-4000-8000-00000000000${row}`

function statusPage(row: number, hasMore = false): CatalogueAssignmentStatus {
  return {
    itemId,
    delivery: 'unavailable',
    targets: [
      {
        enrolmentId: enrolmentId(row),
        assignmentIds: [],
        desired: null,
        state: 'no-approved-revision',
        verifiedBy: null,
        ineligibleReason: null,
        observation: { state: 'unknown', version: null, observedAt: null },
        latestAttempt: null,
        desiredAttempts: 0,
        retryable: false,
      },
    ],
    nextAfter: hasMore ? enrolmentId(row) : null,
  }
}

const refreshed = Promise.withResolvers<CatalogueAssignmentStatus>()
const olderPage = Promise.withResolvers<CatalogueAssignmentStatus>()
let firstRead = true
const unavailable = async (): Promise<never> => {
  throw new Error('No transport in the status fixture')
}
const api: PackageCatalogueAPI = {
  ...createPackageCatalogueAPI({
    read: unavailable,
    readBlob: unavailable,
    submit: unavailable,
    upload: unavailable,
    multipart: unavailable,
  }),
  readAssignments: async () => ({ items: [], truncated: false }),
  async readStatus(_item, after) {
    if (after === enrolmentId(1)) return olderPage.promise
    if (after === enrolmentId(3)) return statusPage(4)
    if (after !== undefined) throw new Error('Unexpected status cursor')
    if (!firstRead) return refreshed.promise
    firstRead = false
    return statusPage(1, true)
  },
}

createRoot(document.getElementById('root')!).render(
  <MemoryRouter>
    <CatalogueAssignmentsSection
      api={api}
      itemId={itemId}
      itemName="Fixture package"
      targetBundleIdentifier="com.example.fixture"
      curatedTitles={[]}
      revisions={[]}
      canAssign={false}
    />
    <button
      type="button"
      onClick={() => refreshed.resolve(statusPage(3, true))}
    >
      Release refreshed status
    </button>
    <button type="button" onClick={() => olderPage.resolve(statusPage(2))}>
      Release earlier page
    </button>
  </MemoryRouter>,
)
