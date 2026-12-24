import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { AssignmentWithdrawal } from '../../src/features/mdm-package-catalogue/CatalogueAssignmentsSection'
import { parseAssignment } from '../../src/features/mdm-package-catalogue/package-catalogue-api'
import { AssetDetails } from '../../src/features/mdm-apps-catalogue/AppsCataloguePage'
import {
  parseAppsAssignmentRead,
  createAppsCatalogueAPI,
} from '../../src/features/mdm-apps-catalogue/apps-catalogue-api'

const id = '11111111-1111-4111-8111-111111111111'
const groupId = '22222222-2222-4222-8222-222222222222'
const at = '2026-01-01T12:00:00Z'
const ownership = {
  state: 'code-owned',
  resourceKey: 'office-editor',
  sourceRevision: 'a'.repeat(40),
  bundleDigest: 'b'.repeat(64),
  receiptId: id,
  tokenId: id,
  lastApply: at,
  drift: 'in-sync',
  version: 1,
}
const asset = { unitId: id, adamId: '1234', pricingParam: 'STDQ' }
const read = parseAppsAssignmentRead({
  asOf: at,
  items: [
    {
      ...asset,
      groups: [
        {
          groupId,
          installMode: 'required',
          assignedAt: at,
          removeOnUnassign: false,
          removeOnUnenrol: false,
          automaticUpdates: 'always-on',
          ownedAssignmentId: id,
          ownership,
        },
      ],
      counts: { deployed: 0, pending: 0, failed: 0 },
    },
  ],
})
const assignment = parseAssignment({
  id,
  itemId: id,
  targetKind: 'group',
  targetId: groupId,
  versionPolicy: 'follow-approved',
  revisionId: null,
  mode: 'required',
  releaseDelayDays: 0,
  deadlineDays: 0,
  createdAt: at,
  createdByUserId: id,
  withdrawnAt: null,
  withdrawnByUserId: null,
  ownership,
})
createRoot(document.getElementById('root')!).render(
  <MemoryRouter>
    <CapabilityProvider
      role="admin"
      ownerAuthority={false}
      sessionIdentity={{}}
      capabilities={['fleet-config:apply', 'governance.read']}
    >
      {location.search === '?package' ? (
        <AssignmentWithdrawal
          assignment={assignment}
          target="group Office"
          canAssign
          busy={false}
          onWithdraw={() => {}}
          onSuspended={async () => {}}
        />
      ) : (
        <AssetDetails
          asset={asset}
          api={createAppsCatalogueAPI(async () => read)}
          onSaved={() => {}}
          assignments={{
            read,
            directory: {
              kind: 'loaded',
              directory: {
                complete: true,
                groups: [{ id: groupId, name: 'Office' }],
              },
            },
            canEdit: true,
            onOpen: () => {},
          }}
        />
      )}
    </CapabilityProvider>
  </MemoryRouter>,
)
