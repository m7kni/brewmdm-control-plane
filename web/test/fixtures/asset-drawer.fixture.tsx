import { createRoot } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router'
import partial from '../../../internal/httpapi/testdata/apps-catalogue/partial.json'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { UnsavedChangesGuard } from '../../src/components/unsaved-changes-guard'
import { createAppsCatalogueAPI } from '../../src/features/mdm-apps-catalogue/apps-catalogue-api'
import { AppsCataloguePage } from '../../src/features/mdm-apps-catalogue/AppsCataloguePage'
import '../../src/style.css'

const unitId = partial.libraries[0]!.unitId
const assignments = {
  asOf: '2026-11-28T09:00:00Z',
  items: [
    {
      unitId,
      adamId: 'opaque-id',
      pricingParam: 'STDQ',
      groups: [
        {
          groupId: '33333333-3333-4333-8333-333333333333',
          installMode: 'required',
          assignedAt: '2026-11-27T09:00:00Z',
          removeOnUnassign: false,
          removeOnUnenrol: false,
          automaticUpdates: 'always-on',
        },
      ],
      counts: { deployed: 0, pending: 0, failed: 0 },
    },
  ],
}
const api = createAppsCatalogueAPI(
  async (path) => {
    if (path.startsWith('/api/v1/mdm/apps-catalogue/assignments/devices'))
      return {
        asOf: assignments.asOf,
        devices: [],
        nextAfter: null,
        installedApps: {
          devices: 5,
          alwaysOn: 3,
          groups: [
            {
              groupId: assignments.items[0]!.groups[0]!.groupId,
              devices: 3,
              alwaysOn: 3,
            },
          ],
        },
      }
    if (path.startsWith('/api/v1/mdm/apps-catalogue/assignments'))
      return assignments
    return partial
  },
  async (_path, body) => {
    document.body.dataset.saved = JSON.stringify(body)
  },
)
const router = createMemoryRouter(
  [
    {
      path: '/library/apps',
      element: (
        <>
          <UnsavedChangesGuard />
          <AppsCataloguePage api={api} />
        </>
      ),
    },
  ],
  {
    initialEntries: [
      `/library/apps?unit=${unitId}&asset=opaque-id&pricing=STDQ`,
    ],
  },
)

createRoot(document.getElementById('root')!).render(
  <CapabilityProvider
    role="owner"
    ownerAuthority
    sessionIdentity={{}}
    capabilities={['fleet.read', 'operations.create']}
  >
    <RouterProvider router={router} />
  </CapabilityProvider>,
)
