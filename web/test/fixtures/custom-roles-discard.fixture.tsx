import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { CustomRolesPanel } from '../../src/features/access/CustomRolesPanel'
import '../../src/style.css'

createRoot(document.getElementById('root')!).render(
  <MemoryRouter>
    <CustomRolesPanel
      roles={[]}
      authoring={{
        grantable: ['devices.read'],
        prerequisites: {},
        api: {
          saveCustomRole: () => Promise.reject(new Error('not used')),
          retireCustomRole: () => Promise.reject(new Error('not used')),
        },
      }}
      onReload={() => {}}
      capabilityLabel={(key) => key}
    />
  </MemoryRouter>,
)
