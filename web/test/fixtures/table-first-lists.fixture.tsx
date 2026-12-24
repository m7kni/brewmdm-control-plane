import { createRoot } from 'react-dom/client'
import {
  createMemoryRouter,
  MemoryRouter,
  RouterProvider,
  type NavigateOptions,
  type To,
  useLocation,
} from 'react-router'
import { createOwnerApiClient } from '../../src/admin-api'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { AppsBooksSetupPage } from '../../src/features/mdm-apps-locations/AppsBooksSetupPage'
import { UpgradeSafetyPage } from '../../src/features/upgrade-safety/UpgradeSafetyPage'

const options = new URLSearchParams(window.location.search)
const upgrade = options.get('view') === 'upgrade'
const owner = options.get('role') !== 'reader'
const api = createOwnerApiClient()

const route = upgrade ? '/software/upgrade-safety' : '/settings/apps-and-books'
const list = (
  <CapabilityProvider
    role={owner ? 'owner' : 'operator'}
    ownerAuthority={owner}
    sessionIdentity={{}}
    capabilities={
      upgrade ? ['policy.activate'] : owner ? ['device.approve'] : []
    }
  >
    {upgrade ? (
      <UpgradeSafetyPage />
    ) : (
      <AppsBooksSetupPage api={api.appsLocations} />
    )}
  </CapabilityProvider>
)
const root = createRoot(document.getElementById('root')!)

function AppliedSearch() {
  const { search } = useLocation()
  return (
    <output aria-label="Applied search">
      {new URLSearchParams(search).get('search')}
    </output>
  )
}

if (options.has('queueSearch')) {
  const router = createMemoryRouter(
    [
      {
        path: route,
        element: (
          <>
            {list}
            <AppliedSearch />
          </>
        ),
      },
    ],
    { initialEntries: [route] },
  )
  const navigate = router.navigate.bind(router)
  const writes: (() => Promise<void>)[] = []
  router.navigate = async (
    to: To | number | null,
    navigationOptions?: NavigateOptions,
  ) => {
    if (typeof to === 'number') return navigate(to)
    writes.push(() => navigate(to, navigationOptions))
  }
  root.render(
    <>
      <button type="button" onClick={() => void writes.shift()?.()}>
        Apply next search
      </button>
      <RouterProvider router={router} />
    </>,
  )
} else {
  root.render(<MemoryRouter initialEntries={[route]}>{list}</MemoryRouter>)
}
