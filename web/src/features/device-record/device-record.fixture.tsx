// Synthetic isolated browser fixture, not production routing.
import { createRoot } from 'react-dom/client'
import {
  MemoryRouter,
  Route,
  Routes,
  useLocation,
  useNavigationType,
  useParams,
} from 'react-router'
import { DeviceRecordFrame } from './DeviceRecordFrame'
import type { DeviceRecordSource } from './device-record-addressing'
import { createDeviceRecordModel } from './device-record-model'

function Record({ source }: { readonly source: DeviceRecordSource }) {
  const { id = '' } = useParams()
  const location = useLocation()
  const navigationType = useNavigationType()
  return (
    <>
      <DeviceRecordFrame
        model={createDeviceRecordModel({
          source,
          id,
          title: 'Fixture device',
          subtitle: 'Synthetic record',
          platform: 'ipados',
          facts: [{ id: 'serial', label: 'Serial', value: 'S1', priority: 1 }],
        })}
        renderTab={(tab) => <p data-testid="body">{tab}</p>}
      />
      <output data-testid="location">
        {location.pathname + location.search + location.hash}
      </output>
      <output data-testid="navigation">{navigationType}</output>
      <output data-testid="state">{JSON.stringify(location.state)}</output>
    </>
  )
}

const entry = new URLSearchParams(window.location.search).get('entry') ?? '/'

createRoot(document.getElementById('root')!).render(
  <MemoryRouter initialEntries={[{ ...parseEntry(entry), state: 'kept' }]}>
    <Routes>
      <Route path="/devices/:id" element={<Record source="agent" />} />
      <Route
        path="/devices/enrolments/:id"
        element={<Record source="enrolment" />}
      />
      <Route
        path="/devices/automated/:id"
        element={<Record source="automated" />}
      />
    </Routes>
  </MemoryRouter>,
)

function parseEntry(value: string) {
  const url = new URL(value, 'http://fixture.invalid')
  return { pathname: url.pathname, search: url.search, hash: url.hash }
}
