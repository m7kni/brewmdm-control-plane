// Mounted feature fixture. Requests settle only when the test supplies a reply.
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import ownerDeviceContract from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import type { SessionRole } from '../../auth-client'
import { CapabilityProvider } from '../../auth/CapabilityContext'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { ADEProfilesPage } from './ADEProfilesPage'
// The discard question only stacks above the drawer with the console's styles.
import '../../style.css'

const pending: {
  name: string
  resolve: (value: never) => void
  reject: (failure: ConsoleAPIError) => void
}[] = []
const request = <T,>(name: string) =>
  new Promise<T>((resolve, reject) => pending.push({ name, resolve, reject }))

Object.assign(window, {
  adeFixture: {
    active: () => pending.map(({ name }) => name),
    async settle(name: string, status: number, value: never) {
      const index = pending.findIndex((entry) => entry.name === name)
      const entry = pending[index]
      if (!entry) throw new Error(`No pending fixture request: ${name}`)
      pending.splice(index, 1)
      // Flush the promise handlers and React updates before asserting absence.
      Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true })
      try {
        await act(async () => {
          if (status < 400) entry.resolve(value)
          else entry.reject(ConsoleAPIError.fromHTTPStatus(status))
        })
      } finally {
        Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: false })
      }
    },
  },
})

createRoot(document.getElementById('root')!).render(
  <MemoryRouter>
    <CapabilityProvider
      role={ownerDeviceContract.authResponses.getSession.role as SessionRole}
      ownerAuthority={
        ownerDeviceContract.authResponses.getSession.ownerAuthority
      }
      sessionIdentity={{}}
      capabilities={['fleet.read', 'mdm.ade.manage']}
    >
      <ADEProfilesPage
        api={{
          list: () => request('profiles'),
          releases: () => Promise.resolve([{ osMajor: 27, osMinor: 2 }]),
          retire: () => request('retire'),
          options: (_platform, major, minor) =>
            request(`panes-${major}.${minor}`),
          change: (id) => request(`result-${id}`),
          define: () => request('define'),
          // The currentness cases do not use the backup restore flow.
          reviewBackup: () => {
            throw new Error(
              'Unexpected backup review in the ADE currentness fixture',
            )
          },
          restoreDefinition: () => {
            throw new Error(
              'Unexpected definition restore in the ADE currentness fixture',
            )
          },
          setDefault: () => request('set-default'),
          assign: () => request('assign'),
        }}
        ade={{ list: (cursor) => request(cursor ?? 'devices') }}
      />
    </CapabilityProvider>
  </MemoryRouter>,
)
