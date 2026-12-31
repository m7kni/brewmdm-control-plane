import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { brewfileActivationBlastRadius } = await server.ssrLoadModule(
  '/src/features/brewfiles/BrewfilesPage.tsx',
)

test.after(async () => {
  await server.close()
})

test('Brewfile activation names the configured target as its blast radius', () => {
  assert.equal(
    brewfileActivationBlastRadius({
      targetGroup: null,
      targetDeviceId: null,
    }),
    'the entire fleet, including new devices that converge through the active signed baseline',
  )
  assert.equal(
    brewfileActivationBlastRadius({
      targetGroup: null,
      targetDeviceId: '11111111-1111-4111-8111-111111111111',
    }),
    '1 device (11111111-1111-4111-8111-111111111111)',
  )
  assert.equal(
    brewfileActivationBlastRadius({
      targetGroup: {
        groupId: '22222222-2222-4222-8222-222222222222',
        revision: 7,
        priority: 10,
      },
      targetDeviceId: null,
    }),
    'saved group 22222222-2222-4222-8222-222222222222 at revision 7',
  )
})

test('named Brewfile targets retain their exact identifiers and pinned revisions', () => {
  const groups = new Map([['group-key', 'Pilot ring']])
  const devices = new Map([['device-key', 'Lab desktop']])
  assert.equal(
    brewfileActivationBlastRadius(
      {
        targetGroup: { groupId: 'group-key', revision: 3, priority: 2 },
        targetDeviceId: null,
      },
      groups,
      devices,
    ),
    'saved group Pilot ring (group-key) at revision 3',
  )
  assert.equal(
    brewfileActivationBlastRadius(
      { targetGroup: null, targetDeviceId: 'device-key' },
      groups,
      devices,
    ),
    '1 device Lab desktop (device-key)',
  )
})
