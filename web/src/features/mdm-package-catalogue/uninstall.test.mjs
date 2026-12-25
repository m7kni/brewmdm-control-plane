import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { macRequestStateText } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/assignment-presentation.ts',
)
const { createPackageCatalogueAPI } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/package-catalogue-api.ts',
)

const itemId = '22222222-2222-4222-8222-222222222222'
const enrolmentId = '33333333-3333-4333-8333-333333333333'
const asked = {
  id: '44444444-4444-4444-8444-444444444444',
  kind: 'uninstall',
  enrolmentId,
  revisionId: '55555555-5555-4555-8555-555555555555',
  targetVersion: '1.2.3',
  selfService: false,
  state: 'waiting-for-script',
  requestedAt: '2026-12-23T10:00:00Z',
  endedAt: null,
  scripts: [],
}

test('an uninstall names one Mac and accepts only an answer for that Mac', async () => {
  const calls = []
  const uninstall = (answer) =>
    createPackageCatalogueAPI({
      submit: async (...call) => {
        calls.push(call)
        return answer
      },
    }).uninstallFromMac(itemId, enrolmentId)
  assert.deepEqual(await uninstall(asked), asked)
  assert.deepEqual(calls, [
    [
      `/api/v1/mdm/package-catalogue/items/${itemId}/uninstall`,
      { enrolmentId },
      [202],
    ],
  ])
  for (const wrong of [
    { ...asked, kind: 'install' },
    { ...asked, enrolmentId: itemId },
    { ...asked, state: 'done' },
  ])
    await assert.rejects(uninstall(wrong))
})

test('only an uninstall that inventory proved reads as removed', () => {
  assert.match(macRequestStateText({ ...asked, state: 'done' }), /^Removed/)
  for (const state of ['waiting', 'still-installed', 'expired'])
    assert.doesNotMatch(macRequestStateText({ ...asked, state }), /removed/i)
})

test('readMacRequests preserves optional Mac names and serial numbers', async () => {
  const named = {
    ...asked,
    deviceName: 'Studio Mac',
    logicalName: 'Build Studio',
    modelName: 'Mac Studio',
    serialNumber: 'SYNTH-MAC-106',
  }
  const unnamed = {
    ...asked,
    id: '66666666-6666-4666-8666-666666666666',
    enrolmentId: '77777777-7777-4777-8777-777777777777',
    deviceName: null,
    logicalName: null,
    modelName: null,
    serialNumber: null,
  }
  const read = (items) =>
    createPackageCatalogueAPI({
      read: async () => ({ items }),
    }).readMacRequests(itemId)
  assert.deepEqual(await read([named, unnamed, asked]), [named, unnamed, asked])
  for (const invalid of [
    { ...named, deviceName: 42 },
    { ...named, serialNumber: false },
  ])
    await assert.rejects(read([invalid]))
})
