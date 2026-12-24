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
