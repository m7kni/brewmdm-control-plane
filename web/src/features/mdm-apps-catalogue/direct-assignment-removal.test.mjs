import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { createAppsCatalogueAPI } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/apps-catalogue-api.ts',
)

const asset = {
  unitId: 'abf603d3-3d1c-4902-aa11-e07852d95653',
  adamId: '123456',
  pricingParam: 'STDQ',
}
const enrolmentId = '33333333-3333-4333-8333-333333333333'
const other = '44444444-4444-4444-8444-444444444444'
const target = { ...asset, enrolmentId }
const path = '/api/v1/mdm/apps-catalogue/assignments'
const asOf = '2026-11-28T09:00:00Z'
const preview = {
  enrolmentId,
  bundleIdentifier: 'com.example.fixture-app',
  confirmation: 'a'.repeat(64),
}

function device(id, ...flag) {
  return {
    enrolmentId: id,
    licence: 'unrecorded',
    licenceAt: null,
    request: null,
    install: null,
    ...(flag.length === 0
      ? {}
      : {
          removeOnUnassign: flag[0],
          removeOnUnenrol: flag[1] ?? false,
          automaticUpdates: flag[2] ?? 'always-on',
        }),
  }
}

test('reads the saved option only for the exact direct assignment', async () => {
  let devices = []
  const installedApps = { devices: 1, alwaysOn: 0 }
  const api = createAppsCatalogueAPI(async (url) => {
    const query = new URL(url, 'https://example.test')
    assert.equal(query.pathname, `${path}/devices`)
    assert.deepEqual(Object.fromEntries(query.searchParams), target)
    return { asOf, devices, nextAfter: null, installedApps }
  })
  const read = () => api.readDirectAssignment(asset, enrolmentId)
  assert.deepEqual(await read(), {
    asOf,
    removeOnUnassign: null,
    removeOnUnenrol: null,
    automaticUpdates: null,
    installedApps: { ...installedApps, groups: new Map() },
  })
  devices = [device(enrolmentId, false, true)]
  assert.deepEqual(await read(), {
    asOf,
    removeOnUnassign: false,
    removeOnUnenrol: true,
    automaticUpdates: 'always-on',
    installedApps: { ...installedApps, groups: new Map() },
  })
  devices = [device(enrolmentId, true, false, 'always-off')]
  assert.deepEqual(await read(), {
    asOf,
    removeOnUnassign: true,
    removeOnUnenrol: false,
    automaticUpdates: 'always-off',
    installedApps: { ...installedApps, groups: new Map() },
  })
  devices = [device(other, true)]
  await assert.rejects(read)
  devices = [device(enrolmentId, 'true')]
  await assert.rejects(read)
  devices = [device(enrolmentId, false, 'true')]
  await assert.rejects(read)
})

test('ordinary withdrawal never asks for removal; review and confirmation are separate writes', async () => {
  const writes = []
  const api = createAppsCatalogueAPI(
    () => assert.fail('expected assignment write'),
    async (url, body, status) => {
      assert.equal(url, path)
      writes.push([body, status])
      if (status === 200) return preview
      if (status === 202) {
        return { requestId: other, checksQueued: 1, skipped: 0 }
      }
    },
  )
  await api.setDeviceAssignment(asset, enrolmentId, true)
  await api.setDeviceAssignment(asset, enrolmentId, true, true)
  await api.setDeviceAssignment(asset, enrolmentId, true, undefined, true)
  await api.setDeviceAssignment(
    asset,
    enrolmentId,
    true,
    undefined,
    undefined,
    'always-off',
  )
  await api.setDeviceAssignment(
    asset,
    enrolmentId,
    false,
    true,
    true,
    'always-off',
  )
  const reviewed = await api.previewDirectRemoval(asset, enrolmentId)
  assert.deepEqual(reviewed, preview)
  assert.equal(await api.confirmDirectRemoval(asset, reviewed), other)
  assert.deepEqual(writes, [
    [{ ...target, assigned: true }, undefined],
    [{ ...target, assigned: true, removeOnUnassign: true }, undefined],
    [{ ...target, assigned: true, removeOnUnenrol: true }, undefined],
    [{ ...target, assigned: true, automaticUpdates: 'always-off' }, undefined],
    [{ ...target, assigned: false }, undefined],
    [{ ...target, assigned: false, previewRemoval: true }, 200],
    [{ ...target, assigned: false, confirmation: preview.confirmation }, 202],
  ])
})
