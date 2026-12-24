import assert from 'node:assert/strict'
import test from 'node:test'
import { createPackageDeliveryAPI } from './package-delivery-api.ts'

const itemId = '11111111-1111-4111-8111-111111111111'
const enrolmentId = '22222222-2222-4222-8222-222222222222'
const revisionId = '33333333-3333-4333-8333-333333333333'
const receipt = {
  id: '44444444-4444-4444-8444-444444444444',
  commandUuid: '55555555-5555-4555-8555-555555555555',
  manifestUrl: 'https://packages.example.test/manifest',
  bundleIdentifier: 'com.example.tool',
  expectedVersion: '1.2.3',
  state: 'pending',
  requestedAt: '2026-11-30T00:00:00Z',
}

test('catalogue install submits only the selected identities and keeps the retry key', async () => {
  const calls = []
  const api = createPackageDeliveryAPI({
    read: async () => {
      throw new Error('unexpected read')
    },
    submit: async (path, body, key) => {
      calls.push({ path, body, key })
      return receipt
    },
  })
  const key = 'synthetic-submission'
  const path = `/api/v1/mdm/package-catalogue/items/${itemId}/install`
  const latest = { enrolmentId }
  const fixed = { enrolmentId, revisionId }
  assert.deepEqual(await api.installCatalogue(itemId, latest, key), receipt)
  assert.deepEqual(await api.installCatalogue(itemId, latest, key), receipt)
  assert.deepEqual(
    await api.installCatalogue(itemId, fixed, `${key}-fixed`),
    receipt,
  )
  assert.deepEqual(calls, [
    { path, body: latest, key },
    { path, body: latest, key },
    { path, body: fixed, key: `${key}-fixed` },
  ])
})

test('an install that waits for a script has no command yet, and an ordinary one must have it', async () => {
  const waiting = {
    ...receipt,
    commandUuid: '',
    manifestUrl: '',
    state: 'waiting-for-script',
  }
  const install = (answer) =>
    createPackageDeliveryAPI({ submit: async () => answer }).installCatalogue(
      itemId,
      { enrolmentId },
      'synthetic-submission',
    )
  assert.deepEqual(await install(waiting), waiting)
  for (const invalid of [
    { ...waiting, state: 'pending' },
    { ...receipt, state: 'waiting-for-script' },
  ])
    await assert.rejects(install(invalid))
})

test('agent and Homebrew delivery posts to the agent route and parses held, declared and pending receipts strictly', async () => {
  const sha = 'a'.repeat(64)
  const request = {
    enrolmentId,
    packageUrl:
      'https://github.com/Homebrew/brew/releases/download/7.0.21/Homebrew.pkg',
    sha256: sha,
    size: 159396279,
    chunkSize: 159396279,
    chunkSHA256s: [sha],
    bundleIdentifier: 'sh.brew.homebrew',
    expectedVersion: '7.0.21',
  }
  const heldReceipt = {
    id: '44444444-4444-4444-8444-444444444444',
    route: 'declaration',
    commandUuid: null,
    declarationId: null,
    manifestUrl: 'https://packages.example.test/manifest',
    bundleIdentifier: 'sh.brew.homebrew',
    expectedVersion: '7.0.21',
    state: 'held',
    requestedAt: '2026-11-30T00:00:00Z',
  }
  const declaredReceipt = {
    ...heldReceipt,
    state: 'declared',
    declarationId: '66666666-6666-4666-8666-666666666666',
  }
  const pendingReceipt = {
    ...heldReceipt,
    route: 'command',
    state: 'pending',
    commandUuid: '55555555-5555-4555-8555-555555555555',
  }
  const calls = []
  const responses = [heldReceipt, declaredReceipt, pendingReceipt]
  const api = createPackageDeliveryAPI({
    read: async () => {
      throw new Error('unexpected read')
    },
    submit: async (path, body, key) => {
      calls.push({ path, body, key })
      return responses.shift()
    },
  })
  assert.equal(typeof api.deliverAgent, 'function')
  const key = 'synthetic-homebrew-key'
  assert.deepEqual(await api.deliverAgent(request, key), heldReceipt)
  assert.deepEqual(await api.deliverAgent(request, key), declaredReceipt)
  assert.deepEqual(await api.deliverAgent(request, key), pendingReceipt)
  assert.deepEqual(calls, [
    { path: '/api/v1/mdm/applications/agent', body: request, key },
    { path: '/api/v1/mdm/applications/agent', body: request, key },
    { path: '/api/v1/mdm/applications/agent', body: request, key },
  ])

  for (const [name, bad] of Object.entries({
    'held with declarationId': {
      ...heldReceipt,
      declarationId: '66666666-6666-4666-8666-666666666666',
    },
    'declared without declarationId': { ...heldReceipt, state: 'declared' },
    'command route with held state': { ...pendingReceipt, state: 'held' },
    'declaration route with commandUuid': {
      ...declaredReceipt,
      commandUuid: '55555555-5555-4555-8555-555555555555',
    },
    'mismatched version': { ...heldReceipt, expectedVersion: '7.0.20' },
  })) {
    const rejecting = createPackageDeliveryAPI({
      read: async () => {
        throw new Error('unexpected read')
      },
      submit: async () => bad,
    })
    await assert.rejects(
      () => rejecting.deliverAgent(request, key),
      undefined,
      name,
    )
  }
})
