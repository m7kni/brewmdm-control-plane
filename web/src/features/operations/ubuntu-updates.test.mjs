import assert from 'node:assert/strict'
import test, { after, before } from 'node:test'
import { createServer } from 'vite'

let server
let apiMod
let manifestMod

before(async () => {
  server = await createServer({
    appType: 'custom',
    server: { middlewareMode: true },
  })
  apiMod = await server.ssrLoadModule(
    '/src/features/operations/ubuntu-updates-api.ts',
  )
  manifestMod = await server.ssrLoadModule('/src/app/route-manifest.ts')
})

after(async () => {
  await server.close()
})

test('ubuntu updates routes are registered in the Activity manifest with operations.read and device-group scoping', () => {
  const listRoute = manifestMod.consoleRoutes.find(
    (route) => route.id === 'ubuntu-updates',
  )
  const detailRoute = manifestMod.consoleRoutes.find(
    (route) => route.id === 'ubuntu-update-detail',
  )
  assert.ok(listRoute)
  assert.equal(listRoute.path, '/activity/ubuntu-security-updates')
  assert.equal(listRoute.section, 'Activity')
  assert.equal(listRoute.navigation, false)
  assert.equal(listRoute.tab, 'operations')
  assert.equal(listRoute.capability, 'operations.read')
  assert.equal(listRoute.deviceGroupScoped, true)

  assert.ok(detailRoute)
  assert.equal(detailRoute.path, '/activity/ubuntu-security-updates/:runId')
  assert.equal(detailRoute.section, 'Activity')
  assert.equal(detailRoute.tab, 'operations')
  assert.equal(detailRoute.capability, 'operations.read')
  assert.equal(detailRoute.deviceGroupScoped, true)
})

test('presentation labels cover lifecycle states, refusal reasons, reboot unknown and honest fallback', () => {
  assert.deepEqual(apiMod.ubuntuStatePresentation('waiting-for-host'), {
    label: 'Waiting for host',
    tone: 'info',
  })
  assert.deepEqual(apiMod.ubuntuStatePresentation('already-installed'), {
    label: 'Already installed',
    tone: 'success',
  })
  assert.deepEqual(apiMod.ubuntuStatePresentation('outcome-unknown'), {
    label: 'Outcome unknown',
    tone: 'danger',
  })
  assert.deepEqual(apiMod.ubuntuStatePresentation('future-wire-state'), {
    label: 'future-wire-state',
    tone: 'neutral',
  })
  assert.equal(apiMod.ubuntuRebootLabel(true), 'Reboot required')
  assert.equal(apiMod.ubuntuRebootLabel(false), 'No reboot required')
  assert.equal(apiMod.ubuntuRebootLabel(null), 'Unknown')
  assert.equal(apiMod.ubuntuRebootLabel(undefined), 'Unknown')
  assert.equal(
    apiMod.ubuntuReasonLabel('requester-ended'),
    'Requester permission ended before delivery',
  )
  assert.equal(
    apiMod.ubuntuReasonLabel('package-lock-busy'),
    'Another package manager holds the APT or dpkg lock',
  )
  assert.equal(apiMod.ubuntuReasonLabel('future-reason'), 'future-reason')
})

test('API client sends Idempotency-Key on create and query parameters on list', async () => {
  const calls = []
  const client = apiMod.createUbuntuUpdatesApiClient(async (url, init) => {
    calls.push({ url, init })
    return new Response(JSON.stringify({ items: [], nextCursor: null }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  })

  await client.listRequests({
    state: 'refused',
    deviceId: '11111111-1111-4111-8111-111111111111',
    limit: 25,
  })
  assert.equal(calls.length, 1)
  assert.equal(
    calls[0].url,
    '/api/v1/ubuntu-security-updates?deviceId=11111111-1111-4111-8111-111111111111&state=refused&limit=25',
  )

  await client.createRequest(
    '11111111-1111-4111-8111-111111111111',
    'idem-key-1234',
    {
      observationId: '22222222-2222-4222-8222-222222222222',
      requestedPackages: [{ name: 'jq', architecture: 'amd64' }],
      reviewedPackages: [
        {
          name: 'jq',
          architecture: 'amd64',
          installed: '1.7.1-3build1',
          candidate: '1.7.1-3ubuntu0.24.04.1',
          component: 'universe',
          sha256: 'a'.repeat(64),
          selection: 'requested',
        },
      ],
    },
  )
  assert.equal(calls.length, 2)
  assert.equal(
    calls[1].url,
    '/api/v1/devices/11111111-1111-4111-8111-111111111111/ubuntu-security-updates',
  )
  assert.equal(calls[1].init.method, 'POST')
  assert.equal(calls[1].init.headers['Idempotency-Key'], 'idem-key-1234')
})

test('assessment freshness enforces both 7200s observation age and indexExpiresAt', () => {
  const observedAt = '2026-12-28T10:00:00Z'
  const observedMs = Date.parse(observedAt)
  const futureIndex = '2026-12-29T10:00:00Z'
  const assessment = {
    state: 'complete',
    expired: false,
    observedAt,
    indexExpiresAt: futureIndex,
  }

  // Exactly at the 7200s observation age bound: still valid.
  assert.equal(
    apiMod.isUbuntuAssessmentStale(assessment, observedMs + 7200 * 1000),
    false,
  )
  // 1ms past the 7200s observation age bound: stale even when assessment.expired is false and indexExpiresAt is in the future.
  assert.equal(
    apiMod.isUbuntuAssessmentStale(assessment, observedMs + 7200 * 1000 + 1),
    true,
  )
  // Index expiry is exclusive even when observation is recent.
  const shortIndex = {
    state: 'complete',
    expired: false,
    observedAt,
    indexExpiresAt: '2026-12-28T10:30:00Z',
  }
  assert.equal(
    apiMod.isUbuntuAssessmentStale(
      shortIndex,
      Date.parse('2026-12-28T10:30:00Z') - 1,
    ),
    false,
  )
  assert.equal(
    apiMod.isUbuntuAssessmentStale(
      shortIndex,
      Date.parse('2026-12-28T10:30:00Z'),
    ),
    true,
  )
})
