import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { createUpgradeSafetyApi } = await server.ssrLoadModule(
  '/src/features/upgrade-safety/upgrade-safety-api.ts',
)
test.after(() => server.close())

const report = {
  deferralId: '10000000-0000-4000-8000-000000000001',
  deviceId: '20000000-0000-4000-8000-000000000001',
  deviceName: 'Example device',
  packageKind: 'formula',
  packageIdentity: 'homebrew/core/hello',
  targetVersion: '2.0',
  state: 'deferred-blocking-process',
  deadlineAt: '2026-10-04T12:00:00Z',
  deadlineDisposition: 'not-reached',
  deferralCount: 1,
  blockingProcessEvidence: 'present',
  offerLeaseElapsed: true,
  acceptedAt: '2026-10-01T12:00:00.123456Z',
}

function fixture(value) {
  return createUpgradeSafetyApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path, request) => {
      assert.equal(path, '/api/v1/policy/upgrade-deferrals')
      assert.equal(request.method, 'GET')
      assert.equal(request.credentials, 'same-origin')
      assert.deepEqual(request.headers, { 'X-CSRF-Token': 'fixture' })
      return Response.json(value)
    },
  })
}

const asOf = '2026-10-03T12:00:00Z'

test('the report read keeps process evidence separate from ordinary lease expiry', async () => {
  const page = {
    items: [
      report,
      {
        ...report,
        deferralId: '10000000-0000-4000-8000-000000000002',
        state: 'detection-unavailable',
        deadlineAt: null,
        blockingProcessEvidence: 'detection-unavailable',
        offerLeaseElapsed: false,
      },
      {
        ...report,
        deferralId: '10000000-0000-4000-8000-000000000003',
        state: 'deferred-quiet-hours',
        deadlineAt: null,
        blockingProcessEvidence: 'not-known',
        offerLeaseElapsed: null,
      },
    ],
    truncated: true,
    asOf,
  }
  assert.deepEqual(await fixture(page).deferrals(), page)
  const empty = { items: [], truncated: false, asOf }
  assert.deepEqual(await fixture(empty).deferrals(), empty)
})

test('the report read refuses unknown keys, states and malformed deadlines', async () => {
  const { deadlineAt: _deadlineAt, ...missingDeadline } = report
  for (const value of [
    { items: [], truncated: false, extra: true, asOf },
    { items: [], truncated: false },
    { items: [], truncated: false, asOf: '2026-02-30T12:00:00Z' },
    ...[
      missingDeadline,
      { ...report, blocker: 'unexpected' },
      { ...report, state: 'succeeded' },
      { ...report, deadlineAt: '2026-02-30T12:00:00Z' },
      { ...report, deadlineAt: 1800000000 },
      { ...report, deadlineAt: null, deadlineDisposition: 'forced' },
      { ...report, deferralCount: 1.5 },
      { ...report, blockingProcessEvidence: 'none' },
      { ...report, offerLeaseElapsed: 'false' },
    ].map((item) => ({ items: [item], truncated: false, asOf })),
  ]) {
    await assert.rejects(
      fixture(value).deferrals(),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
})
