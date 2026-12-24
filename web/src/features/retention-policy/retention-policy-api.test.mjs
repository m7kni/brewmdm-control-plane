import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/retention-policy/retention-policy-api.ts',
)

test.after(async () => {
  await server.close()
})

const classes = [
  'raw-inventory-evidence',
  'command-output',
  'normalized-inventory-history',
  'audit-events',
  'transient-auth-device-state',
  'operation-delivery-attempts',
  'operations',
  'command-analytics',
  'endpoint-log-diagnostic',
  'endpoint-log-audit',
]

function responsePolicy() {
  return {
    policy: {
      revision: 3,
      updatedAt: '2026-08-28T00:00:00Z',
      items: classes.map((retentionClass) => ({
        class: retentionClass,
        displayName: retentionClass.replaceAll('-', ' '),
        retentionDays:
          retentionClass === 'normalized-inventory-history'
            ? null
            : retentionClass === 'audit-events'
              ? 365
              : 30,
        minimumDays: retentionClass === 'audit-events' ? 365 : 1,
        maximumDays: 36500,
        auditFloorDays: retentionClass === 'audit-events' ? 365 : 0,
        unboundedAllowed: true,
      })),
    },
  }
}

test('stated retention API reads with CSRF and parses the closed policy', async () => {
  const calls = []
  const client = api.createStatedRetentionPolicyApi({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (...args) => {
      calls.push(args)
      return new Response(
        JSON.stringify({ ...responsePolicy(), writeAvailable: true }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        },
      )
    },
  })
  const { policy, writeAvailable } = await client.current()
  assert.equal(writeAvailable, true)
  assert.equal(policy.items.length, 10)
  assert.equal(policy.items[2].retentionDays, null)
  assert.equal(calls[0][0], '/api/v1/governance/retention-policy')
  assert.equal(calls[0][1].headers['X-CSRF-Token'], 'csrf-token')
})

test('stated retention mutation carries an idempotency key and exact revision', async () => {
  let observed
  const client = api.createStatedRetentionPolicyApi({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    idempotencyKey: () => 'retention-policy-update-1',
    fetch: async (_path, init) => {
      observed = init
      return new Response(JSON.stringify(responsePolicy()), { status: 200 })
    },
  })
  await client.update({
    expectedRevision: 3,
    reason: 'Annual governance review',
    confirmShortening: true,
    changes: { 'raw-inventory-evidence': 14 },
  })
  assert.equal(observed.method, 'PUT')
  assert.equal(observed.headers['Idempotency-Key'], 'retention-policy-update-1')
  assert.equal(JSON.parse(observed.body).expectedRevision, 3)
})

test('stated retention parser rejects duplicate or incomplete classes', () => {
  const value = responsePolicy()
  value.policy.items[1].class = value.policy.items[0].class
  assert.throws(() => api.parseStatedRetentionPolicyResponse(value))
})

test('stated retention parser rejects an effective window outside its audited bounds', () => {
  const value = responsePolicy()
  const audit = value.policy.items.find((item) => item.class === 'audit-events')
  audit.retentionDays = 30
  assert.throws(() => api.parseStatedRetentionPolicyResponse(value))
})

test('stated retention reads an explicit denial and rejects an unknown write verdict', async () => {
  let body = { ...responsePolicy(), writeAvailable: false }
  const client = api.createStatedRetentionPolicyApi({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json(body),
  })
  const { policy, writeAvailable } = await client.current()
  assert.equal(policy.revision, 3)
  assert.equal(writeAvailable, false)
  for (const verdict of [undefined, null, 'true', 1]) {
    body = { ...responsePolicy(), writeAvailable: verdict }
    await assert.rejects(client.current())
  }
})
