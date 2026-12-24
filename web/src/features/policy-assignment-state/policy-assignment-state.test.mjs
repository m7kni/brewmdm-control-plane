import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { parsePolicyAssignmentStateResponse, policyAssignmentStateLabel } =
  await server.ssrLoadModule(
    '/src/features/policy-assignment-state/policy-assignment-state-api.ts',
  )
const { PolicyAssignmentStateDetail } = await server.ssrLoadModule(
  '/src/features/policy-assignment-state/policy-assignment-state.tsx',
)
test.after(async () => {
  await server.close()
})

test('policy assignment states preserve no-policy and assigned-unapplied distinction', () => {
  const response = parsePolicyAssignmentStateResponse({
    items: [
      {
        endpointId: '11111111-1111-4111-8111-111111111111',
        state: 'no-policy-assigned',
      },
      {
        endpointId: '22222222-2222-4222-8222-222222222222',
        state: 'policy-assigned-not-applied',
      },
    ],
    noPolicyAssignedCount: 1,
  })
  assert.equal(response.items[0].state, 'no-policy-assigned')
  assert.equal(
    policyAssignmentStateLabel(response.items[1].state),
    'Policy assigned, not applied',
  )
  assert.throws(
    () =>
      parsePolicyAssignmentStateResponse({
        items: [
          {
            endpointId: '11111111-1111-4111-8111-111111111111',
            state: 'policy-applied',
          },
        ],
        noPolicyAssignedCount: -1,
      }),
    ConsoleAPIError,
  )
})

test('policy assignment API reads selected endpoint states with the browser CSRF proof', async () => {
  const calls = []
  const assignedEndpointId = '11111111-1111-4111-8111-111111111111'
  const unassignedEndpointId = '22222222-2222-4222-8222-222222222222'
  const api = await server.ssrLoadModule(
    '/src/features/policy-assignment-state/policy-assignment-state-api.ts',
  )
  const client = api.createPolicyAssignmentStateAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-proof',
    fetch: async (path, init) => {
      calls.push({ path, init })
      return Response.json({
        items: [
          { endpointId: assignedEndpointId, state: 'policy-applied' },
          { endpointId: unassignedEndpointId, state: 'no-policy-assigned' },
        ],
        noPolicyAssignedCount: 1,
      })
    },
  })

  const response = await client.read([assignedEndpointId, unassignedEndpointId])
  assert.equal(
    calls[0].path,
    `/api/v1/policy-assignment-state?endpointId=${assignedEndpointId}&endpointId=${unassignedEndpointId}`,
  )
  assert.deepEqual(calls[0].init.headers, {
    'X-CSRF-Token': 'csrf-proof',
  })
  assert.equal(calls[0].init.credentials, 'same-origin')
  assert.equal(calls[0].init.redirect, 'error')
  assert.deepEqual(response.items, [
    { endpointId: assignedEndpointId, state: 'policy-applied' },
    { endpointId: unassignedEndpointId, state: 'no-policy-assigned' },
  ])
  assert.equal(response.noPolicyAssignedCount, 1)
})

test('policy assignment API reads the count without a query delimiter when no endpoints are selected', async () => {
  const paths = []
  const api = await server.ssrLoadModule(
    '/src/features/policy-assignment-state/policy-assignment-state-api.ts',
  )
  const client = api.createPolicyAssignmentStateAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-proof',
    fetch: async (path) => {
      paths.push(path)
      return Response.json({ items: [], noPolicyAssignedCount: 1 })
    },
  })

  const response = await client.read([])
  assert.deepEqual(paths, ['/api/v1/policy-assignment-state'])
  assert.deepEqual(response, { items: [], noPolicyAssignedCount: 1 })
})

test('policy assignment API does not request without the browser CSRF cookie', async () => {
  let calls = 0
  const api = await server.ssrLoadModule(
    '/src/features/policy-assignment-state/policy-assignment-state-api.ts',
  )
  await assert.rejects(() =>
    api
      .createPolicyAssignmentStateAPI({
        cookies: () => '',
        fetch: async () => {
          calls++
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        },
      })
      .read([]),
  )
  assert.equal(calls, 0)
})

test('a read that has not finished says it is checking, never Unavailable', () => {
  const markup = renderToStaticMarkup(
    createElement(PolicyAssignmentStateDetail, {
      endpointId: '11111111-1111-4111-8111-111111111111',
    }),
  )
  assert.match(markup, /aria-busy="true"/)
  assert.match(markup, />Checking</)
  assert.doesNotMatch(markup, /Unavailable/)
})
