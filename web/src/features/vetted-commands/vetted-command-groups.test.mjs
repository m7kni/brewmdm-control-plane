import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { createVettedCommandsApiClient } = await server.ssrLoadModule(
  '/src/features/vetted-commands/vetted-commands-api.ts',
)
const { CheckAssignment, CheckGroupLinks } = await server.ssrLoadModule(
  '/src/features/vetted-commands/VettedCommandsPage.tsx',
)
const { latestRunText } = await server.ssrLoadModule(
  '/src/features/vetted-commands/latest-run-counts.ts',
)

const alpha = '33333333-3333-4333-8333-333333333333'
const beta = '44444444-4444-4444-8444-444444444444'
const directory = {
  kind: 'loaded',
  directory: {
    complete: true,
    groups: [
      { id: alpha, name: 'Design Macs' },
      { id: beta, name: 'Finance Macs' },
    ],
  },
}
// The shape the Go server sends, key for key (see wire_test.go in the package).
const check = {
  id: '66666666-6666-4666-8666-666666666666',
  name: 'Doctor',
  description: '',
  subcommand: 'doctor',
  target: null,
  createdAt: '2026-11-20T09:00:00Z',
  scheduleIds: [],
  groups: [{ groupId: alpha, revision: 3 }],
  runs: [
    {
      id: 'run-1',
      checkId: '66666666-6666-4666-8666-666666666666',
      commandInvocationId: 'invocation-1',
      actorUserId: 'user-1',
      trigger: 'on_demand',
      scheduleId: null,
      createdAt: '2026-11-27T09:00:00Z',
      results: [
        {
          endpointId: 'e1',
          outcome: 'passed',
          exitStatus: 0,
          change: 'unchanged',
        },
        {
          endpointId: 'e2',
          outcome: 'passed',
          exitStatus: 0,
          change: 'unchanged',
        },
        {
          endpointId: 'e3',
          outcome: 'failed',
          exitStatus: 2,
          change: 'regressed',
        },
        {
          endpointId: 'e4',
          outcome: 'pending',
          exitStatus: null,
          change: 'no_previous_result',
        },
        {
          endpointId: 'e5',
          outcome: 'unreachable',
          exitStatus: null,
          change: 'changed',
        },
      ],
    },
  ],
}
const render = (element) =>
  renderToStaticMarkup(createElement(MemoryRouter, null, element))

test('counts from the server wire shape read each outcome once and keep unreachable apart', () => {
  assert.equal(
    latestRunText(check),
    '2 deployed, 1 pending, 1 failed, 1 unreachable',
  )
})

test('associating a saved check accepts the schedule route’s empty 204 response', async () => {
  const client = createVettedCommandsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path, options) => {
      assert.equal(
        path,
        `/api/v1/vetted-commands/${check.id}/schedules/${beta}`,
      )
      assert.equal(options.method, 'POST')
      assert.equal(options.body, '{}')
      return new Response(null, { status: 204 })
    },
  })
  await client.associateSchedule(check.id, beta)
})

test('a check row names its groups, and falls back to a count when names are unreadable', () => {
  assert.match(
    render(createElement(CheckGroupLinks, { check, directory })),
    /Design Macs/u,
  )
  assert.match(
    render(
      createElement(CheckGroupLinks, { check, directory: { kind: 'failed' } }),
    ),
    />1 group</u,
  )
  assert.match(
    render(
      createElement(CheckGroupLinks, {
        check: { ...check, groups: [] },
        directory,
      }),
    ),
    /No groups/u,
  )
})

test('the detail states which revision a run reaches and offers every group', () => {
  const markup = render(
    createElement(CheckAssignment, {
      check,
      directory,
      canManage: true,
      onSaved: () => {},
    }),
  )
  assert.match(markup, /revision 3/u)
  assert.match(markup, /newest membership/u)
  assert.equal((markup.match(/type="checkbox"/gu) ?? []).length, 2)
  assert.equal((markup.match(/checked=""/gu) ?? []).length, 1)
  // An unchanged assignment can still be saved again to take up newer membership.
  assert.match(markup, /Refresh membership/u)
  const none = render(
    createElement(CheckAssignment, {
      check: { ...check, groups: [] },
      directory,
      canManage: true,
      onSaved: () => {},
    }),
  )
  assert.doesNotMatch(none, /Refresh membership/u)
  const readOnly = render(
    createElement(CheckAssignment, {
      check,
      directory,
      canManage: false,
      onSaved: () => {},
    }),
  )
  assert.equal((readOnly.match(/disabled=""/gu) ?? []).length >= 2, true)
})

test('setGroups sends the exact set with the CSRF token and returns the frozen revisions', async () => {
  const sent = []
  const client = createVettedCommandsApiClient({
    cookies: () => '__Host-brewmdm-csrf=token-1',
    fetch: async (path, init) => {
      sent.push([path, init.method, init.headers, init.body])
      return new Response(
        JSON.stringify({ groups: [{ groupId: beta, revision: 7 }] }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        },
      )
    },
  })
  const result = await client.setGroups(check.id, [beta])
  assert.deepEqual(result.groups, [{ groupId: beta, revision: 7 }])
  assert.equal(sent[0][0], '/api/v1/vetted-commands/' + check.id + '/groups')
  assert.equal(sent[0][1], 'PUT')
  assert.equal(sent[0][2]['X-CSRF-Token'], 'token-1')
  assert.equal(sent[0][3], JSON.stringify({ groupIds: [beta] }))
})
