import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { chromium, expect } from '@playwright/test'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { createDeviceGroupsAPI } = await server.ssrLoadModule(
  '/src/features/fleet/device-groups-api.ts',
)
const { parseChoices } = await server.ssrLoadModule(
  '/src/features/mdm-cohorts/cohort-api.ts',
)
test.after(() => server.close())

const id = '11111111-1111-4111-8111-111111111111'
const endpointId = '22222222-2222-4222-8222-222222222222'
const enrolmentId = '33333333-3333-4333-8333-333333333333'
const date = '2026-11-24T10:00:00Z'
const group = {
  id,
  name: 'Mixed',
  description: null,
  ownership: null,
  currentRevision: 2,
  kind: 'dynamic',
  memberCount: 2,
  endpointCount: 1,
  createdAt: date,
  updatedAt: date,
}
const revision = {
  groupId: id,
  name: group.name,
  revision: 2,
  description: null,
  endpointIds: [endpointId],
  mdmMembers: [{ enrolmentId, source: 'mdm' }],
  createdByUserId: id,
  createdAt: date,
  membershipDigest: 'a'.repeat(43),
}
const choices = {
  complete: true,
  asOf: date,
  sources: [],
  devices: [],
  workloads: [],
  groups: [{ id, name: group.name, memberCount: 2 }],
}
const client = (body, read, headers) =>
  createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (url, init) => {
      read?.(url, init.headers)
      return Response.json(body, { headers })
    },
  })

test('group deletion uses the bodyless mutation and surfaces assignment conflicts', async () => {
  const { deleteGroup } = await server.ssrLoadModule(
    '/src/features/fleet-groups/group-data.ts',
  )
  const request = (response) => ({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (url, init) => {
      assert.equal(url, `/api/v1/device-groups/${id}`)
      assert.equal(init.method, 'DELETE')
      assert.equal(init.body, undefined)
      assert.equal(init.headers['X-CSRF-Token'], 'fixture')
      assert.equal(init.headers['Content-Type'], undefined)
      return response
    },
  })
  await deleteGroup(id, request(new Response(null, { status: 204 })))
  await assert.rejects(
    deleteGroup(
      id,
      request(Response.json({ error: 'group-in-use' }, { status: 409 })),
    ),
    (error) => {
      assert.equal(error.cause.kind, 'http-status')
      assert.equal(error.cause.status, 409)
      assert.equal(error.cause.code, 'group-in-use')
      return true
    },
  )
})

test('current detail keeps the exact roster when display data is incomplete', async () => {
  const body = { result: { group, revision, replayed: false } }
  const header = 'BrewMDM-Endpoint-Members-Incomplete'
  const detail = await client(body, undefined, { [header]: 'true' }).read(id)
  assert.deepEqual(detail.revision, revision)
  assert.equal(detail.endpointMembersIncomplete, true)
  assert.equal((await client(body).read(id)).endpointMembersIncomplete, false)
  await assert.rejects(client(body, undefined, { [header]: 'false' }).read(id))
})

test('MDM group display requires a matching member and a valid platform and family', async () => {
  const display = {
    deviceName: 'Check-in tablet',
    logicalName: null,
    modelName: null,
    serialNumber: null,
    platform: 'ios',
    modelFamily: 'iPad',
  }
  const read = (member, fields) =>
    client({
      result: {
        group,
        revision,
        replayed: false,
        mdmDisplay: { [member]: fields },
      },
    }).read(id)

  assert.deepEqual(
    (await read(enrolmentId, display)).mdmDisplay.get(enrolmentId),
    display,
  )
  await assert.rejects(read(endpointId, display))
  await assert.rejects(read(enrolmentId, { ...display, modelFamily: 'Mac' }))
  await assert.rejects(read(enrolmentId, { ...display, platform: null }))
  await assert.rejects(read(enrolmentId, { ...display, platform: undefined }))
})

test('group detail binds current SCIM evidence to exact member IDs and keeps partial results', async () => {
  const observed = {
    fact: 'assigned_directory_group',
    op: 'present',
    expected: 'Engineering',
    value: 'Member',
    observedAt: date,
    verdict: 'true',
  }
  const unknown = {
    ...observed,
    value: null,
    observedAt: null,
    verdict: 'unknown',
  }
  const directoryMembers = [
    { id: endpointId, kind: 'endpoint', terms: [observed] },
    { id: enrolmentId, kind: 'mdm', terms: [unknown] },
  ]
  const body = (members) => ({
    result: { group, revision, replayed: false, directoryMembers: members },
  })
  const detail = await client(body(directoryMembers)).read(id)
  assert.deepEqual(detail.directoryMembers, directoryMembers)
  const partial = await client(body(directoryMembers.slice(0, 1)), undefined, {
    'BrewMDM-Directory-Members-Incomplete': 'true',
  }).read(id)
  assert.deepEqual(partial.revision, revision)
  assert.equal(partial.directoryMembersIncomplete, true)
  for (const invalid of [
    [{ ...directoryMembers[0], id: enrolmentId }],
    [directoryMembers[0], directoryMembers[0]],
    [
      {
        ...directoryMembers[0],
        terms: [{ ...observed, observedAt: 'not a time' }],
      },
    ],
  ])
    await assert.rejects(client(body(invalid)).read(id))
})

test('the group client decodes a complete summary in a single list call', async () => {
  const calls = []
  const page = await client(
    { items: [group], nextCursor: null },
    (url, headers) => {
      calls.push(url)
      assert.equal(headers.get('X-CSRF-Token'), 'fixture')
      assert.equal(headers.has('Content-Type'), false)
      assert.equal(headers.has('Idempotency-Key'), false)
    },
  ).list()
  assert.deepEqual(page.items, [group])
  assert.deepEqual(calls, ['/api/v1/device-groups'])
  for (const invalid of [
    { ...group, kind: 'unknown' },
    { ...group, memberCount: -1 },
    { ...group, memberCount: 1.5 },
    { ...group, memberCount: undefined },
    { ...group, extra: null },
    { ...group, endpointCount: 3 },
  ]) {
    await assert.rejects(client({ items: [invalid], nextCursor: null }).list())
  }
})

test('revision members require a distinct MDM enrolment ID and its exact source', async () => {
  assert.deepEqual(await client({ revision }).readRevision(id, 2), revision)
  for (const mdmMembers of [
    undefined,
    null,
    [null],
    [{ enrolmentId, source: 'agent' }],
    [{ enrolmentId, source: 'mdm', extra: true }],
    [
      { enrolmentId, source: 'mdm' },
      { enrolmentId, source: 'mdm' },
    ],
    [{ enrolmentId: 'not-an-id', source: 'mdm' }],
  ]) {
    await assert.rejects(
      client({ revision: { ...revision, mdmMembers } }).readRevision(id, 2),
    )
  }
})

test('assignment sources keep zero and withheld counts distinct and reject malformed counts', () => {
  assert.equal(parseChoices(choices).groups[0].memberCount, 2)
  for (const memberCount of [0, null]) {
    assert.equal(
      parseChoices({
        ...choices,
        groups: [{ id, name: group.name, memberCount }],
      }).groups[0].memberCount,
      memberCount,
    )
  }
  for (const memberCount of [undefined, -1, '2', 1.5]) {
    assert.throws(() =>
      parseChoices({
        ...choices,
        groups: [{ id, name: group.name, memberCount }],
      }),
    )
  }
})

test(
  'a single member has a singular action label and opens the scoped Fleet list',
  { timeout: 60_000 },
  async (t) => {
    const browserServer = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => browserServer.close())
    await browserServer.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const origin = `http://127.0.0.1:${browserServer.httpServer.address().port}`
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin || request.method() !== 'GET')
        return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: id,
            displayName: 'Fixture operator',
            role: 'operator',
            ownerAuthority: false,
            capabilities: ['device-groups.read', 'fleet.read'],
            scope: 'general',
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (url.pathname === `/api/v1/device-groups/${id}`)
        return route.fulfill({
          json: {
            result: {
              group: { ...group, memberCount: 1 },
              revision: { ...revision, mdmMembers: [] },
              replayed: false,
            },
          },
        })
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })
    await page.goto(`${origin}/devices/groups/${id}`)
    await expect(page.getByRole('heading', { name: group.name })).toBeVisible()
    const action = page.getByRole('link', {
      name: 'Run an action on the device in this group',
      exact: true,
    })
    await expect(action).toHaveAttribute('href', `/devices?groupId=${id}`)
    await action.click()
    await expect(page).toHaveURL(`${origin}/devices?groupId=${id}`)
  },
)
