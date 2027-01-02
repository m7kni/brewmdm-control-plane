import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { createDeviceGroupsAPI } = await server.ssrLoadModule(
  '/src/features/fleet/device-groups-api.ts',
)
const { groupDetailPath } = await server.ssrLoadModule(
  '/src/features/fleet-groups/group-model.ts',
)

test.after(async () => {
  await server.close()
})

test('the dynamic-group console editor reads server-provided predicate options', async () => {
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=test-token',
    fetch: async (path, init) => {
      assert.equal(path, '/api/v1/device-groups/rule/options')
      assert.equal(
        new Headers(init.headers).get('Sec-Fetch-Site'),
        'same-origin',
      )
      return new Response(
        JSON.stringify({
          options: [
            {
              fact: 'platform',
              operators: ['equals', 'not_equals'],
              label: 'platform',
              category: 'Device',
              valueKind: 'text',
              choices: [],
              valuelessOperators: [],
              parameter: null,
              unit: '',
              source: 'Fixture.',
            },
            {
              fact: 'os_version',
              operators: ['greater_than_or_equal'],
              label: 'os_version',
              category: 'Device',
              valueKind: 'text',
              choices: [],
              valuelessOperators: [],
              parameter: null,
              unit: '',
              source: 'Fixture.',
            },
          ],
        }),
        { headers: { 'Content-Type': 'application/json' } },
      )
    },
  })
  assert.deepEqual(await api.ruleOptions(), [
    {
      fact: 'platform',
      operators: ['equals', 'not_equals'],
      label: 'platform',
      category: 'Device',
      valueKind: 'text',
      choices: [],
      valuelessOperators: [],
      parameter: null,
      unit: '',
      source: 'Fixture.',
    },
    {
      fact: 'os_version',
      operators: ['greater_than_or_equal'],
      label: 'os_version',
      category: 'Device',
      valueKind: 'text',
      choices: [],
      valuelessOperators: [],
      parameter: null,
      unit: '',
      source: 'Fixture.',
    },
  ])
})

test('fleet groups are reachable from the capability-gated Fleet navigation', async () => {
  const [manifest, router, page] = await Promise.all([
    readFile(new URL('../../app/route-manifest.ts', import.meta.url), 'utf8'),
    readFile(new URL('../../app/router.tsx', import.meta.url), 'utf8'),
    readFile(new URL('./FleetGroupsPage.tsx', import.meta.url), 'utf8'),
  ])
  assert.match(
    manifest,
    /id: 'fleet-groups', path: '\/devices\/groups', testPath: '\/devices\/groups', label: 'Groups', navigation: true, section: 'Devices', rail: false, tab: 'fleet-groups', capability: 'device-groups\.read'/,
  )
  assert.match(
    router,
    /path: 'devices\/groups', lazy: async \(\) => \(\{ Component: \(await import\('\.\.\/features\/fleet-groups\/FleetGroupsPage'\)\)\.FleetGroupsPage \}\) /,
  )
  assert.match(page, /<DeviceGroupsPanel/)
})

test('the group detail page links its whole membership to the fleet bulk actions', async () => {
  const page = await readFile(
    new URL('./GroupDetailPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    page,
    /consoleHref\('fleet', undefined, \{ groupId: group\.id \}\)[\s\S]*Review devices for bulk actions[\s\S]*Across all \{group\.memberCount\} membership/,
  )
  assert.match(page, /canOpenDevices && group\.memberCount > 0/)
})

test('a group search result has one stable entity target', () => {
  assert.equal(
    groupDetailPath('22222222-2222-4222-8222-222222222222'),
    '/devices/groups/22222222-2222-4222-8222-222222222222',
  )
})

test('managed group reads preserve source and drift while unmanaged groups remain editable', async () => {
  const ownership = {
    state: 'code-owned',
    resourceKey: 'engineering',
    sourceRevision: '0123456789abcdef0123456789abcdef01234567',
    bundleDigest: 'a'.repeat(64),
    receiptId: '11111111-1111-4111-8111-111111111111',
    tokenId: '22222222-2222-4222-8222-222222222222',
    lastApply: '2026-10-18T16:00:00Z',
    drift: 'in-sync',
    version: 1,
  }
  const group = {
    id: '33333333-3333-4333-8333-333333333333',
    name: 'Engineering',
    description: null,
    currentRevision: 1,
    kind: 'static',
    memberCount: 0,
    endpointCount: 0,
    createdAt: '2026-10-18T16:00:00Z',
    updatedAt: '2026-10-18T16:00:00Z',
    ownership,
  }
  let body = {
    items: [
      group,
      {
        ...group,
        id: '44444444-4444-4444-8444-444444444444',
        name: 'Unmanaged',
        ownership: null,
      },
    ],
    nextCursor: null,
  }
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=test-token',
    fetch: async () =>
      new Response(JSON.stringify(body), {
        headers: { 'Content-Type': 'application/json' },
      }),
  })
  const page = await api.list()
  assert.deepEqual(page.items[0].ownership, ownership)
  assert.equal(page.items[1].ownership, null)
  body = {
    items: [
      { ...group, ownership: { ...ownership, sourceRevision: 'invalid' } },
    ],
    nextCursor: null,
  }
  await assert.rejects(api.list())
  body = {
    items: [{ ...group, ownership: { ...ownership, state: 'suspended' } }],
    nextCursor: null,
  }
  await assert.rejects(api.list())
})
