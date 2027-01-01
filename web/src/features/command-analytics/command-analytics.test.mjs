import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

import {
  commandAnalyticsDevice,
  commandAnalyticsExport,
  commandAnalyticsFleet,
  commandAnalyticsUserOriginControl,
  createCommandAnalyticsClient,
  parseCommandAnalyticsDevice,
  parseCommandAnalyticsFleet,
} from '../../admin-api-command-analytics.ts'

const deviceID = '7fa55824-4251-4bd9-99a8-e087c293e474'
const counter = {
  subcommand: 'install',
  argumentShape: 'single-package',
  invocationCount: 12,
  lastRunAt: '2026-08-14T10:00:00Z',
}

test('command analytics is wired into navigation and routing', async () => {
  const [manifest, navigation, appShell, router] = await Promise.all([
    readFile(new URL('../../app/route-manifest.ts', import.meta.url), 'utf8'),
    readFile(new URL('../../app/Navigation.tsx', import.meta.url), 'utf8'),
    readFile(new URL('../../app/AppShell.tsx', import.meta.url), 'utf8'),
    readFile(new URL('../../app/router.tsx', import.meta.url), 'utf8'),
  ])
  assert.match(
    manifest,
    /id: 'command-analytics', path: '\/activity\/command-analytics', testPath: '\/activity\/command-analytics', label: 'Command analytics', navigation: true, section: 'Activity', rail: false, tab: 'command-analytics', capability: 'commands\.read'/,
  )
  assert.match(
    navigation,
    /visibleTasks\(section, hasCapability, deviceGroupScoped\)/,
  )
  const { visibleTasks } = await import('../../app/operator-navigation.ts')
  for (const allowed of [false, true]) {
    const offered = visibleTasks(
      'Activity',
      (key) => allowed && key === 'commands.read',
      false,
    )
      .flatMap(({ first, rest }) => [first, ...rest])
      .some((page) => page.id === 'command-analytics')
    assert.equal(offered, allowed)
  }
  assert.match(appShell, /item\.active && <SectionTabs key=\{pathname\} \/>/)
  assert.match(appShell, /<SectionTabs narrow \/>/)
  assert.match(
    router,
    /path: 'activity\/command-analytics', lazy: async \(\) => \(\{ Component: \(await import\('\.\.\/features\/command-analytics\/CommandAnalyticsPage'\)\)\.CommandAnalyticsPage \}\) /,
  )
})

test('command analytics client fetches frozen device and fleet routes', async () => {
  const requests = []
  const cappedCounter = { ...counter, invocationCount: Number.MAX_SAFE_INTEGER }
  const client = createCommandAnalyticsClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path, options) => {
      requests.push([path, options])
      const body = String(path).includes('/devices/')
        ? {
            deviceId: deviceID,
            windows: [
              {
                startedAt: '2026-08-14T09:00:00Z',
                endedAt: '2026-08-14T10:00:00Z',
                truncated: true,
                counters: [counter],
              },
            ],
            userOrigin: {
              status: 'available',
              statusAcceptedAt: '2026-08-14T10:00:00Z',
              windowAcceptedAt: '2026-08-14T10:00:00Z',
              window: {
                startedAt: '2026-08-14T09:00:00Z',
                endedAt: '2026-08-14T10:00:00Z',
                truncated: false,
                counters: [],
              },
            },
          }
        : {
            devices: [
              {
                deviceId: deviceID,
                truncated: true,
                counters: [cappedCounter],
              },
            ],
          }
      return new Response(JSON.stringify(body), { status: 200 })
    },
  })
  const [device, fleet] = await Promise.all([
    client.device(deviceID),
    client.fleet(deviceID),
  ])
  assert.equal(device.windows[0].truncated, true)
  assert.deepEqual(fleet.devices[0].counters, [cappedCounter])
  assert.deepEqual(
    requests.map(([path]) => path),
    [
      commandAnalyticsDevice(deviceID),
      `${commandAnalyticsFleet}?deviceId=${deviceID}`,
    ],
  )
  assert.deepEqual(
    requests.map(([, options]) => options),
    [
      {
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': 'csrf-token' },
      },
      {
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': 'csrf-token' },
      },
    ],
  )
})

test('command analytics response parsers reject unknown and malformed fields', () => {
  assert.deepEqual(
    parseCommandAnalyticsDevice({
      deviceId: deviceID,
      windows: [
        {
          startedAt: '2026-08-14T09:00:00Z',
          endedAt: '2026-08-14T10:00:00Z',
          truncated: false,
          counters: [counter],
        },
      ],
      userOrigin: {
        status: 'no-current-user-window',
        statusAcceptedAt: '2026-08-14T10:00:00Z',
        windowAcceptedAt: null,
        window: null,
      },
    }).windows[0].counters[0],
    counter,
  )
  assert.deepEqual(
    parseCommandAnalyticsFleet({
      devices: [{ deviceId: deviceID, truncated: true, counters: [counter] }],
    }).devices[0].counters,
    [counter],
  )
  assert.throws(() =>
    parseCommandAnalyticsFleet({
      devices: [
        {
          deviceId: deviceID,
          truncated: false,
          counters: [],
          unexpected: true,
        },
      ],
    }),
  )
  assert.throws(() =>
    parseCommandAnalyticsDevice({
      deviceId: deviceID,
      windows: 'not an array',
      userOrigin: {
        status: 'handoff-unavailable',
        statusAcceptedAt: null,
        windowAcceptedAt: null,
        window: null,
      },
    }),
  )
  assert.throws(() =>
    parseCommandAnalyticsDevice({
      deviceId: deviceID,
      windows: [],
      userOrigin: {
        status: 'invented-state',
        statusAcceptedAt: null,
        windowAcceptedAt: null,
        window: null,
      },
    }),
  )
  assert.throws(() =>
    parseCommandAnalyticsFleet({
      devices: [
        {
          deviceId: deviceID,
          truncated: false,
          counters: [{ ...counter, lastRunAt: '2026-02-30T10:00:00Z' }],
        },
      ],
    }),
  )
  for (const invocationCount of [0, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() =>
      parseCommandAnalyticsFleet({
        devices: [
          {
            deviceId: deviceID,
            truncated: false,
            counters: [{ ...counter, invocationCount }],
          },
        ],
      }),
    )
  }
  assert.throws(() =>
    parseCommandAnalyticsFleet({
      devices: [
        {
          deviceId: deviceID,
          truncated: false,
          counters: [{ ...counter, subcommand: 'not-a-brew-command' }],
        },
      ],
    }),
  )
  assert.throws(() =>
    parseCommandAnalyticsFleet({
      devices: [
        {
          deviceId: deviceID,
          truncated: false,
          counters: [{ ...counter, argumentShape: 'packages:1' }],
        },
      ],
    }),
  )
})

test('command analytics export uses the existing capability-gated POST scope', async () => {
  const requests = []
  const client = createCommandAnalyticsClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path, options) => {
      requests.push([path, options])
      return new Response('{}', { status: 201 })
    },
  })
  await client.exportDevice(deviceID)
  assert.equal(requests.length, 1)
  const [path, options] = requests[0]
  assert.equal(path, commandAnalyticsExport)
  assert.equal(options.method, 'POST')
  assert.equal(options.headers['X-CSRF-Token'], 'csrf-token')
  assert.deepEqual(JSON.parse(options.body), {
    format: 'json',
    scope: { deviceIds: [deviceID] },
  })
})

test('Owner control uses the exact user-origin PUT contract', async () => {
  const requests = []
  const client = createCommandAnalyticsClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path, options) => {
      requests.push([path, options])
      return new Response(null, { status: 204 })
    },
  })
  await client.setUserOriginEnabled(false)
  assert.equal(requests.length, 1)
  const [path, options] = requests[0]
  assert.equal(path, commandAnalyticsUserOriginControl)
  assert.equal(options.method, 'PUT')
  assert.equal(options.credentials, 'same-origin')
  assert.equal(options.redirect, 'error')
  assert.equal(options.headers['Content-Type'], 'application/json')
  assert.equal(options.headers['X-CSRF-Token'], 'csrf-token')
  assert.deepEqual(JSON.parse(options.body), { enabled: false })
})

test('Owner control read accepts only the persisted boolean contract', async () => {
  const requests = []
  let body = { enabled: true }
  const client = createCommandAnalyticsClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path, options) => {
      requests.push([path, options])
      return new Response(JSON.stringify(body), { status: 200 })
    },
  })
  assert.equal(await client.userOriginEnabled(), true)
  body = { enabled: false }
  assert.equal(await client.userOriginEnabled(), false)
  assert.deepEqual(requests, [
    [
      commandAnalyticsUserOriginControl,
      {
        cache: 'no-store',
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': 'csrf-token' },
      },
    ],
    [
      commandAnalyticsUserOriginControl,
      {
        cache: 'no-store',
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': 'csrf-token' },
      },
    ],
  ])
  body = { enabled: 'false' }
  await assert.rejects(client.userOriginEnabled())
})

test('command analytics page preserves empty and error truth and discloses truncation', async () => {
  const page = await readFile(
    new URL('./CommandAnalyticsPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(page, /hasCapability\('commands\.read'\)/)
  assert.match(page, /No command analytics are available for this selection/)
  assert.match(page, /No observed commands for this device/)
  assert.match(page, /User-origin analytics unavailable/)
  assert.match(page, /administrativeAuthority \?/)
  assert.doesNotMatch(page, /role === 'owner'/)
  assert.match(page, /Disable user-origin analytics/)
  assert.match(page, /<CreateDrawer[\s\S]*?title="Capture settings"/)
  assert.match(page, /<DataErrorState[\s\S]*?subject="command analytics"/)
  assert.match(page, /Results are truncated/)
  assert.match(page, /<DevicePicker[\s\S]*?id="command-analytics-device"/)
  assert.match(page, /Filter to device/)
  assert.match(page, /Export command analytics/)
  assert.match(page, /caption="Command analytics counters"/)
  assert.match(page, /sortKey: 'subcommand'/)
  assert.match(page, /sortKey: 'invocationCount'/)
  assert.match(page, /sortKey: 'lastRunAt'/)
  assert.match(page, /Download visible CSV/)
  assert.match(page, /ConfirmWithBlastRadius/)
})
