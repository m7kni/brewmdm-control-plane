import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../e2e/fixtures/browser-network-isolation.ts'
import roleCapabilities from '../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import updateView from '../src/features/mdm-update-latest/view-grouped.fixture.json' with { type: 'json' }
import { consoleAnswer } from './fixtures/console-walk-api.mjs'

const id = '11111111-1111-4111-8111-111111111111'
const deviceId = '22222222-2222-4222-8222-222222222222'
const at = '2026-08-08T10:10:00Z'
const paths = {
  assignments: `/api/v1/device-groups/${id}/assigned-items`,
  attributes: '/api/v1/custom-attributes',
  builder: '/library/configuration/new',
  enrolments: '/api/v1/mdm/enrolments',
  locations: '/api/v1/mdm/apps-catalogue/locations',
  reports: '/api/v1/reports',
  posture: '/api/v1/reports/compliance-posture',
  runs: `/api/v1/scripts/${id}/runs`,
  updates: '/api/v1/mdm/update-latest',
  updatePreview: '/api/v1/mdm/cohorts/update-preview',
}

let server
let browser
let origin
test.before(async () => {
  server = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})
test.after(async () => {
  await browser?.close()
  await server?.close()
})

// Every context uses one real preset or a valid custom role. Request counts
// below show what the real bundle attempted, regardless of the stub response.
async function withRole({ capabilities, role = 'custom', answers = {} }, run) {
  const context = await browser.newContext({ serviceWorkers: 'block' })
  try {
    const requests = []
    const denied = []
    await context.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      requests.push({ path: url.pathname, method: request.method() })
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: id,
            displayName: 'Fixture operator',
            role,
            capabilities,
            ownerAuthority: false,
            scope: 'general',
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      if (request.method() !== 'GET') return route.abort()
      const offered = Object.hasOwn(answers, url.pathname)
        ? answers[url.pathname]
        : consoleAnswer(url.pathname, url)
      const answer = typeof offered === 'function' ? offered(url) : offered
      if (answer === null) {
        denied.push(url.pathname)
        return route.fulfill({ status: 403, json: { error: 'forbidden' } })
      }
      return answer === undefined
        ? route.fulfill({ status: 404, json: { error: 'not-found' } })
        : route.fulfill({ json: answer })
    })
    const page = await context.newPage()
    await run(page, requests, denied)
    assert.deepEqual(denied, [], 'no withheld API request')
    assert.ok(
      requests.every(({ method }) => method === 'GET'),
      'no device or console writes',
    )
  } finally {
    await context.close()
  }
}

test('limited destination: a fleet reader browses app manifests without unavailable profile import links', async () => {
  await withRole({ capabilities: ['fleet.read'] }, async (page) => {
    await page.goto(origin + paths.builder)
    await page
      .getByRole('button', { name: 'App settings', exact: true })
      .click()
    const section = page.getByRole('table', { name: 'App settings' })
    await expect(section.getByText(/Firefox/u).first()).toBeVisible()
    await expect(
      page.getByRole('link', {
        name: 'open Import a configuration profile',
        exact: true,
      }),
    ).toHaveCount(0)
    await expect(
      section.getByRole('link', {
        name: 'Open Firefox settings in Configuration profiles',
      }),
    ).toHaveCount(0)
  })
  await withRole(
    { capabilities: ['fleet.read', 'operations.read'] },
    async (page) => {
      await page.goto(origin + paths.builder)
      await page
        .getByRole('button', { name: 'App settings', exact: true })
        .click()
      await page.getByLabel('Search types').fill('Firefox')
      const firefox = page.getByRole('link', {
        name: 'Open Firefox settings in Configuration profiles',
      })
      await expect(firefox).toHaveAttribute(
        'href',
        '/library/configuration/import',
      )
    },
  )
})

test('limited destination: an attribute script editor keeps schedule guidance without a Settings link', async () => {
  const capabilities = [
    'fleet.read',
    'scripts.run',
    'scripts.manage',
    'custom-attributes.read',
    'custom-attributes.manage',
  ]
  const answers = {
    [paths.attributes]: {
      definitions: {
        revision: 1,
        issuedAt: at,
        definitions: [
          {
            definitionId: 'cycles',
            name: 'Battery cycles',
            valueType: 'integer',
            script: { interpreter: 'bash', body: 'true', revision: 3 },
          },
        ],
      },
      values: [],
    },
  }
  for (const allowed of [false, true]) {
    await withRole(
      {
        capabilities: allowed
          ? [...capabilities, 'governance.read']
          : capabilities,
        answers,
      },
      async (page) => {
        await page.goto(origin + '/devices/attributes')
        await page
          .getByRole('button', { name: 'Edit script', exact: true })
          .click()
        const editor = page.getByRole('dialog', {
          name: 'Edit the script for Battery cycles',
        })
        await expect(editor.getByText(/It runs on the schedule/u)).toBeVisible()
        const settings = editor.getByRole('link', {
          name: 'Settings',
          exact: true,
        })
        if (allowed)
          await expect(settings).toHaveAttribute(
            'href',
            '/settings/features#setting-customAttributes.scriptIntervalSeconds',
          )
        else await expect(settings).toHaveCount(0)
      },
    )
  }
})

const mobileLabel = 'Fixture phone'
const updateReadiness = {
  asOf: updateView.asOf,
  complete: true,
  catalogue: updateView.catalogue,
  policies: [],
  roles: updateView.roles.map(({ role }) => ({
    role,
    deviceCount: role === 'ios' ? 1 : 0,
    delayDays: [],
    delayUnspecified: 0,
    delayUnknown: 0,
    delayPerClass: 0,
    delayNotApplicable: 0,
    deadlines: [],
    enforcementConflicts: 0,
    notificationsEnabled: 0,
    notificationsSuppressed: 0,
    notificationsUnspecified: 0,
    notificationsUnknown: 0,
    bootstrap: { notRequired: 0, escrowed: 0, missing: 0, unknown: 0 },
  })),
  devices: [
    {
      id: deviceId,
      name: mobileLabel,
      role: 'ios',
      os: { version: '27.0' },
      applicability: { state: 'applicable' },
      targets: [{ targetOSVersion: '27.1' }],
    },
  ],
  latest: [],
}

test('limited destination: an operations reader sees OS update evidence without device links or name lookups', async () => {
  await withRole(
    {
      capabilities: ['operations.read'],
      answers: {
        [paths.updates]: updateView,
        [paths.updatePreview]: updateReadiness,
        [paths.enrolments]: null,
      },
    },
    async (page, requests) => {
      await page.goto(origin + '/compliance/os-updates')
      const mobile = page.getByRole('table', {
        name: 'iPhone and iPad update status',
      })
      await expect(mobile.getByText(mobileLabel, { exact: true })).toBeVisible()
      await expect(mobile.getByRole('link', { name: mobileLabel })).toHaveCount(
        0,
      )
      await page
        .getByRole('button', { name: 'Review Servers', exact: true })
        .click()
      const held = page.getByRole('table', { name: 'Devices without a target' })
      await expect(
        held.getByText('Device name unavailable').first(),
      ).toBeVisible()
      await expect(held.getByRole('link')).toHaveCount(0)
      assert.ok(
        !requests.some(({ path }) => path === paths.enrolments),
        'no fleet name lookup',
      )
    },
  )
})

test('a group reader reaches assigned items and a limited operations reader sees only its permitted destinations', async () => {
  await withRole(
    {
      capabilities: ['device-groups.read'],
      answers: {
        [paths.assignments]: {
          groupId: id,
          restricted: true,
          truncated: false,
          items: [],
        },
      },
    },
    async (page) => {
      await page.goto(origin + `/devices/groups/${id}/assigned`)
      await expect(
        page.getByText(/Some types of assignment cannot be shown/u),
      ).toBeVisible()
      await expect(
        page.locator('#console-content a[href^="/library"]'),
      ).toHaveCount(0)
    },
  )
  await withRole(
    {
      capabilities: ['device-groups.read', 'operations.read'],
      answers: {
        [paths.assignments]: {
          groupId: id,
          restricted: true,
          truncated: false,
          items: [
            {
              id,
              kind: 'profile',
              name: 'Fixture profile',
              relation: 'included',
            },
            {
              id,
              kind: 'profile-layer',
              name: 'Fixture profile layer',
              relation: 'targeted',
            },
            {
              id,
              kind: 'declaration-layer',
              name: 'Fixture declaration layer',
              relation: 'targeted',
            },
            {
              id,
              kind: 'operation',
              name: 'Fixture operation',
              relation: 'targeted',
            },
          ],
        },
      },
    },
    async (page) => {
      await page.goto(origin + `/devices/groups/${id}/assigned`)
      const items = page.getByRole('table', {
        name: 'Items assigned to this group',
      })
      await expect(
        items.getByText('Fixture declaration layer', { exact: true }),
      ).toBeVisible()
      await expect(
        items.getByText('Fixture operation', { exact: true }),
      ).toBeVisible()
      await expect(items.getByRole('link')).toHaveCount(1)
      await expect(
        items.getByRole('link', { name: 'Fixture profile layer' }),
      ).toHaveAttribute(
        'href',
        `/library/configuration/import?assignment=${id}#standing-group-assignments`,
      )
    },
  )
})

test('a reports-only role opens aggregate posture without an enrolment link', async () => {
  const reportConfig = consoleAnswer(paths.reports)
  await withRole(
    {
      capabilities: ['reports.read'],
      answers: {
        [paths.reports]: { ...reportConfig, types: ['compliance-posture'] },
        [paths.posture]: (url) => ({
          type: 'compliance-posture',
          window: {
            start: url.searchParams.get('start'),
            end: url.searchParams.get('end'),
          },
          generatedAt: url.searchParams.get('end'),
          availability: { complete: true, notice: '' },
          rows: [
            { kind: 'summary', compliant: 4, nonCompliant: 2, unknown: 1 },
          ],
        }),
      },
    },
    async (page) => {
      await page.goto(origin + '/activity/reports?type=compliance-posture')
      await expect(
        page.getByRole('heading', { name: 'Fleet reports', exact: true }),
      ).toBeVisible()
      await page
        .getByRole('button', { name: 'View report', exact: true })
        .click()
      const aggregate = page.getByRole('table', {
        name: 'Compliance posture report',
      })
      await expect(aggregate.getByText(/^summary$/iu)).toBeVisible()
      await expect(
        page.getByText('Current device posture', { exact: false }),
      ).toHaveCount(0)
      await expect(
        page.locator('#console-content a[href^="/compliance/devices/"]'),
      ).toHaveCount(0)
    },
  )
})

test('a scripts runner with its required fleet grant can open the device from run history', async () => {
  await withRole(
    {
      capabilities: ['scripts.run', 'fleet.read'],
      answers: {
        [paths.runs]: {
          items: [
            {
              runId: id,
              deviceId,
              deviceName: 'Fixture Mac',
              scriptId: id,
              scriptName: 'Example script',
              scriptRevision: 1,
              trigger: 'run-now',
              runAs: 'root',
              startedAt: at,
              endedAt: at,
              durationMilliseconds: 0,
              outcome: 'exited',
              exitCode: 0,
              signal: null,
              refusalReason: null,
              failed: false,
              mayStillBeRunning: false,
              stdout: null,
              stderr: null,
              receivedAt: at,
            },
          ],
          waitingForUser: [],
          closedRequests: [],
        },
      },
    },
    async (page) => {
      await page.goto(origin + `/library/scripts/${id}`)
      const history = page.getByRole('link', {
        name: 'Fixture Mac',
        exact: true,
      })
      await expect(history.first()).toHaveAttribute(
        'href',
        new RegExp('^/devices/' + deviceId),
      )
    },
  )
})

test('a preset administrator reaches Apps from a registered Apps and Books location', async () => {
  assert.ok(roleCapabilities.admin.includes('device.approve'))
  assert.ok(roleCapabilities.admin.includes('fleet.read'))
  await withRole(
    {
      role: 'admin',
      capabilities: roleCapabilities.admin,
      answers: {
        [paths.locations]: {
          asOf: at,
          locations: [
            {
              unitId: id,
              libraryUid: 'fixture-library',
              displayName: 'Fixture Campus',
              state: 'registered',
              expiresAt: '2099-12-10T12:00:00Z',
            },
          ],
        },
      },
    },
    async (page) => {
      await page.goto(origin + '/settings/apps-and-books')
      const link = page.getByRole('link', {
        name: 'Open Apps catalogue',
        exact: true,
      })
      await expect(link).toHaveAttribute('href', '/library/apps')
      await link.click()
      await expect(page).toHaveURL(origin + '/library/apps')
      await expect(
        page.getByRole('heading', { name: 'Apps', exact: true }),
      ).toBeVisible()
    },
  )
})

for (const [label, path, heading, answers] of [
  [
    'migration',
    '/devices/enrolment/migration',
    'Move devices from another MDM',
    { '/api/v1/mdm/migration-waves': { waves: [], nextCursor: null } },
  ],
  [
    'compliance',
    '/compliance',
    'No devices to measure',
    {
      '/api/v1/devices': (url) => ({
        ...consoleAnswer(url.pathname, url),
        items: [],
        nextCursor: null,
      }),
      [paths.enrolments]: (url) => ({
        ...consoleAnswer(url.pathname, url),
        enrolments: [],
        nextCursor: null,
      }),
      '/api/v1/mdm/ade-devices': (url) => ({
        ...consoleAnswer(url.pathname, url),
        devices: [],
        nextCursor: null,
      }),
    },
  ],
]) {
  test(`limited destination: ${label} offers enrolment only to operators who can approve`, async () => {
    for (const allowed of [false, true]) {
      await withRole(
        {
          role: allowed ? 'admin' : 'operator',
          capabilities: allowed
            ? roleCapabilities.admin
            : roleCapabilities.operator,
          answers,
        },
        async (page) => {
          await page.goto(origin + path)
          const content = page.getByRole('main')
          await expect(
            content.getByRole('heading', { name: heading, exact: true }),
          ).toBeVisible()
          const target = content.getByRole('link', {
            name: 'Add a device',
            exact: true,
          })
          if (!allowed) {
            await expect(target).toHaveCount(0)
            return
          }
          await target.click()
          await expect(page).toHaveURL(origin + '/devices/enrolment')
          await expect(
            content.getByRole('heading', { name: 'Add a device', exact: true }),
          ).toBeVisible()
        },
      )
    }
  })
}

test('limited destination: diagnostics links to an override device only with fleet read access', async () => {
  const device = consoleAnswer('/api/v1/devices', new URL(origin)).items[0]
  const path = `/devices/${device.id}`
  const answers = {
    '/api/v1/diagnostics-levels/overrides': {
      groups: [],
      devices: [
        {
          id: device.id,
          name: device.name,
          levels: { daemon: 'debug', containment: 'info', rootHelper: 'info' },
          issuedAt: 1_800_000_000,
          expiresAt: 1_800_000_200,
        },
      ],
      nextGroupCursor: null,
      nextDeviceCursor: null,
    },
  }
  for (const allowed of [false, true]) {
    await withRole(
      {
        capabilities: allowed
          ? ['endpoint.update.read', 'fleet.read']
          : ['endpoint.update.read'],
        answers,
      },
      async (page) => {
        await page.goto(origin + '/settings/diagnostics')
        const table = page.getByRole('table', {
          name: 'Active diagnostics overrides',
        })
        await expect(
          table.getByText(device.name, { exact: true }),
        ).toBeVisible()
        const target = table.getByRole('link', {
          name: device.name,
          exact: true,
        })
        if (!allowed) {
          await expect(target).toHaveCount(0)
          return
        }
        await target.click()
        await expect(
          page.getByRole('heading', { name: device.name, exact: true }),
        ).toBeVisible()
        await expect(page).toHaveURL(origin + path + '?tab=overview')
      },
    )
  }
})
