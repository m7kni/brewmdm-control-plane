import { after, before, test } from 'node:test'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import linuxAgentFixture from '../../../../internal/endpoint/testdata/linux-agent-reports.v1.json' with { type: 'json' }
import mdmFixture from '../../../../internal/httpapi/testdata/mdm-enrolment-read/list.json' with { type: 'json' }
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import roleCapabilities from '../../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import postureFixture from '../mdm-posture/fleet.fixture.json' with { type: 'json' }

const owner = ownerFixture.ownerResponses
const agent = {
  ...owner.listDevices.items[0],
  deviceName: 'Triage Mac',
  logicalName: null,
}
const stalePosture = postureFixture.devices.find(
  (device) => device.verdict.state === 'stale',
)
const mdm = {
  ...mdmFixture.enrolments[0],
  enrolmentId: stalePosture.enrolmentId,
  platform: 'macos',
  modelFamily: 'Mac',
  deviceName: 'Triage MDM Mac',
}
let server
let origin
let browser

before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, hmr: false, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})

after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

function serveConsole(page, mode, beforeDevices = async () => {}) {
  return page.route('**/api/v1/**', async (route) => {
    switch (new URL(route.request().url()).pathname) {
      case '/api/v1/session':
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            ...ownerFixture.authResponses.getSession,
            capabilities: ['fleet.read'],
          },
        })
      case '/api/v1/oidc/connection':
        return route.fulfill({ json: owner.getOIDCConnection })
      case '/api/v1/dashboard':
        return route.fulfill({ json: owner.getFleetDashboard })
      case '/api/v1/mdm/credential-alarms':
        return route.fulfill({
          json: { asOf: postureFixture.asOf, alarms: [] },
        })
      case '/api/v1/devices':
        await beforeDevices(new URL(route.request().url()))
        return mode() === 'fleet-failed'
          ? route.fulfill({ json: {}, status: 503 })
          : route.fulfill({
              json: {
                ...owner.listDevices,
                items: mode() === 'empty' ? [] : [agent],
              },
            })
      case '/api/v1/mdm/enrolments':
        return route.fulfill({
          json: {
            ...mdmFixture,
            enrolments:
              mode() === 'empty' || mode() === 'fleet-failed' ? [] : [mdm],
          },
        })
      case '/api/v1/posture/devices':
        return mode() === 'posture-failed'
          ? route.fulfill({ json: {}, status: 503 })
          : route.fulfill({
              json: {
                ...postureFixture,
                complete: mode() !== 'partial',
              },
            })
      default:
        return route.fulfill({ json: {}, status: 503 })
    }
  })
}

for (const colorScheme of ['light', 'dark']) {
  test(
    `triage distinguishes missing evidence from an unavailable read (${colorScheme})`,
    { timeout: 60_000 },
    async (t) => {
      const page = await browser.newPage({
        colorScheme,
        viewport: { width: 1280, height: 900 },
      })
      t.after(() => page.close())
      const check = expect.configure({ timeout: 10_000 })
      let mode = 'complete'
      await serveConsole(page, () => mode)
      await page.goto(origin, { waitUntil: 'domcontentloaded' })
      const rail = page.getByRole('complementary').getByRole('navigation')
      const devices = rail.getByRole('link', { name: 'Devices', exact: true })
      await check(devices).toBeVisible()
      await devices.click()
      const views = page.getByRole('navigation', { name: 'Device views' })
      await views.getByRole('link', { name: 'Triage', exact: true }).click()
      await check(page).toHaveURL(/\/devices\?view=triage$/u)
      await check(page.locator('html')).toHaveAttribute(
        'data-theme',
        colorScheme,
      )
      const table = page.getByRole('table', {
        name: 'Devices by follow-up priority',
      })
      const rowFor = (name) =>
        table
          .getByRole('row')
          .filter({ has: page.getByRole('link', { name, exact: true }) })
      const agentRow = rowFor('Triage Mac')
      const mdmRow = rowFor('Triage MDM Mac')
      const compliance = (row) => row.locator('[data-label="Compliance"]')
      await check(compliance(agentRow)).toHaveText('Not evaluated')
      await check(compliance(mdmRow)).toHaveText('Stale')
      await check(mdmRow.getByRole('link')).toHaveAttribute(
        'href',
        `/devices/enrolments/${mdm.enrolmentId}`,
      )

      const refresh = async (next) => {
        mode = next
        await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      }
      await refresh('partial')
      await check(
        page.getByText(/Compliance covers part of the fleet only/u),
      ).toBeVisible()
      await check(
        compliance(agentRow),
        'Partial posture is not proof that the device was not evaluated',
      ).toHaveText('Not confirmed')
      await check(compliance(mdmRow)).toHaveText('Stale')
      for (const [row, source, observedAt] of [
        [agentRow, 'Agent activity', agent.lastSeenAt],
        [mdmRow, 'MDM check-in', mdm.lastSeenAt],
      ]) {
        const contact = row.getByRole('cell').filter({ hasText: source })
        await check(contact.locator('time')).toHaveAttribute(
          'datetime',
          new Date(observedAt).toISOString(),
        )
      }

      await refresh('posture-failed')
      await check(compliance(agentRow)).toHaveText('Not available')
      await check(compliance(mdmRow)).toHaveText('Not available')

      // A new visit has no retained identities from the earlier successful read.
      mode = 'fleet-failed'
      await page.goto(`${origin}/devices?view=triage`)
      await check(
        page.getByText('The fleet could not be loaded', { exact: true }),
      ).toBeVisible()
      await check(table).toHaveCount(0)
      await check(
        page.getByText('No devices yet', { exact: true }),
      ).toHaveCount(0)
      mode = 'empty'
      await page
        .getByRole('alert')
        .filter({ hasText: 'The fleet could not be loaded' })
        .getByRole('button', { name: 'Try again', exact: true })
        .click()
      await check(
        page.getByText('No devices yet', { exact: true }),
      ).toBeVisible()

      await rail.getByRole('link', { name: 'Home', exact: true }).click()
      await page
        .getByRole('link', {
          name: 'Previous triage (includes inactive records)',
          exact: true,
        })
        .click()
      await check(page).toHaveURL(/\/devices\?view=triage&filter=attention$/u)
      await check(
        page.getByRole('heading', { name: 'All devices', exact: true }),
      ).toBeVisible()
    },
  )
}

test('agent-only triage remains available when the MDM source fails', async (t) => {
  const page = await browser.newPage()
  t.after(() => page.close())
  await serveConsole(page, () => 'complete')
  const linux = {
    ...agent,
    name: 'Ubuntu lab',
    deviceName: 'Ubuntu lab',
    platform: 'linux',
    facts: null,
    mdmEnrolment: null,
    ddmFacts: null,
    runtimeSurfaceStatus: null,
  }
  await page.route(
    (url) => url.pathname === '/api/v1/devices',
    (route) =>
      route.fulfill({ json: { ...owner.listDevices, items: [linux] } }),
  )
  let offline = true
  await page.route(
    (url) => url.pathname === '/api/v1/mdm/enrolments',
    (route) =>
      offline ? route.fulfill({ status: 503, json: {} }) : route.fallback(),
  )
  const agentResult = page.getByRole('link', {
    name: 'Ubuntu lab',
    exact: true,
  })
  const count = page.locator('.fleet-inventory__count')
  await page.goto(origin + '/devices?view=triage&platform=linux')
  await expect(agentResult).toBeVisible()
  await expect(count).toContainText('1 loaded · 1 matching')
  await expect(count).not.toContainText('Incomplete results')
  // Removing the filter makes the MDM evidence relevant again.
  await page.goto(origin + '/devices?view=triage')
  await expect(count).toContainText('Incomplete results')
  await expect(count).not.toContainText('0 matching')
  await expect(agentResult).toHaveCount(0)
  offline = false
  await page.getByRole('button', { name: 'Refresh', exact: true }).click()
  await expect(agentResult).toBeVisible()
  await expect(
    page.getByRole('link', { name: 'Triage MDM Mac', exact: true }),
  ).toBeVisible()
  await expect(count).toContainText('2 loaded · 2 matching')
})

test(
  'device search keeps the cursor while each result loads',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    const waiting = new Map()
    let release = () => {}
    const held = new Promise((resolve) => (release = resolve))
    t.after(() => release())
    const searched = (value) =>
      new Promise((resolve) => waiting.set(value, resolve))
    await serveConsole(
      page,
      () => 'complete',
      async (url) => {
        const value = url.searchParams.get('search')
        if (value === null) return
        waiting.get(value)?.()
        await held
      },
    )
    await page.goto(`${origin}/devices`, { waitUntil: 'domcontentloaded' })
    await check(
      page.getByRole('link', { name: 'Triage Mac', exact: true }),
    ).toBeVisible()
    const search = page.getByRole('searchbox', { name: 'Search', exact: true })
    await expect(search).toHaveAttribute(
      'title',
      'Name, model, serial, ID, or device details',
    )
    await search.click()

    const first = searched('T')
    await page.keyboard.type('T')
    await first
    await check(
      page.getByRole('link', { name: 'Triage Mac', exact: true }),
    ).toHaveCount(0)
    await expect(search).toBeFocused()

    const second = searched('Tri')
    await page.keyboard.type('ri')
    await second
    await expect(search).toHaveValue('Tri')
    release()
    await check(
      page.getByRole('link', { name: 'Triage Mac', exact: true }),
    ).toBeVisible()
    await expect(search).toBeFocused()
    await check(page).toHaveURL(/[?&]search=Tri(?:&|$)/u)
  },
)

const firstDeviceId = '11111111-1111-4111-8111-111111111111'
const ordinaryDevices = Array.from({ length: 27 }, (_, index) => ({
  ...agent,
  ddmFacts: null,
  mdmEnrolment: null,
  deviceName: `Lab Mac ${String(index + 1).padStart(2, '0')}`,
  id:
    index === 0
      ? firstDeviceId
      : `20000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
  facts: {
    ...agent.facts,
    serialNumber: `LAB-MAC-${String(index + 1).padStart(2, '0')}`,
  },
}))
const longDeviceName =
  'Portable computer ' + 'engineering-workshop-'.repeat(10) + '27'

function serveInventory(
  page,
  {
    readDevices = () => ordinaryDevices.slice(0, 8),
    warning = true,
    beforeWarning,
    groups = false,
    mdmDevices = [],
  } = {},
) {
  let preferences = {
    revision: 0,
    columns: null,
    views: [],
    sharedViews: [],
    canShare: false,
  }
  const requests = []
  return page
    .route('**/*', async (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/v1/')) return route.continue()
      const method = route.request().method()
      requests.push([method, url.pathname, url.search])
      switch (url.pathname) {
        case '/api/v1/session':
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              ...ownerFixture.authResponses.getSession,
              capabilities: [
                'fleet.read',
                ...(groups
                  ? ['device-groups.read', 'device-groups.manage']
                  : []),
              ],
            },
          })
        case '/api/v1/mdm/credential-alarms':
          await beforeWarning?.()
          return route.fulfill({
            json: {
              asOf: postureFixture.asOf,
              alarms: warning
                ? [
                    {
                      kind: 'ade-token',
                      expiresAt: '2027-01-07T00:00:00Z',
                      window: '7d',
                      recordedAt: postureFixture.asOf,
                    },
                  ]
                : [],
            },
          })
        case '/api/v1/devices': {
          const devices = readDevices(url)
          return route.fulfill({
            json: Array.isArray(devices)
              ? { ...owner.listDevices, items: devices, nextCursor: null }
              : { ...owner.listDevices, ...devices },
          })
        }
        case '/api/v1/mdm/enrolments':
          return route.fulfill({
            json: {
              ...mdmFixture,
              enrolments: mdmDevices.filter(
                (item) =>
                  item.state === (url.searchParams.get('state') ?? 'active'),
              ),
            },
          })
        case '/api/v1/mdm/ade-devices':
          return route.fulfill({
            json: {
              status: 'observed',
              asOf: postureFixture.asOf,
              sync: { status: 'unknown', startedAt: null, completedAt: null },
              devices: [],
              nextCursor: null,
            },
          })
        case '/api/v1/settings/device-views': {
          if (method === 'PUT') {
            const { columns, views } = route.request().postDataJSON()
            preferences = {
              ...preferences,
              revision: preferences.revision + 1,
              columns,
              views,
            }
          }
          return route.fulfill({ json: preferences })
        }
      }
      if (/^\/api\/v1\/devices\/[^/]+$/u.test(url.pathname)) {
        const device = ordinaryDevices.find((item) =>
          url.pathname.endsWith(item.id),
        )
        if (device !== undefined)
          return route.fulfill({
            json: {
              ...owner.getDevice,
              ...device,
              livenessEvaluation: owner.listDevices.livenessEvaluation,
            },
          })
      }
      const body = consoleAnswer(url.pathname, url)
      if (body !== undefined) return route.fulfill({ json: body })
      return route.fulfill({ json: {}, status: 404 })
    })
    .then(() => requests)
}

async function serveMixedInventory(page, replies = new Map()) {
  await page.route('**/*', (route) => {
    const url = new URL(route.request().url())
    if (url.origin !== origin || route.request().method() !== 'GET')
      return route.abort()
    if (!url.pathname.startsWith('/api/v1/')) return route.continue()
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
        },
        json: {
          ...ownerFixture.authResponses.getSession,
          capabilities: roleCapabilities.owner,
        },
      })
    if (url.pathname === '/api/v1/advisory/health')
      return route.fulfill({
        json: {
          items: [
            {
              provider: 'osv',
              status: 'failing',
              lastAttemptAt: '2026-12-01T00:00:00Z',
              lastSuccessAt: null,
              advisoriesSeen: 0,
              remedyPath: '/software/vulnerabilities',
            },
          ],
        },
      })
    const response =
      replies.get(url.pathname) ?? consoleAnswer(url.pathname, url)
    return response === undefined
      ? route.fulfill({ json: {}, status: 503 })
      : route.fulfill({ json: response })
  })
}

for (const colorScheme of ['light', 'dark']) {
  test(
    `compact Owner inventory fits every default column for mixed device sources (${colorScheme})`,
    { timeout: 60_000 },
    async (t) => {
      const page = await browser.newPage({
        colorScheme,
        viewport: { width: 1280, height: 720 },
        serviceWorkers: 'block',
      })
      t.after(() => page.close())
      const check = expect.configure({ timeout: 10_000 })
      await serveMixedInventory(page)
      await page.goto(`${origin}/devices`)
      await check(page.locator('html')).toHaveAttribute(
        'data-theme',
        colorScheme,
      )
      await check(page.locator('html')).toHaveAttribute(
        'data-density',
        'compact',
      )
      await inspectAdvisory(page)
      const table = page.getByRole('table', { name: 'All devices' })
      await check(table.getByText('Agent', { exact: true })).toBeVisible()
      await check(table.getByText('MDM only', { exact: true })).toBeVisible()
      await check(
        table.getByText('Awaiting enrolment', { exact: true }).first(),
      ).toBeVisible()
      await page.evaluate(() => document.fonts.ready)
      const scroller = page
        .locator('[data-slot="table-container"]')
        .filter({ has: table })
      const firstRow = table.locator('tbody tr').first()
      const measure = () =>
        scroller.evaluate((node) => ({
          viewport: node.clientWidth,
          scroll: node.scrollWidth,
          top: node.querySelector('tbody tr').getBoundingClientRect().top,
          identity: node
            .querySelector('tbody td.console-table__primary')
            .getBoundingClientRect().width,
        }))
      t.diagnostic(JSON.stringify(await measure()))
      await check
        .poll(
          async () => {
            const { viewport, scroll } = await measure()
            return scroll - viewport
          },
          {
            message:
              'all default columns should fit without horizontal scrolling',
          },
        )
        .toBe(0)
      const { top, identity } = await measure()
      assert.ok(top < 300, `first mixed-source row begins at ${top}px`)
      assert.ok(identity >= 140, `mixed-source name column is ${identity}px`)
      await check(firstRow.locator('[data-label="Groups"]')).toBeInViewport({
        ratio: 1,
      })

      const phoneName = 'iPhone · SYNTHETIC-SERIAL'
      const phone = table.getByRole('link', { name: phoneName, exact: true })
      await check(phone).toHaveAttribute('title', phoneName)
      for (const width of [1280, 1440]) {
        await page.setViewportSize({ width, height: 800 })
        const layout = await table.evaluate((node) => {
          const rows = [...node.querySelectorAll('tbody tr')]
          const frame = node.parentElement
          const heading = (label) => {
            const cell = [...node.querySelectorAll('th')].find(
              (cell) => cell.textContent === label,
            )
            const text = document.createRange()
            text.selectNodeContents(cell)
            return text.getBoundingClientRect()
          }
          return {
            heights: rows.map((row) => row.getBoundingClientRect().height),
            overflow: frame.scrollWidth - frame.clientWidth,
            gap: heading('Management').left - heading('Platform').right,
            aligned: rows.every((row) => {
              const cell = row.querySelector('[data-label="Name"]')
              const name = cell.querySelector('a').getBoundingClientRect()
              const menu = cell.querySelector('button').getBoundingClientRect()
              return (
                menu.left >= name.right - 1 &&
                menu.right <= cell.getBoundingClientRect().right &&
                name.bottom > menu.top &&
                name.top < menu.bottom
              )
            }),
            badges: rows
              .filter((row) => row.textContent.includes('Awaiting enrolment'))
              .every((row) =>
                ['Status', 'Management'].every(
                  (label) =>
                    row
                      .querySelector(`[data-label="${label}"]`)
                      .querySelector('.ui-badge, [data-slot="status-word"]')
                      .getBoundingClientRect().height <= 32,
                ),
              ),
          }
        })
        t.diagnostic(JSON.stringify({ width, ...layout }))
        assert.equal(layout.overflow, 0)
        assert.deepEqual(layout.heights, [36, 36, 36, 36])
        assert.ok(layout.aligned, 'device actions stay next to the device name')
        assert.ok(layout.badges, 'both ADE labels fit a single line')
        assert.ok(
          layout.gap >= 12,
          'Platform and Management have distinct headings',
        )
      }
      await page.setViewportSize({ width: 1280, height: 720 })
      await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', {
          value: {
            writeText: async (value) => {
              document.documentElement.dataset.copiedDevice = value
            },
          },
        })
      })
      for (const [label, name] of [
        ['device ID', 'Lab Mac'],
        ['enrolment ID', phoneName],
        ['ADE record ID', 'UNKNOWN'],
      ]) {
        const row = table
          .getByRole('row')
          .filter({ has: page.getByRole('link', { name, exact: true }) })
        const href = await row
          .getByRole('link', { name, exact: true })
          .getAttribute('href')
        const actions = row.getByRole('button', {
          name: 'Device actions',
          exact: true,
        })
        await actions.focus()
        await page.keyboard.press('Enter')
        await page
          .getByRole('menuitem', { name: 'Copy ' + label, exact: true })
          .click()
        await check(row.getByRole('status')).toHaveText(label + ' copied')
        await check(page.locator('html')).toHaveAttribute(
          'data-copied-device',
          new URL(href, origin).pathname.split('/').at(-1),
        )
      }

      await page.goto(
        `${origin}/devices?columns=name,platform,management,compliance,facts,sourceVersions,lastSeenAt,groups,model,mdmEnrolment,enrolmentMethod,supervision,serialNumber,policyAssignmentState,createdAt,placement,assignedUser,department,location`,
      )
      await check(
        table.getByRole('columnheader', { name: 'Serial number' }),
      ).toBeAttached()
      await check(scroller).toHaveAttribute('data-overflowing', '')
      await check(
        table.getByRole('columnheader', { name: 'Location' }),
      ).toBeAttached()
    },
  )
}

test(
  'compact laptop inventory fits six records with mixed facts, check-in history and groups',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage({
      colorScheme: 'light',
      locale: 'en-GB',
      timezoneId: 'UTC',
      viewport: { width: 1280, height: 720 },
      serviceWorkers: 'block',
    })
    t.after(() => page.close())
    const at = '2026-10-13T11:00:00Z'
    const emergencyEventId = '11111111-1111-4111-8111-111111111113'
    await page.clock.setFixedTime(new Date(at))
    const agents = ordinaryDevices.slice(0, 4).map((device, index) => ({
      ...device,
      lastSeenAt: [
        '2026-10-13T10:59:37Z',
        '2026-10-12T14:20:00Z',
        '2026-10-11T09:10:00Z',
        '2026-10-07T08:00:00Z',
      ][index],
      liveness: index < 2 ? 'current' : 'stale',
      sourceVersions: {
        ...linuxAgentFixture.inventory.sourceVersions,
        agentVersion: '1.2.3-wave.45.a1b2c3d',
      },
      facts: { ...device.facts, status: index === 3 ? 'stale' : 'current' },
      ...(index === 0 ? { checkInHours: '.'.repeat(7 * 24 - 1) + '+' } : {}),
    }))
    const phone = {
      ...mdmFixture.enrolments[0],
      deviceName: 'Workshop phone',
      lastSeenAt: '2026-10-12T17:30:00Z',
    }
    const urlFor = (path) => new URL(path, origin)
    const groupPath = '/api/v1/device-groups'
    const [group] = consoleAnswer(groupPath, urlFor(groupPath)).items
    const templatePath = `${groupPath}/${group.id}/revisions/1`
    const { revision } = consoleAnswer(templatePath, urlFor(templatePath))
    const groups = [
      'Apple mobile workshop devices',
      'Personal tablet pilot',
    ].map((name, index) => ({
      ...group,
      id: `90000000-0000-4000-8000-00000000000${index + 1}`,
      name,
      memberCount: 1,
    }))
    const adePath = '/api/v1/mdm/ade-devices'
    const ade = consoleAnswer(adePath, urlFor(adePath))
    const pending = ade.devices.at(-1)
    const replies = new Map([
      [
        '/api/v1/devices',
        {
          ...owner.listDevices,
          items: agents,
          livenessEvaluation: {
            ...owner.listDevices.livenessEvaluation,
            evaluatedAt: at,
            staleCutoff: '2026-10-12T11:00:00Z',
          },
          checkInWindow: { startsAt: '2026-10-06T12:00:00Z' },
        },
      ],
      ['/api/v1/mdm/enrolments', { ...mdmFixture, enrolments: [phone] }],
      [adePath, { ...ade, devices: [pending] }],
      [groupPath, { items: groups, nextCursor: null }],
      [
        '/api/v1/mdm/credential-alarms',
        {
          asOf: at,
          alarms: [
            {
              kind: 'ade-token',
              expiresAt: '2026-10-19T12:00:00Z',
              window: '7d',
              recordedAt: at,
            },
          ],
        },
      ],
      [
        '/api/v1/audit-events/emergency',
        {
          events: [
            {
              eventId: emergencyEventId,
              kind: 'confirmation',
              occurredAt: at,
            },
          ],
          hasMore: false,
        },
      ],
      ...groups.map(({ id, name }) => [
        `${groupPath}/${id}/revisions/1`,
        {
          revision: {
            ...revision,
            groupId: id,
            name,
            mdmMembers: [{ enrolmentId: phone.enrolmentId, source: 'mdm' }],
          },
        },
      ]),
    ])
    await serveMixedInventory(page, replies)
    await page.goto(`${origin}/devices`)
    await expect(page.locator('html')).toHaveAttribute(
      'data-density',
      'compact',
    )
    await inspectAdvisory(page)
    // Concurrent warnings live in the panel, leaving the emergency link in view.
    await page.getByRole('button', { name: /^Platform health WARN/u }).click()
    const alerts = page.getByRole('dialog', { name: 'Platform alerts' })
    await expect(alerts.getByText(/ADE server token expires/u)).toBeVisible()
    await expect(
      alerts.getByRole('link', { name: 'Renewal runbook' }),
    ).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(alerts).toBeHidden()
    const health = page.getByRole('region', {
      name: 'Platform health needs attention',
    })
    await expect(health.getByText(/1 emergency access event/u)).toBeVisible()
    const reviewEvent = health.getByRole('link', { name: 'Open Audit log' })
    await expect(reviewEvent).toBeVisible()
    const eventUrl = new URL(await reviewEvent.getAttribute('href'), origin)
    assert.equal(eventUrl.pathname, '/activity/audit-export')
    assert.equal(eventUrl.searchParams.get('eventId'), emergencyEventId)
    const table = page.getByRole('table', { name: 'All devices' })
    const rows = table.locator('tbody tr')
    await expect(rows).toHaveCount(6)
    await expect(table.getByRole('columnheader')).toHaveText([
      'Select',
      'Name',
      'Status',
      'Platform',
      'Management',
      'Compliance',
      'OS version',
      'Agent release',
      'Last seen',
      'Groups',
    ])
    const record = (name) => table.getByRole('link', { name, exact: true })
    const rowFor = (name) =>
      rows.filter({ has: page.getByRole('link', { name, exact: true }) })
    for (const device of agents) {
      expect(await record(device.deviceName).getAttribute('href')).toMatch(
        new RegExp(`^/devices/${device.id}(?:\\?|$)`, 'u'),
      )
    }
    expect(await record(phone.deviceName).getAttribute('href')).toMatch(
      new RegExp(`^/devices/enrolments/${phone.enrolmentId}(?:\\?|$)`, 'u'),
    )
    expect(await record(pending.serial).getAttribute('href')).toMatch(
      new RegExp(`^/devices/automated/${pending.id}(?:\\?|$)`, 'u'),
    )
    const phoneRow = rowFor(phone.deviceName)
    for (const { id, name } of groups)
      await expect(
        phoneRow.getByRole('link', { name, exact: true }),
      ).toHaveAttribute('href', `/devices/groups/${id}`)
    await expect(
      rowFor(agents[0].deviceName).getByText('Current facts'),
    ).toBeVisible()
    await expect(
      rowFor(agents[3].deviceName).getByText('Stale facts'),
    ).toBeVisible()
    await expect(
      rowFor(agents[0].deviceName).getByRole('img', {
        name: /observed agent activity/u,
      }),
    ).toBeVisible()
    await expect(
      rowFor(agents[1].deviceName).getByText(/history unavailable/u),
    ).toBeVisible()
    await page.evaluate(() => document.fonts.ready)
    const scroller = page
      .locator('[data-slot="table-container"]')
      .filter({ has: table })
    const geometry = await scroller.evaluate((element) => {
      const rows = [...element.querySelectorAll('tbody tr')]
      const rects = rows.map((row) => row.getBoundingClientRect())
      return {
        tops: rects.map((rect) => Math.round(rect.top)),
        heights: rects.map((rect) => Math.round(rect.height)),
        fullyVisible: rects.filter(
          ({ top, bottom }) => top >= 0 && bottom <= window.innerHeight,
        ).length,
        nameWidth: rows[0]
          .querySelector('[data-label="Name"]')
          .getBoundingClientRect().width,
        overflow: element.scrollWidth - element.clientWidth,
      }
    })
    t.diagnostic(JSON.stringify(geometry))
    assert.equal(
      geometry.fullyVisible,
      6,
      'all six mixed records fit on the first screen',
    )
    assert.ok(
      geometry.tops[0] < 300,
      'the first record starts above 300 pixels',
    )
    assert.equal(geometry.overflow, 0, 'all default columns fit horizontally')
    assert.ok(
      geometry.nameWidth >= 140,
      `name column is ${geometry.nameWidth}px`,
    )
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', {
        value: {
          writeText: async (value) => {
            document.documentElement.dataset.copiedGroup = value
          },
        },
      })
    })
    for (const group of groups) {
      await phoneRow
        .getByRole('button', { name: 'Group actions', exact: true })
        .click()
      await page
        .getByRole('menuitem', {
          name: 'Copy ' + group.name + ' group ID',
          exact: true,
        })
        .click()
      await expect(page.locator('html')).toHaveAttribute(
        'data-copied-group',
        group.id,
      )
    }
  },
)

for (const colorScheme of ['light', 'dark']) {
  for (const [size, viewport] of [
    ['laptop', { width: 1280, height: 720 }],
    ['tablet', { width: 820, height: 900 }],
    ['phone', { width: 390, height: 844 }],
  ]) {
    test(
      `compact inventory with routine warning, short and long device names (${size}, ${colorScheme})`,
      { timeout: 60_000 },
      async (t) => {
        const page = await browser.newPage({
          colorScheme,
          viewport,
          isMobile: size === 'phone',
          hasTouch: size === 'phone',
          serviceWorkers: 'block',
        })
        t.after(() => page.close())
        const check = expect.configure({ timeout: 10_000 })
        let long = false
        let empty = false
        const warning = Promise.withResolvers()
        t.after(() => warning.resolve())
        if (size !== 'phone') warning.resolve()
        await serveInventory(page, {
          beforeWarning: () => warning.promise,
          readDevices: () =>
            empty
              ? []
              : ordinaryDevices
                  .slice(0, 18)
                  .map((row, index) =>
                    long && index === 0
                      ? { ...row, deviceName: longDeviceName }
                      : row,
                  ),
        })
        await page.goto(`${origin}/devices`)
        await check(page.locator('html')).toHaveAttribute(
          'data-theme',
          colorScheme,
        )
        await check(page.locator('html')).toHaveAttribute(
          'data-density',
          'compact',
        )
        const warningText = 'ADE server token expires within 7 days.'
        const table = page.getByRole('table', { name: 'All devices' })
        const first = table.getByRole('link', {
          name: 'Lab Mac 01',
          exact: true,
        })
        const state = table.locator('[data-label="Status"]').first()
        const rows = table.locator('tbody tr')
        await check(first).toBeInViewport()
        await check(state).toBeInViewport()
        if (size === 'phone') {
          await page.evaluate(() => document.fonts.ready)
          const firstRow = rows.first()
          const firstRowTop = () =>
            firstRow.evaluate((row) => row.getBoundingClientRect().top)
          const beforeWarning = await firstRowTop()
          warning.resolve()
          const alerts = page.getByRole('button', {
            name: /WARN .*open alerts/u,
          })
          await check(alerts).toBeInViewport({ ratio: 1 })
          assert.equal(
            await firstRowTop(),
            beforeWarning,
            'the late warning does not move the first row',
          )
          await alerts.click()
          const platform = page.getByRole('dialog', { name: 'Platform alerts' })
          const ade = platform
            .getByRole('listitem')
            .filter({ hasText: warningText })
          await check(ade).toBeVisible()
          await check(
            ade.getByRole('link', { name: 'Renewal runbook' }),
          ).toHaveAttribute('href', /\/runbooks\/ade-token-renewal\/$/u)
          await page.keyboard.press('Escape')
          await check(platform).toBeHidden()
          await check(alerts).toBeInViewport({ ratio: 1 })
        } else {
          await check(page.getByText(warningText)).toBeVisible()
        }
        const bounds = await rows.evaluateAll((nodes) =>
          nodes.map((row) => {
            const { top, bottom } = row.getBoundingClientRect()
            return { top, bottom }
          }),
        )
        const visible = bounds.filter(
          (row) => row.top >= 0 && row.bottom <= viewport.height,
        ).length
        t.diagnostic(
          `first row ${bounds[0].top.toFixed(1)} px, ${visible} fully visible rows`,
        )
        if (size === 'tablet') {
          const nameWidth = await rows
            .first()
            .locator('td.console-table__primary')
            .evaluate((td) => td.getBoundingClientRect().width)
          assert.ok(
            nameWidth >= 160,
            'Tablet name column is only ' + nameWidth + ' px',
          )
        }
        if (size === 'laptop') {
          if (bounds[0].top >= 300)
            t.diagnostic(
              JSON.stringify(
                await page.evaluate(() =>
                  Array.from(
                    document.querySelectorAll(
                      'main, .console-v2-shell__section-heading, .console-v2-shell__content, .console-page-header, .console-list-page__toolbar, .fleet-inventory, .fleet-inventory__count, .fleet-table thead, .fleet-table tbody tr:first-child, .platform-health-banner',
                    ),
                  ).map((node) => ({
                    name: node.className || node.tagName,
                    top: node.getBoundingClientRect().top,
                    height: node.getBoundingClientRect().height,
                  })),
                ),
              ),
            )
          assert.ok(
            bounds[0].top < 300,
            `first row begins at ${bounds[0].top}px`,
          )
          await check(
            table.locator('tbody tr').first().locator('td').last(),
          ).toBeInViewport({ ratio: 1 })
          assert.ok(visible >= 12, `only ${visible} rows are visible`)
        }
        const ensureNoPageOverflow = () =>
          check
            .poll(() =>
              page.evaluate(
                () =>
                  document.documentElement.scrollWidth -
                  document.documentElement.clientWidth,
              ),
            )
            .toBe(0)
        await ensureNoPageOverflow()

        long = true
        await page.getByRole('button', { name: 'Refresh', exact: true }).click()
        const name = table.getByRole('link', { name: longDeviceName })
        await check(name).toBeVisible()
        await check(name).toHaveAttribute('title', longDeviceName)
        if (size === 'laptop') {
          const row = rows.filter({
            has: page.getByRole('link', { name: longDeviceName, exact: true }),
          })
          const actions = row.getByRole('button', { name: 'Device actions' })
          await check(actions).toBeInViewport({ ratio: 1 })
          await actions.focus()
          await page.keyboard.press('Shift+Tab')
          await check(name).toBeFocused()
          assert.ok(
            await name.evaluate(
              (link) =>
                link.scrollHeight <= link.clientHeight &&
                link.scrollWidth <= link.clientWidth,
            ),
            'Keyboard focus exposes the full name',
          )
          await page.keyboard.press('Tab')
          await check(actions).toBeFocused()
        }
        await check(state).toBeInViewport()
        await ensureNoPageOverflow()
        empty = true
        await page.getByRole('button', { name: 'Refresh', exact: true }).click()
        await check(
          page.getByText('No devices yet', { exact: true }),
        ).toBeVisible()
        await check(table).toHaveCount(0)
        await ensureNoPageOverflow()
      },
    )
  }
}

test(
  'fresh inventory record links keep filtered paging without copying unrelated parameters',
  { timeout: 60_000 },
  async (t) => {
    const source = await browser.newPage({ serviceWorkers: 'block' })
    const fresh = await browser.newPage({ serviceWorkers: 'block' })
    t.after(() => Promise.all([source.close(), fresh.close()]))
    const check = expect.configure({ timeout: 10_000 })
    const options = {
      readDevices: (url) =>
        url.searchParams.has('cursor')
          ? { items: ordinaryDevices.slice(20), nextCursor: null }
          : { items: ordinaryDevices.slice(0, 20), nextCursor: 'fixture-next' },
    }
    await serveInventory(source, options)
    const freshReads = await serveInventory(fresh, options)
    const url = `${origin}/devices?view=triage&search=Lab+Mac&sort=name&direction=asc&unrelated=discard&cursor=not-a-return-cursor&user=out-of-scope&adePages=25`
    await source.goto(url)
    await source.getByRole('button', { name: 'Next page', exact: true }).click()
    const targetId = ordinaryDevices[26].id
    const target = source.getByRole('link', { name: 'Lab Mac 27', exact: true })
    await check(target).toBeVisible()
    const record = new URL(await target.getAttribute('href'), origin)
    assert.equal(record.pathname, `/devices/${targetId}`)
    const expected = `/devices?view=triage&search=Lab+Mac&sort=name&direction=asc&devicePage=2#fleet-row-agent%3A${targetId}`
    assert.equal(
      record.searchParams.get('returnTo'),
      expected,
      'a copied result link retains only the authorised filter, sort, page and target',
    )
    assert.deepEqual([...record.searchParams.keys()], ['returnTo'])

    await fresh.goto(record.href)
    const detail = fresh.locator('.device-record')
    await check(detail).toBeVisible()
    const back = detail.getByRole('link', { name: 'Back to results' })
    await check(back).toHaveAttribute('href', expected)
    await back.click()
    const restored = fresh.getByRole('link', {
      name: 'Lab Mac 27',
      exact: true,
    })
    await check(restored).toBeFocused()
    await check(restored).toBeInViewport()
    await check(fresh).toHaveURL(`${origin}${expected}`)
    assert.equal(
      freshReads.filter(
        ([, path, search]) =>
          path === '/api/v1/devices' &&
          new URLSearchParams(search).get('cursor') === 'fixture-next',
      ).length,
      1,
    )

    const outside = new URL(record)
    outside.searchParams.set(
      'returnTo',
      '//outside.invalid/devices?search=Lab+Mac',
    )
    await fresh.goto(outside.href)
    await check(detail).toBeVisible()
    await check(back).toHaveCount(0)

    await fresh.route(`${origin}/api/v1/devices/${targetId}`, (route) =>
      route.fulfill({ status: 403, json: { error: 'forbidden' } }),
    )
    await fresh.goto(record.href)
    await check(
      fresh
        .getByRole('alert')
        .filter({ hasText: /device/u })
        .first(),
    ).toBeVisible()
    await check(detail).toHaveCount(0)
    await check(back).toHaveCount(0)
  },
)

for (const view of ['', 'view=triage&']) {
  test(
    `fresh inventory record links restore explicit columns alone (${view ? 'Triage' : 'All devices'})`,
    { timeout: 60_000 },
    async (t) => {
      const source = await browser.newPage({ serviceWorkers: 'block' })
      const fresh = await browser.newPage({ serviceWorkers: 'block' })
      t.after(() => Promise.all([source.close(), fresh.close()]))
      const check = expect.configure({ timeout: 10_000 })
      await serveInventory(source)
      await serveInventory(fresh)
      const target = (page) =>
        page.getByRole('link', { name: 'Lab Mac 03', exact: true })
      const id = ordinaryDevices[2].id
      const base = `${origin}/devices?${view}columns=`
      await source.goto(base + 'unknown,,invalid')
      await check(target(source)).toHaveAttribute('href', `/devices/${id}`)

      await source.goto(base + 'platform,lastSeenAt')
      const record = new URL(await target(source).getAttribute('href'), origin)
      await fresh.goto(record.href)
      const expected = `/devices?${view}columns=platform%2ClastSeenAt#fleet-row-agent%3A${id}`
      const back = fresh.getByRole('link', { name: 'Back to results' })
      await check(back).toHaveAttribute('href', expected)
      await back.click()
      await check(fresh).toHaveURL(origin + expected)
      await check(target(fresh)).toBeFocused()
      await check(target(fresh)).toBeInViewport()
      const row = fresh.getByRole('row').filter({ has: target(fresh) })
      await check(row.locator('[data-label="Platform"]')).toBeVisible()
      await check(row.locator('[data-label="Last seen"]')).toBeVisible()
      await check(row.locator('[data-label="Management"]')).toHaveCount(0)

      await source.goto(
        base + 'platform,unknown,platform,lastSeenAt&unrelated=omit',
      )
      await check(target(source)).toHaveAttribute(
        'href',
        record.pathname + record.search,
      )
    },
  )
}

test(
  'fresh inventory record links keep manual source depth while ordinary links stay short',
  { timeout: 60_000 },
  async (t) => {
    const source = await browser.newPage({ serviceWorkers: 'block' })
    const fresh = await browser.newPage({ serviceWorkers: 'block' })
    t.after(() => Promise.all([source.close(), fresh.close()]))
    const check = expect.configure({ timeout: 10_000 })
    const options = {
      readDevices: (url) =>
        url.searchParams.has('cursor')
          ? { items: ordinaryDevices.slice(8, 9), nextCursor: null }
          : { items: ordinaryDevices.slice(0, 8), nextCursor: 'manual-next' },
    }
    await serveInventory(source, options)
    const reads = await serveInventory(fresh, options)
    const first = source.getByRole('link', { name: 'Lab Mac 01', exact: true })
    for (const path of [
      '/devices',
      '/devices?search=++',
      '/devices?view=triage',
    ]) {
      await source.goto(origin + path)
      await check(first).toHaveAttribute('href', `/devices/${firstDeviceId}`)
    }

    await source
      .getByRole('button', { name: 'Load more devices', exact: true })
      .click()
    const targetId = ordinaryDevices[8].id
    const target = source.getByRole('link', { name: 'Lab Mac 09', exact: true })
    await check(target).toBeVisible()
    const record = new URL(await target.getAttribute('href'), origin)
    const expected = `/devices?view=triage&agentPages=2#fleet-row-agent%3A${targetId}`
    assert.equal(
      record.searchParams.get('returnTo'),
      expected,
      'a copied result link retains the loaded page depth without an opaque cursor',
    )
    await fresh.goto(record.href)
    await check(
      fresh.getByRole('link', { name: 'Back to results' }),
    ).toHaveAttribute('href', expected)
    await fresh.getByRole('link', { name: 'Back to results' }).click()
    const restored = fresh.getByRole('link', {
      name: 'Lab Mac 09',
      exact: true,
    })
    await check(restored).toBeFocused()
    await check(restored).toBeInViewport()
    assert.equal(
      reads.filter(
        ([, path, search]) =>
          path === '/api/v1/devices' &&
          new URLSearchParams(search).get('cursor') === 'manual-next',
      ).length,
      1,
    )
  },
)

test(
  'Triage shares controls, preserves legacy scope and saves a preset',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage({ serviceWorkers: 'block' })
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    const stale = { ...ordinaryDevices[0], liveness: 'stale' }
    const inactive = {
      ...mdm,
      deviceName: 'Inactive lab tablet',
      inactivity: { hiddenByDefault: true, lastSeenAt: mdm.lastSeenAt },
    }
    const requests = await serveInventory(page, {
      readDevices: () => [stale, ordinaryDevices[1]],
      mdmDevices: [inactive],
    })
    await page.goto(`${origin}/devices?view=triage&filter=attention`)
    const views = page.getByRole('navigation', { name: 'Device views' })
    const controls = page.getByRole('region', { name: 'Fleet list controls' })
    await check(
      views.getByRole('link', { name: 'Triage', exact: true }),
    ).toHaveAttribute('aria-current', 'page')
    await check(
      controls.getByRole('button', { name: 'Needs attention ×' }),
    ).toBeVisible()
    const table = page.getByRole('table', {
      name: 'Devices by follow-up priority',
    })
    await check(table.getByRole('link', { name: 'Lab Mac 01' })).toBeVisible()
    await check(
      table.getByRole('link', { name: 'Inactive lab tablet' }),
    ).toBeVisible()
    await check(table.getByRole('link', { name: 'Lab Mac 02' })).toHaveCount(0)
    await check(page.getByText('3 loaded · 2 matching')).toBeVisible()
    assert.equal(
      requests.some(([, path]) => path === '/api/v1/mdm/ade-devices'),
      false,
    )

    const saved = page.locator('.console-saved-views')
    await saved.locator('summary').click()
    await saved.getByLabel('Save current view as').fill('Attention lab')
    await saved.getByRole('button', { name: 'Save view', exact: true }).click()
    await check(
      saved.getByRole('button', { name: 'Attention lab', exact: true }),
    ).toBeVisible()
    await views.getByRole('link', { name: 'Full list' }).click()
    await check(page.getByRole('table', { name: 'All devices' })).toBeVisible()
    await check(
      page.getByRole('link', { name: 'Inactive lab tablet' }),
    ).toHaveCount(0)
    if ((await saved.getAttribute('open')) === null)
      await saved.locator('summary').click()
    await saved
      .getByRole('button', { name: 'Attention lab', exact: true })
      .click()
    await check(page).toHaveURL(/view=triage&filter=attention/u)
    await check(
      table.getByRole('link', { name: 'Inactive lab tablet' }),
    ).toBeVisible()
  },
)

test(
  'record visit restores filter, sort, loaded pages, page position and row',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage({
      serviceWorkers: 'block',
      viewport: { width: 1280, height: 720 },
    })
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    const requests = await serveInventory(page, {
      readDevices: (url) =>
        url.searchParams.has('cursor')
          ? { items: ordinaryDevices.slice(20), nextCursor: null }
          : { items: ordinaryDevices.slice(0, 20), nextCursor: 'fixture-next' },
    })
    await page.goto(
      `${origin}/devices?view=triage&search=Lab+Mac&sort=name&direction=asc`,
    )
    await page.getByRole('button', { name: 'Next page', exact: true }).click()
    await check(page).toHaveURL(/devicePage=2/u)
    const target = page.getByRole('link', { name: 'Lab Mac 27', exact: true })
    await target.click()
    await check(page).toHaveURL(
      new RegExp(`/devices/${ordinaryDevices[26].id}(?:[?]|$)`, 'u'),
    )
    const tabs = page
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link')
    await check(tabs.first()).toBeVisible()
    await check(tabs.nth(1)).toBeVisible()
    const top = await tabs.evaluateAll((items) =>
      items.slice(0, 2).map((item) => item.getBoundingClientRect().top),
    )
    assert.equal(top[0], top[1], 'the first two record tabs must share a line')
    const back = page.getByRole('link', { name: 'Back to results' })
    await check(back).toHaveAttribute(
      'href',
      /view=triage&search=Lab\+Mac&sort=name&direction=asc&devicePage=2#fleet-row-/u,
    )
    await back.click()
    await check(target).toBeFocused()
    await check(target).toBeInViewport()
    assert.equal(
      requests.filter(
        ([, path, search]) =>
          path === '/api/v1/devices' && search.includes('cursor=fixture-next'),
      ).length,
      2,
    )
  },
)

for (const fromTriage of [false, true]) {
  const targetView = fromTriage ? 'Full list' : 'Triage'
  test(
    'retained second MDM page round trips into ' + targetView,
    { timeout: 60000 },
    async (t) => {
      const page = await browser.newPage({ serviceWorkers: 'block' })
      t.after(() => page.close())
      page.setDefaultTimeout(8000)
      await serveInventory(page, { readDevices: () => [] })
      const second = {
        ...mdm,
        enrolmentId: 'ffffffff-ffff-4fff-8fff-ffffffffffff',
        deviceName: 'Second MDM Mac',
        serialNumber: 'SECOND-MAC',
      }
      let continuations = 0
      await page.route(
        (url) => url.pathname === '/api/v1/mdm/enrolments',
        (route) => {
          const later =
            new URL(route.request().url()).searchParams.get('cursor') ===
            mdm.enrolmentId
          if (later) continuations++
          return route.fulfill({
            json: {
              ...mdmFixture,
              enrolments: [later ? second : mdm],
              nextCursor: later ? null : mdm.enrolmentId,
            },
          })
        },
      )
      await page.goto(origin + '/devices' + (fromTriage ? '?view=triage' : ''))
      await page
        .getByRole('button', {
          name: 'Load more MDM-only devices',
          exact: true,
        })
        .click()
      const target = page.getByRole('link', {
        name: 'Second MDM Mac',
        exact: true,
      })
      await expect(target).toBeVisible()
      const views = page.getByRole('navigation', { name: 'Device views' })
      const switchView = views.getByRole('link', {
        name: targetView,
        exact: true,
      })
      // The same row exists before and after both transitions. Verify that
      // the pager and then the destination view have committed before opening it.
      await expect(switchView).toHaveAttribute('href', /[?&]mdmPages=2(?:&|$)/u)
      await switchView.click()
      await expect(switchView).toHaveAttribute('aria-current', 'page')
      await expect(target).toBeVisible()
      const view = fromTriage ? '' : 'view=triage&'
      const expected = `/devices?${view}mdmPages=2#fleet-row-mdm%3A${second.enrolmentId}`
      await expect(target).toHaveAttribute(
        'href',
        `/devices/enrolments/${second.enrolmentId}?${new URLSearchParams({ returnTo: expected })}`,
      )
      await target.click()
      const back = page.getByRole('link', { name: 'Back to results' })
      await expect(back).toHaveAttribute('href', expected)
      await back.click()
      await expect(target).toBeFocused()
      await expect(target).toBeInViewport()
      await expect(
        views.getByRole('link', { name: targetView, exact: true }),
      ).toHaveAttribute('aria-current', 'page')
      assert.equal(continuations, 2)
      const search = page.getByRole('searchbox', {
        name: 'Search',
        exact: true,
      })
      await search.fill('Second')
      await expect(page).toHaveURL(/search=Second/u)
      const switchLink = views.getByRole('link', {
        name: fromTriage ? 'Triage' : 'Full list',
        exact: true,
      })
      await expect(switchLink).not.toHaveAttribute('href', /mdmPages/u)
    },
  )
}

test(
  'manual continuation is replayed on returning to a row from that page',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage({ serviceWorkers: 'block' })
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    const requests = await serveInventory(page, {
      readDevices: (url) =>
        url.searchParams.has('cursor')
          ? { items: ordinaryDevices.slice(8, 9), nextCursor: null }
          : { items: ordinaryDevices.slice(0, 8), nextCursor: 'manual-next' },
    })
    await page.goto(`${origin}/devices?view=triage`)
    await page
      .getByRole('button', { name: 'Load more devices', exact: true })
      .click()
    await check(page).toHaveURL(/view=triage&agentPages=2/u)
    const target = page.getByRole('link', { name: 'Lab Mac 09', exact: true })
    await page
      .getByRole('searchbox', { name: 'Search', exact: true })
      .fill('Mac 09')
    await check(page).toHaveURL(/search=Mac\+09/u)
    assert.equal(new URL(page.url()).searchParams.get('agentPages'), '2')
    await target.click()
    await page.getByRole('link', { name: 'Back to results' }).click()
    await check(target).toBeFocused()
    assert.equal(
      requests.filter(
        ([, path, search]) =>
          path === '/api/v1/devices' && search.includes('cursor=manual-next'),
      ).length,
      2,
    )
  },
)

test(
  'duplicate identities stay distinct and filters retain the checked identity',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage({ serviceWorkers: 'block' })
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    const duplicates = ordinaryDevices.slice(0, 2).map((device) => ({
      ...device,
      deviceName: 'Lab workbench',
    }))
    await serveInventory(page, {
      groups: true,
      readDevices: (url) =>
        url.searchParams.get('search') ? duplicates.slice(0, 1) : duplicates,
    })
    await page.goto(`${origin}/devices`)
    const table = page.getByRole('table', { name: 'All devices' })
    const names = table.getByRole('link', {
      name: 'Lab workbench',
      exact: true,
    })
    await check(names).toHaveCount(2)
    for (const [index, device] of duplicates.entries()) {
      const context = await names.nth(index).getAttribute('aria-describedby')
      await check(page.locator(`[id="${context}"]`)).toHaveText(
        `${device.facts.serialNumber} · Record ${device.id.slice(-12)}`,
      )
    }
    const checks = table.getByRole('checkbox', { name: 'Select Lab workbench' })
    await check(checks).toHaveCount(2)
    for (const [index, device] of duplicates.entries()) {
      await check(checks.nth(index)).toHaveAccessibleDescription(
        `${device.facts.serialNumber} · Record ${device.id.slice(-12)}`,
      )
    }
    await checks.first().check()
    await check(checks.first()).toBeChecked()
    await page
      .getByRole('searchbox', { name: 'Search', exact: true })
      .fill('LAB-MAC-01')
    await check(checks).toHaveCount(1)
    await check(checks.first()).toBeChecked()
    await check(names.first()).toHaveAttribute(
      'href',
      new RegExp('/devices/' + duplicates[0].id),
    )
    await checks.first().uncheck()
    await check(checks.first()).not.toBeChecked()

    const exports = page
      .locator('.fleet-tools')
      .filter({ has: page.getByText('Export', { exact: true }) })
    await exports.locator('summary').click()
    await check(
      exports.getByText('1 row on this page. Uses the selected columns.'),
    ).toBeVisible()
    await check(
      exports.getByRole('button', { name: 'Export all matching rows' }),
    ).toHaveCount(0)
    const downloaded = page.waitForEvent('download')
    await exports.getByRole('button', { name: 'Download visible CSV' }).click()
    const csv = await readFile(await (await downloaded).path(), 'utf8')
    assert.match(csv, /Lab workbench/u)
    assert.equal(csv.trimEnd().split('\n').length, 2)
  },
)

test(
  'Retired only keeps the same MDM scope when switching from Full list to Triage',
  { timeout: 60000 },
  async (t) => {
    const page = await browser.newPage({ serviceWorkers: 'block' })
    t.after(() => page.close())
    const retired = {
      ...mdm,
      enrolmentId: '61616161-6161-4161-8161-616161616161',
      deviceName: 'Archived Mac',
      state: 'retired',
    }
    const requests = await serveInventory(page, {
      mdmDevices: [mdm, retired],
      readDevices: () => [],
    })
    await page.goto(origin + '/devices?retired=true')
    const archived = page.getByRole('link', {
      name: 'Archived Mac',
      exact: true,
    })
    const active = page.getByRole('link', { name: mdm.deviceName, exact: true })
    await expect(archived).toBeVisible()
    await expect(active).toHaveCount(0)
    await page
      .getByRole('navigation', { name: 'Device views' })
      .getByRole('link', { name: 'Triage', exact: true })
      .click()
    await expect(
      page.getByRole('table', { name: 'Devices by follow-up priority' }),
    ).toBeVisible()
    await expect(archived).toBeVisible()
    await expect(active).toHaveCount(0)
    const reads = requests.filter(
      ([, path]) => path === '/api/v1/mdm/enrolments',
    )
    assert.ok(reads.length > 0)
    assert.ok(
      reads.every(
        ([, , search]) =>
          new URLSearchParams(search).get('state') === 'retired',
      ),
    )
  },
)

async function inspectAdvisory(page) {
  const advisory = page.getByText(/OSV advisory provider is failing/u)
  await expect(advisory).toHaveCount(0)
  await page.getByRole('button', { name: /^Platform health WARN/u }).click()
  await expect(advisory).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(advisory).toBeHidden()
}
