import { verifiedMacResponse } from '../../../test/fixtures/verified-mac.mjs'
import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerContract from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import { ownerReadResponseFixtures as owner } from '../../../e2e/fixtures/owner-device-fixture.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'
import declarationRead from '../mdm-declarations/device-evidence.fixture.json' with { type: 'json' }
import baselineRead from '../../../../internal/httpapi/testdata/security-baseline/observed.json' with { type: 'json' }

const agent = owner.getDevice
const endpointPath = `/api/v1/devices/${agent.id}`
const baselinePath = `${endpointPath}/mdm/security-baseline`
const channel = declarationRead.mdm.declarative.channels[0]
const enrolledAgent = {
  ...agent,
  mdmEnrolment: {
    status: 'enrolled',
    supervised: true,
    enrolmentId: channel.enrolmentId,
    inactivity: { lastSeenAt: '2026-10-07T15:22:32Z', hiddenByDefault: false },
  },
}
const nativeEnrolment = owner.getMDMEnrolment
const nativePath = `/devices/enrolments/${nativeEnrolment.enrolment.enrolmentId}`
const adeDetail = owner['ade.detail']
const pending = {
  ...adeDetail.device,
  id: 'UEVORElORw',
  serial: 'PENDING',
  enrollment: {
    ...adeDetail.device.enrollment,
    state: 'pending',
    active: null,
  },
}
const rawFacts = Array.from({ length: 2_375 }, (_, index) => ({
  path: `fixture.observation.${String(index + 1).padStart(4, '0')}`,
  value: { measurement: index + 1 },
  source: 'fixture.observation',
  observedAt: '2026-10-07T15:22:32Z',
}))
const correlatedRead = {
  ...declarationRead,
  deviceId: agent.id,
  mdm: {
    ...declarationRead.mdm,
    correlation: {
      status: 'verified',
      confidence: 'verified',
      evidence: { basis: 'complete-current-tuple', tuple: 'complete' },
      evaluatedAt: '2026-10-07T15:22:32Z',
    },
    declarative: {
      ...declarationRead.mdm.declarative,
      channels: [{ ...channel, statusFacts: rawFacts, inventoryFacts: [] }],
    },
  },
}
let server
let browser
let origin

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

async function openRecord(
  t,
  { path, correlated = false, viewport, colorScheme } = {},
) {
  const page = await browser.newPage({
    viewport,
    isMobile: viewport?.width === 390,
    hasTouch: viewport?.width === 390,
    colorScheme,
    serviceWorkers: 'block',
  })
  t.after(() => page.close())
  const reads = []
  const writes = []
  let logicalName = nativeEnrolment.enrolment.logicalName ?? null
  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/v1/')) return route.continue()
    const request = route.request()
    if (request.method() !== 'GET')
      writes.push([url.pathname, request.postDataJSON()])
    else reads.push(url.pathname + url.search)
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
        },
        json: {
          ...ownerContract.authResponses.getSession,
          capabilities: ['fleet.read', 'fleet.metadata.manage', 'policy.read'],
        },
      })
    if (correlated) {
      const pair = verifiedMacResponse(url, agent.id, channel.enrolmentId)
      if (pair) return route.fulfill({ json: pair })
    }
    if (url.pathname === endpointPath && correlated)
      return route.fulfill({
        json: {
          ...enrolledAgent,
          livenessEvaluation: owner.listDevices.livenessEvaluation,
        },
      })
    if (url.pathname === `${endpointPath}/mdm` && correlated)
      return route.fulfill({ json: correlatedRead })
    if (url.pathname === baselinePath)
      return route.fulfill({ json: { ...baselineRead, deviceId: agent.id } })
    if (
      url.pathname ===
      `/api/v1/mdm/enrolments/${nativeEnrolment.enrolment.enrolmentId}`
    )
      return route.fulfill({
        json: {
          ...nativeEnrolment,
          enrolment: { ...nativeEnrolment.enrolment, logicalName },
          settingsCommands: {
            actions: [
              { action: 'device-name', available: true, reason: null },
              ...[
                'time-zone',
                'wallpaper',
                'data-roaming',
                'personal-hotspot',
                'bluetooth',
              ].map((action) => ({
                action,
                available: false,
                reason: 'Unavailable in this read',
              })),
            ],
          },
        },
      })
    if (
      url.pathname ===
        `/api/v1/mdm/enrolments/${nativeEnrolment.enrolment.enrolmentId}/operator-metadata/details` &&
      request.method() === 'POST'
    ) {
      logicalName = request.postDataJSON().logicalName
      return route.fulfill({
        json: {
          action: 'mdm.details.set',
          deviceId: nativeEnrolment.enrolment.enrolmentId,
          subjectId: nativeEnrolment.enrolment.enrolmentId,
          recordedAt: rawFacts[0].observedAt,
          replayed: false,
        },
      })
    }
    if (
      url.pathname ===
        `/api/v1/mdm/enrolments/${nativeEnrolment.enrolment.enrolmentId}/settings-commands` &&
      request.method() === 'POST'
    ) {
      return route.fulfill({
        status: 202,
        json: {
          enrolmentId: nativeEnrolment.enrolment.enrolmentId,
          commandUuid: 'b0673f58-ddde-4932-bbea-afa68d49476b',
          command: 'Settings',
          item: 'DeviceName',
          state: 'queued',
          requestedAt: rawFacts[0].observedAt,
        },
      })
    }
    if (url.pathname === `/api/v1/mdm/ade-devices/${pending.id}`)
      return route.fulfill({ json: { ...adeDetail, device: pending } })
    const json = consoleAnswer(url.pathname, url)
    return json === undefined
      ? route.fulfill({ status: 404, json: {} })
      : route.fulfill({ json })
  })
  await page.goto(`${origin}${path}`, { waitUntil: 'domcontentloaded' })
  return { page, reads, writes }
}

test(
  'a linked Mac opens baseline directly and searches all 2,375 reported facts separately',
  { timeout: 60_000 },
  async (t) => {
    const { page, reads } = await openRecord(t, {
      path: `/devices/${agent.id}?tab=configuration#record-group-baseline`,
      correlated: true,
      viewport: { width: 1280, height: 720 },
    })
    const check = expect.configure({ timeout: 10_000 })
    const record = page.locator('.device-record')
    const baseline = record.getByRole('region', {
      name: 'Security baseline resulting state',
    })
    await check(baseline).toBeVisible()
    await check(
      baseline.getByRole('heading', {
        name: 'Security baseline resulting state',
        exact: true,
      }),
    ).toBeInViewport()
    await check(
      record.getByRole('table', { name: 'Declarative facts' }),
    ).toHaveCount(0)
    assert.equal(
      reads.filter((path) => path === `${endpointPath}/mdm`).length,
      0,
    )
    assert.ok(reads.includes(endpointPath + '/mdm?view=identity'))
    await check(record.getByRole('list', { name: 'Connections' })).toHaveText(
      'BrewMDM agentMDM',
    )
    const summary = record.locator('.device-record__summary')
    await check(
      summary.getByText('Agent check-in', { exact: true }),
    ).toBeVisible()
    await check(
      summary.getByText('MDM check-in', { exact: true }),
    ).toBeVisible()
    await check(
      summary.getByText('Agent facts collected', { exact: true }),
    ).toBeVisible()
    await check(
      summary.getByText('Homebrew compliance', { exact: true }),
    ).toBeVisible()
    await check(
      summary.getByText('Policy assignment', { exact: true }),
    ).toBeVisible()
    await summary.locator('summary').click()
    await check(summary.getByText('Device ID', { exact: true })).toBeVisible()
    await check(
      summary.getByText('Enrolment ID', { exact: true }),
    ).toBeVisible()
    await check(
      summary.getByRole('button', { name: 'Copy Enrolment ID' }),
    ).toBeVisible()

    const nav = record.getByRole('navigation', {
      name: 'MDM configuration sections',
      exact: true,
    })
    await nav.getByRole('link', { name: 'Reported facts', exact: true }).click()
    await check(page).toHaveURL(/tab=configuration&section=reported-facts$/u)
    await check(baseline).toHaveCount(0)
    const mdm = record.getByRole('region', { name: 'MDM record evidence' })
    const table = mdm.getByRole('table', { name: 'Declarative facts' })
    await check(table.locator('tbody tr')).toHaveCount(25)
    assert.equal(
      reads.filter((read) => read === endpointPath + '/mdm').length,
      1,
    )
    await check(record.getByText(/25 of 2375 matching/u)).toBeVisible()
    await record.getByRole('button', { name: 'Next page', exact: true }).click()
    await check(
      table.getByText('fixture.observation.0026', { exact: true }),
    ).toBeVisible()
    await record
      .getByRole('searchbox', { name: 'Search declarative facts' })
      .fill('fixture.observation.2375')
    await check(table.locator('tbody tr')).toHaveCount(1)
    await check(
      table.getByText('fixture.observation.2375', { exact: true }),
    ).toBeVisible()
    await check(
      record.getByText(/1 of 1 matching · 2375 reported facts/u),
    ).toBeVisible()
    // A stale identity read must never attach another device channel's
    // observations to this verified workspace after Refresh.
    const moved = structuredClone(correlatedRead)
    moved.mdm.declarative.channels[0].enrolmentId =
      '88888888-8888-4888-8888-888888888888'
    await page.route(
      (url) => url.pathname === endpointPath + '/mdm' && !url.search,
      (route) => route.fulfill({ json: moved }),
    )
    await mdm.getByRole('button', { name: 'Refresh declarations' }).click()
    await check(
      mdm.getByText(/The complete declaration read is unavailable/),
    ).toBeVisible()
    await check(table).toHaveCount(0)
    await page.goBack()
    await check(baseline).toBeVisible()
    await check(table).toHaveCount(0)
  },
)

test(
  'a normal Mac opens the seeded legacy declaration tab and preserves linked source context',
  { timeout: 60_000 },
  async (t) => {
    const returnTo = `/compliance/device-posture?platform=macos#result-${agent.id}`
    const { page } = await openRecord(t, {
      path: `/devices/${agent.id}?tab=declarations&returnTo=${encodeURIComponent(returnTo)}#declarative-management`,
    })
    const check = expect.configure({ timeout: 10_000 })
    const record = page.locator('.device-record')
    await check(
      record.getByRole('heading', { name: agent.name, exact: true }),
    ).toBeVisible()
    await check(
      record.getByText('BrewMDM agent', { exact: true }),
    ).toBeVisible()
    await check(
      record
        .locator('.device-record__channels')
        .getByText('MDM', { exact: true }),
    ).toHaveCount(0)
    await check(
      record.getByRole('link', { name: 'Declarations', exact: true }),
    ).toHaveAttribute('aria-current', 'page')
    await check(
      record.getByText('No MDM channel linked', { exact: true }),
    ).toBeVisible()
    await record
      .getByRole('link', { name: 'Effective settings', exact: true })
      .click()
    await check(
      record.getByRole('link', { name: 'Back to results' }),
    ).toHaveAttribute('href', returnTo)
    await check(
      record.getByRole('link', { name: 'Effective settings', exact: true }),
    ).toHaveAttribute('aria-current', 'page')
  },
)

for (const colorScheme of ['light', 'dark']) {
  test(
    `native MDM and pending ADE remain inspection-first on a phone (${colorScheme})`,
    { timeout: 60_000 },
    async (t) => {
      const { page, writes } = await openRecord(t, {
        path: nativePath,
        viewport: { width: 390, height: 844 },
        colorScheme,
      })
      const check = expect.configure({ timeout: 10_000 })
      const record = page.locator('.device-record')
      await check(page.locator('html')).toHaveAttribute(
        'data-theme',
        colorScheme,
      )
      const editor = record.getByRole('region', { name: 'Logical name' })
      await check(
        record.getByText('MDM check-in', { exact: true }),
      ).toBeVisible()
      await check(
        record
          .locator('.device-record__channels')
          .getByText('BrewMDM agent', { exact: true }),
      ).toHaveCount(0)
      await check(
        editor.getByRole('textbox', { name: 'Logical name' }),
      ).toHaveCount(0)
      await editor.getByRole('button', { name: 'Edit name' }).click()
      const name = editor.getByRole('textbox', { name: 'Logical name' })
      await name.fill('Lab console name')
      await editor.getByRole('button', { name: 'Save logical name' }).click()
      await check(editor.getByRole('status')).toHaveText('Logical name saved.')
      assert.equal(writes.length, 1)
      assert.match(writes[0][0], /operator-metadata\/details$/u)
      await name.fill('Lab device rename')
      await editor.getByRole('button', { name: 'Review device rename' }).click()
      const confirmation = record.getByRole('dialog', {
        name: 'Rename the device?',
      })
      await check(confirmation).toContainText('Lab device rename')
      await check(confirmation).toContainText(
        nativeEnrolment.enrolment.enrolmentId,
      )
      assert.equal(writes.length, 1)
      await confirmation
        .getByRole('button', { name: 'Cancel', exact: true })
        .click()
      await check(confirmation).toHaveCount(0)
      assert.equal(writes.length, 1)
      await editor.getByRole('button', { name: 'Review device rename' }).click()
      await confirmation
        .getByRole('button', { name: 'Save and queue rename' })
        .click()
      await check(editor.getByRole('status')).toHaveText(
        'Logical name saved. Rename queued, awaiting device inventory.',
      )
      assert.equal(writes.length, 3)
      assert.match(
        writes[2][0],
        new RegExp(
          `${nativeEnrolment.enrolment.enrolmentId}/settings-commands$`,
        ),
      )
      assert.deepEqual(writes[2][1], {
        command: 'Settings',
        item: 'DeviceName',
        deviceName: 'Lab device rename',
      })

      await page.goto(`${origin}/devices/automated/${pending.id}`, {
        waitUntil: 'domcontentloaded',
      })
      await check(
        record.getByRole('heading', { name: pending.serial, exact: true }),
      ).toBeVisible()
      await check(
        record.getByText('ADE pending', { exact: true }),
      ).toBeVisible()
      await check(
        record.getByText('Available after enrolment', { exact: true }),
      ).toBeVisible()
      await check(
        record.getByText('ADE evidence time', { exact: true }),
      ).toBeVisible()
      await check
        .poll(() =>
          page.evaluate(
            () =>
              document.documentElement.scrollWidth -
              document.documentElement.clientWidth,
          ),
        )
        .toBe(0)
    },
  )
}
