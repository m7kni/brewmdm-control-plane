import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect as playwrightExpect } from '@playwright/test'
import { createServer } from 'vite'
import mdmFixture from '../../../../internal/httpapi/testdata/mdm-enrolment-read/list.json' with { type: 'json' }
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import fixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const expect = playwrightExpect.configure({ timeout: 10_000 })
const owner = fixture.ownerResponses
const agent = { ...owner.listDevices.items[0], updateRing: 'early' }
const mdm = { ...mdmFixture.enrolments[0], deviceName: 'Lab iPhone' }
const devicesPath = '/api/v1/devices'
const ringPath = `${devicesPath}/${agent.id}/update-ring`
const ringSuccess = { status: 204 }
const preferencesPath = '/api/v1/settings/device-views'
const csrf = 'fixture'
const savedView = {
  name: 'Lab devices',
  query: 'search=Lab&columns=name',
  shared: false,
}

async function openDevices(browser, origin, access) {
  const context = await browser.newContext({
    serviceWorkers: 'block',
    viewport: { width: 1440, height: 900 },
  })
  let preferences = {
    revision: 1,
    columns: access === 'manage' ? 'name' : 'name,updateRing',
    views: [savedView],
    canShare: false,
    sharedViews: [],
  }
  let ring = access === 'hidden' ? undefined : agent.updateRing
  const releaseFailure = Promise.withResolvers()
  const writes = []
  const readsAfterSave = []
  await context.route('**/*', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    const method = request.method()
    const { pathname } = url
    if (
      method === 'PUT' &&
      pathname === preferencesPath &&
      access === 'manage'
    ) {
      const { columns, views } = request.postDataJSON()
      preferences = { ...preferences, revision: 2, columns, views }
      return route.fulfill({ json: preferences })
    }
    if (method !== 'GET') {
      writes.push({
        method,
        path: pathname + url.search,
        body: request.postDataJSON(),
        contentType: request.headers()['content-type'],
        csrf: request.headers()['x-csrf-token'],
        idempotencyKey: request.headers()['idempotency-key'],
      })
      if (access !== 'manage' || method !== 'PUT' || pathname !== ringPath)
        return route.fulfill({ status: 405 })
      if (writes.length === 1) {
        await releaseFailure.promise
        return route.fulfill({ status: 503 })
      }
      ring = request.postDataJSON().ring
      return route.fulfill(ringSuccess)
    }
    if (!pathname.startsWith('/api/')) return route.continue()
    switch (pathname) {
      case '/api/v1/session':
        return route.fulfill({
          headers: {
            'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
          },
          json: {
            ...fixture.authResponses.getSession,
            role: access === 'manage' ? 'admin' : 'auditor',
            ownerAuthority: false,
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
            capabilities: [
              'fleet.read',
              ...(access === 'hidden' ? [] : ['fleet.ring.read']),
              ...(access === 'manage' ? ['fleet.ring.manage'] : []),
            ],
          },
        })
      case '/api/v1/oidc/connection':
        return route.fulfill({ json: owner.getOIDCConnection })
      case '/api/v1/dashboard':
        return route.fulfill({ json: owner.getFleetDashboard })
      case preferencesPath:
        return route.fulfill({ json: preferences })
      case devicesPath: {
        const search = url.searchParams.get('search')
        if (ring === 'canary') readsAfterSave.push(search)
        return route.fulfill({
          json: {
            ...owner.listDevices,
            items: [
              {
                ...agent,
                updateRing: ring,
                logicalName: ring === 'canary' ? 'Ring verified' : null,
              },
            ],
          },
        })
      }
      case '/api/v1/mdm/enrolments':
        return route.fulfill({ json: { ...mdmFixture, enrolments: [mdm] } })
      default:
        return route.fulfill({ status: 404 })
    }
  })
  const page = await context.newPage()
  page.setDefaultTimeout(10_000)
  await page.goto(origin, { waitUntil: 'domcontentloaded' })
  await page
    .getByRole('complementary')
    .getByRole('navigation')
    .getByRole('link', { name: 'Devices', exact: true })
    .click()
  await expect(page).toHaveURL(`${origin}/devices`)
  const main = page.getByRole('main')
  await expect(
    page.getByRole('heading', { name: 'All devices', level: 1, exact: true }),
  ).toBeVisible()
  const table = main.getByRole('table', { name: 'All devices', exact: true })
  const rowFor = (name) =>
    table.getByRole('row').filter({
      has: page.getByRole('link', { name, exact: true }),
    })
  await expect(rowFor(agent.name)).toBeVisible()
  return { page, main, table, rowFor, writes, readsAfterSave, releaseFailure }
}

async function probeRingResponse(browser, origin) {
  const page = await browser.newPage({ serviceWorkers: 'block' })
  const documentURL = `${origin}/ring-response-probe`
  const responseURL = `${origin}${ringPath}`
  try {
    await page.route('**/*', (route) => {
      const request = route.request()
      if (request.url() === responseURL && request.method() === 'PUT')
        return route.fulfill(ringSuccess)
      if (request.url() === documentURL && request.method() === 'GET')
        return route.fulfill({
          contentType: 'text/html',
          body: '<!doctype html>',
        })
      return route.abort()
    })
    await page.goto(documentURL)
    return await page.evaluate(async (url) => {
      const response = await fetch(url, { method: 'PUT' })
      return {
        status: response.status,
        contentType: response.headers.get('content-type'),
        body: response.body === null ? 'null' : 'stream',
        byteLength: (await response.arrayBuffer()).byteLength,
      }
    }, responseURL)
  } finally {
    await page.close()
  }
}

test(
  'All devices shared ring control preserves disclosure, save retry and read access',
  { timeout: 90_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, hmr: false, ws: false },
    })
    let browser
    t.after(async () => {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    })
    await server.listen()
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    const {
      page,
      main,
      table,
      rowFor,
      writes,
      readsAfterSave,
      releaseFailure,
    } = await openDevices(browser, origin, 'manage')
    const trigger = (name, area = main) =>
      area.getByText(name, { exact: true }).and(area.locator('summary'))
    const ringHeader = (table) =>
      table.getByRole('columnheader', { name: 'Update ring', exact: true })
    const columnToggle = (main) =>
      main.getByRole('checkbox', { name: 'Update ring', exact: true })
    const filters = main.getByRole('combobox', {
      name: 'Authority',
      exact: true,
    })
    const saved = main.getByRole('button', {
      name: savedView.name,
      exact: true,
    })
    const columns = columnToggle(main)
    for (const [summary, content] of [
      [trigger('Filters'), filters],
      [trigger('Saved views'), saved],
      [trigger('Columns'), columns],
    ]) {
      await expect(summary.locator('button')).toHaveCount(0)
      await expect(content).toBeHidden()
      await summary.click()
      await expect(content).toBeVisible()
      await summary.press('Space')
      await expect(content).toBeHidden()
    }
    await trigger('Saved views').click()
    await saved.click()
    await expect(page).toHaveURL(`${origin}/devices?${savedView.query}`)
    await expect(ringHeader(table)).toHaveCount(0)
    await trigger('Columns').click()
    await expect(saved).toBeHidden()
    await columns.check()
    await expect(ringHeader(table)).toBeVisible()
    await trigger('Columns').click()
    await expect(columns).toBeHidden()

    const mdmRow = rowFor(mdm.deviceName)
    await expect(
      mdmRow.getByRole('cell', { name: 'Not applicable' }),
    ).toBeVisible()
    await expect(mdmRow.getByRole('combobox')).toHaveCount(0)
    await expect(mdmRow.getByRole('button', { name: 'Save ring' })).toHaveCount(
      0,
    )
    const agentRow = rowFor(agent.name)
    const ring = agentRow.getByRole('combobox', {
      name: `Update ring for ${agent.name}`,
      exact: true,
    })
    const save = agentRow.getByRole('button', {
      name: 'Save ring',
      exact: true,
    })
    const alert = agentRow.getByRole('alert')
    await expect(ring).toHaveValue('early')
    await expect(ring.locator('option')).toHaveText([
      'Canary',
      'Early',
      'Broad',
    ])
    await expect(save).toBeDisabled()
    const sharedChevron = await ring
      .locator('..')
      .locator('[data-slot="native-select-icon"]')
      .isVisible()
    await t.test('renders the shared update ring chevron', () => {
      assert.ok(
        sharedChevron,
        'Update ring select does not render the shared chevron',
      )
    })

    await t.test(
      'reads back the active list after the ring save retry',
      async (step) => {
        await ring.selectOption({ label: 'Canary' })
        await expect(save).toBeEnabled()
        try {
          await save.click()
          await expect(ring).toBeDisabled()
          await expect(
            agentRow.getByRole('button', { name: 'Saving…', exact: true }),
          ).toBeDisabled()
        } finally {
          releaseFailure.resolve()
        }
        await expect(alert).toHaveText(
          'The ring assignment was not saved. Retry or refresh this row.',
        )
        await expect(ring).toBeEnabled()
        await expect(ring).toHaveValue('canary')
        const [response] = await Promise.all([
          page.waitForResponse(
            (response) =>
              new URL(response.url()).pathname.endsWith('/update-ring') &&
              response.request().method() === 'PUT',
          ),
          save.click(),
        ])
        const status = response.status()
        const contentType = await response.headerValue('content-type')
        step.diagnostic(
          `Ring retry response: ${JSON.stringify({ status, contentType })}`,
        )
        assert.equal(status, 204)
        assert.equal(contentType, null)
        const expectedWrite = {
          method: 'PUT',
          path: ringPath,
          body: { ring: 'canary' },
          contentType: 'application/json',
          csrf,
          idempotencyKey: undefined,
        }
        assert.deepEqual(writes, [expectedWrite, expectedWrite])
        try {
          await expect(
            agentRow.getByText('Logical name: Ring verified'),
          ).toBeVisible()
        } catch (error) {
          step.diagnostic(
            `Readback state after the 204: ${JSON.stringify({ readsAfterSave, failureShown: await alert.isVisible() })}`,
          )
          throw error
        }
        await expect(ring).toHaveValue('canary')
        await expect(save).toBeDisabled()
        await expect(alert).toHaveCount(0)
        assert.deepEqual(writes, [expectedWrite, expectedWrite])
        assert.deepEqual([...new Set(readsAfterSave)], ['Lab'])
      },
    )

    await t.test(
      'reports Chromium fetch body shape for the empty 204 fixture',
      async (step) => {
        const { status, contentType, body, byteLength } =
          await probeRingResponse(browser, origin)
        step.diagnostic(
          `Isolated Chromium fetch: ${JSON.stringify({ status, contentType, body, byteLength })}`,
        )
        assert.deepEqual(
          { status, contentType, byteLength },
          { status: 204, contentType: null, byteLength: 0 },
        )
      },
    )

    const reader = await openDevices(browser, origin, 'read')
    await expect(ringHeader(reader.table)).toBeVisible()
    const readOnlyRow = reader.rowFor(agent.name)
    await expect(
      readOnlyRow.getByRole('cell', { name: 'Early', exact: true }),
    ).toBeVisible()
    await expect(readOnlyRow.getByRole('combobox')).toHaveCount(0)
    await expect(
      readOnlyRow.getByRole('button', { name: 'Save ring' }),
    ).toHaveCount(0)
    assert.deepEqual(reader.writes, [])

    const hidden = await openDevices(browser, origin, 'hidden')
    await trigger('Columns', hidden.main).click()
    await expect(
      hidden.main.getByText('Visible columns', { exact: true }),
    ).toBeVisible()
    await expect(columnToggle(hidden.main)).toHaveCount(0)
    await expect(ringHeader(hidden.table)).toHaveCount(0)
    await expect(hidden.table.getByRole('combobox')).toHaveCount(0)
    assert.deepEqual(hidden.writes, [])
  },
)
