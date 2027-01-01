import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const checkId = '11111111-1111-4111-8111-111111111111'
const scheduleId = '22222222-2222-4222-8222-222222222222'
const device = {
  ...ownerFixture.ownerResponses.getDevice,
  id: '55555555-5555-4555-8555-555555555555',
}
const clipboardRefusal = 'Fixture clipboard write refused'
const check = {
  id: checkId,
  name: 'Workstation check',
  description: 'Read-only workstation diagnosis.',
  subcommand: 'doctor',
  createdAt: '2026-11-27T09:00:00Z',
  groups: [],
  scheduleIds: [scheduleId],
  runs: [
    {
      id: '33333333-3333-4333-8333-333333333333',
      actorUserId: '44444444-4444-4444-8444-444444444444',
      trigger: 'scheduled',
      scheduleId,
      createdAt: '2026-11-28T09:00:00Z',
      results: [
        {
          endpointId: device.id,
          outcome: 'unreachable',
          change: 'no_previous_result',
          exitStatus: null,
        },
      ],
    },
  ],
}
const neverRun = {
  ...check,
  id: '66666666-6666-4666-8666-666666666666',
  name: 'Spare workstation check',
  createdAt: '2026-11-26T09:00:00Z',
  scheduleIds: [],
  runs: [],
}

test(
  'Vetted commands keeps the list first and opens only the selected check',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    const firstRead = Promise.withResolvers()
    const readStarted = Promise.withResolvers()
    let response = 'populated'
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage({
        serviceWorkers: 'block',
        viewport: { width: 1280, height: 800 },
      })
      await page.clock.install({ time: new Date('2026-08-08T10:00:00Z') })
      const clipboardErrors = []
      page.on('pageerror', (error) => {
        if (error.message.includes(clipboardRefusal))
          clipboardErrors.push(error.message)
      })
      await page.addInitScript(
        ({ fixtureOrigin, refusal }) => {
          if (location.origin !== fixtureOrigin) return
          document.cookie =
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict'
          let rejectNextWrite = true
          Object.defineProperty(navigator, 'clipboard', {
            value: {
              writeText: async (text) => {
                if (rejectNextWrite) {
                  rejectNextWrite = false
                  throw new Error(refusal)
                }
                sessionStorage.setItem('copied-id', text)
              },
            },
          })
        },
        { fixtureOrigin: origin, refusal: clipboardRefusal },
      )
      const writes = []
      await page.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin === origin && request.method() === 'POST') {
          writes.push({ path: url.pathname, body: request.postDataJSON() })
          if (url.pathname === '/api/v1/vetted-commands')
            return route.fulfill({ status: 201, json: check })
        }
        if (url.origin !== origin || request.method() !== 'GET')
          return route.abort()
        switch (url.pathname) {
          case '/api/v1/session':
            return route.fulfill({
              json: {
                ...ownerFixture.authResponses.getSession,
                capabilities: [
                  'fleet.read',
                  'commands.read',
                  'commands.run',
                  'vetted-commands.run',
                  'vetted-commands.manage',
                ],
              },
            })
          case '/api/v1/devices':
            return route.fulfill({ json: { items: [], nextCursor: null } })
          case `/api/v1/devices/${device.id}`:
            return route.fulfill({ json: device })
          case '/api/v1/vetted-commands':
            readStarted.resolve()
            await firstRead.promise
            return response === 'failed'
              ? route.fulfill({ status: 503, json: {} })
              : route.fulfill({
                  json: {
                    items: response === 'empty' ? [] : [check, neverRun],
                  },
                })
          default:
            return url.pathname.startsWith('/api/')
              ? route.fulfill({ status: 404, json: {} })
              : route.continue()
        }
      })

      await page.goto(origin)
      await page
        .getByRole('complementary')
        .getByRole('link', { name: 'Configuration', exact: true })
        .click()
      await page
        .getByRole('navigation', { name: 'Configuration navigation' })
        .getByRole('link', { name: 'Commands', exact: true })
        .click()
      await expect(page).toHaveURL(/\/library\/commands$/u)
      const loading = page.getByRole('status', { name: 'Loading saved checks' })
      await readStarted.promise
      const showedLoading = await loading.count()
      firstRead.resolve()

      const table = page.getByRole('table', { name: 'Saved vetted commands' })
      const row = table.getByRole('row').filter({ hasText: check.name }).first()
      const description = page.getByText(check.description, { exact: true })
      await expect(row).toBeInViewport()
      const firstRow = await row.boundingBox()
      const firstViewDetails = await description.count()
      console.info(
        `Vetted commands at 1280 × 800: first row y=${firstRow.y}, height=${firstRow.height}, mounted detail descriptions=${firstViewDetails}`,
      )
      // On the base, every matched check's details are open below the table.
      await expect(description).toHaveCount(0)
      expect(showedLoading).toBe(1)
      await expect(table.getByText(checkId, { exact: true })).toHaveCount(0)
      await expect(row).toContainText('1 unreachable')

      const createButton = page.getByRole('button', {
        name: 'Save a vetted command',
      })
      await createButton.click()
      const create = page.getByRole('dialog', { name: 'Save a vetted command' })
      await expect(
        create.getByRole('textbox', { name: 'Name', exact: true }),
      ).toBeVisible()
      await create
        .getByRole('button', { name: 'Close Save a vetted command' })
        .click()

      const search = page.getByRole('searchbox', {
        name: 'Search saved checks',
      })
      await search.fill('workstation')
      await table.getByRole('button', { name: 'Check', exact: true }).click()
      await expect(table.getByRole('row').nth(1)).toContainText(neverRun.name)
      const runFilter = page.getByLabel('Run history')
      await runFilter.selectOption('has-run')
      await expect(table.getByText(neverRun.name, { exact: true })).toHaveCount(
        0,
      )
      const openCheck = table.getByRole('button', {
        name: check.name,
        exact: true,
      })
      await openCheck.click()
      const detail = page.getByRole('dialog', { name: check.name })
      await expect(detail.getByText(check.description)).toBeVisible()
      const sections = detail.getByRole('navigation', {
        name: 'Check sections',
      })
      await sections.getByRole('link', { name: 'Schedules' }).click()
      await expect(detail.locator('#check-schedules')).toBeFocused()
      await sections.getByRole('link', { name: 'Run history' }).click()
      await expect(page).toHaveURL(
        origin + '/library/commands?check=' + checkId + '#check-runs',
      )
      await expect(detail.locator('#check-runs')).toBeFocused()
      await expect(
        detail.getByText(`Scheduled receipt (${scheduleId})`, { exact: false }),
      ).toBeVisible()
      await expect(
        detail
          .getByRole('row')
          .filter({ hasText: 'Unreachable (did not run)' }),
      ).toContainText('no previous result')
      const runNow = detail.getByRole('button', { name: 'Run now' })
      await runNow.click()
      const confirmation = page.getByRole('dialog', {
        name: 'Run vetted command',
      })
      await expect(
        confirmation.getByText(check.name, { exact: true }),
      ).toBeVisible()
      await confirmation.getByRole('button', { name: 'Cancel' }).click()
      await expect(runNow).toBeFocused()

      const outcome = detail.getByRole('row').filter({ hasText: device.name })
      const copyDevice = outcome.getByRole('button', { name: 'Copy device ID' })
      const copied = outcome.getByRole('button', {
        name: 'Copied',
        exact: true,
      })
      const clipboard = () =>
        page.evaluate(() => sessionStorage.getItem('copied-id'))
      await expect(
        outcome.getByText(device.name, { exact: true }),
      ).toBeVisible()
      await copyDevice.click()
      expect(await clipboard()).toBeNull()
      await expect(copyDevice).toBeEnabled()

      await page.clock.pauseAt(new Date('2026-08-08T10:02:00Z'))
      await copyDevice.press('Enter')
      await expect(copied).toBeEnabled()
      await expect.poll(clipboard).toBe(device.id)
      expect(
        clipboardErrors,
        'Rejected clipboard write must not cause a page error',
      ).toEqual([])
      await page.clock.runFor(1499)
      await expect(copied).toBeEnabled()
      await page.clock.runFor(1)
      await expect(copyDevice).toBeEnabled()
      await page.evaluate(() => sessionStorage.removeItem('copied-id'))
      await copyDevice.press('Enter')
      await expect.poll(clipboard).toBe(device.id)
      await page.clock.resume()

      await detail.getByRole('button', { name: 'Copy check ID' }).click()
      await expect
        .poll(() => page.evaluate(() => sessionStorage.getItem('copied-id')))
        .toBe(checkId)
      await detail.getByRole('button', { name: `Close ${check.name}` }).click()
      await expect(detail).toHaveCount(0)
      await expect(openCheck).toBeFocused()
      await expect(runFilter).toHaveValue('has-run')
      await expect(search).toHaveValue('workstation')
      await expect(
        table.getByRole('columnheader', { name: 'Check' }),
      ).toHaveAttribute('aria-sort', 'ascending')

      await search.fill('missing')
      await expect(
        page.getByText('No saved checks match these filters'),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Show every check' }).click()
      await expect(
        table.getByText(neverRun.name, { exact: true }),
      ).toBeVisible()

      response = 'failed'
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await expect(
        page.getByText('Refresh is partial', { exact: true }),
      ).toBeVisible()
      await expect(openCheck).toBeVisible()
      await page.reload()
      await expect(
        page.getByText('The saved checks could not be loaded'),
      ).toBeVisible()
      await expect(page.getByText('No saved checks yet')).toHaveCount(0)
      await expect(search).toBeVisible()

      response = 'empty'
      await page.getByRole('button', { name: 'Try again', exact: true }).click()
      await expect(page.getByText('No saved checks yet')).toBeVisible()
      await expect(createButton).toBeVisible()
      await expect(table).toHaveCount(0)
      await expect(loading).toHaveCount(0)
      await createButton.click()
      await create
        .getByRole('textbox', { name: 'Name', exact: true })
        .fill('Sample check')
      const devices = create.getByRole('group', { name: 'Target devices' })
      await devices.getByText('Paste identifiers').click()
      await devices.getByRole('textbox').fill(device.id)
      await devices.getByRole('button', { name: 'Validate and add' }).click()
      await expect(create).toContainText(
        'Sample check · doctor · 1 selected · No schedule',
      )
      await create
        .getByRole('button', { name: 'Save check', exact: true })
        .click()
      await expect(create).toHaveCount(0)
      expect(writes).toEqual([
        {
          path: '/api/v1/vetted-commands',
          body: {
            name: 'Sample check',
            description: '',
            subcommand: 'doctor',
            targetEndpointIds: [device.id],
            target: null,
          },
        },
      ])
    } finally {
      firstRead.resolve()
      await browser?.close()
      await server.close()
    }
  },
)
