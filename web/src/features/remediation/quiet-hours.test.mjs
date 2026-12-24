import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const endpoint = '/api/v1/maintenance-windows'
const groupIDs = [
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  '33333333-3333-4333-8333-333333333333',
]
const date = '2026-12-01T10:00:00Z'
const namedGroups = ['Lab Macs', 'Test Macs'].map((name, index) => ({
  id: groupIDs[index],
  name,
  ownership: null,
  description: null,
  kind: 'static',
  currentRevision: 1,
  memberCount: 1,
  endpointCount: 1,
  createdAt: date,
  updatedAt: date,
}))
const weekly = {
  id: '44444444-4444-4444-8444-444444444444',
  name: 'Lab freeze',
  kind: 'weekly',
  timeBasis: 'fixed',
  fixedTimezone: 'Europe/London',
  fixedStart: '',
  fixedEnd: '',
  localStart: '',
  localEnd: '',
  startMinute: 540,
  endMinute: 600,
  weekdays: 2,
  scope: { fleetWide: false, groupIds: groupIDs },
  enabled: true,
  createdAt: date,
  updatedAt: date,
}
const oneOff = {
  ...weekly,
  id: '55555555-5555-4555-8555-555555555555',
  name: 'Upgrade freeze',
  kind: 'one-off',
  timeBasis: 'device-local',
  fixedTimezone: '',
  localStart: '2026-12-02T11:00:00',
  localEnd: '2026-12-02T12:00:00',
  startMinute: 0,
  endMinute: 0,
  weekdays: 0,
  scope: { fleetWide: true, groupIds: [] },
  enabled: false,
}

let server, browser, origin
test.before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
    timeout: 15_000,
  })
})
test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

test(
  'quiet hours keeps scope and edits in the selected row dialog',
  { timeout: 30_000 },
  async () => {
    let items = [weekly, oneOff]
    let failRead = false
    let deletes = 0
    const initialRead = Promise.withResolvers()
    const page = await browser.newPage({ serviceWorkers: 'block' })
    try {
      await page.addInitScript((fixtureOrigin) => {
        if (window.location.origin !== fixtureOrigin) return
        document.cookie =
          '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure; SameSite=Strict'
        // Capture the copy action without touching the operating-system clipboard.
        Object.defineProperty(navigator, 'clipboard', {
          value: {
            writeText: async (id) => {
              document.body.dataset.copiedId = id
            },
          },
        })
      }, origin)
      await page.route('**/*', async (route) => {
        const request = route.request()
        const { origin: requestOrigin, pathname } = new URL(request.url())
        if (requestOrigin !== origin) return route.abort()
        const method = request.method()
        if (pathname === endpoint && method === 'GET') {
          await initialRead.promise
          return failRead
            ? route.fulfill({ status: 503, json: { error: 'unavailable' } })
            : route.fulfill({ json: { items } })
        }
        if (pathname === '/api/v1/device-groups' && method === 'GET') {
          return route.fulfill({
            json: { items: namedGroups, nextCursor: null },
          })
        }
        if (pathname === `${endpoint}/${weekly.id}` && method === 'PUT') {
          const payload = request.postDataJSON()
          assert.deepEqual(payload, { enabled: false })
          const updated = { ...weekly, ...payload }
          items = [updated, oneOff]
          failRead = true
          return route.fulfill({ json: { window: updated } })
        }
        if (pathname === `${endpoint}/${weekly.id}` && method === 'DELETE') {
          deletes++
          items = [oneOff]
          return route.fulfill({ status: 204 })
        }
        if (
          !/^\/api(?:\/|$)/u.test(pathname) &&
          method === 'GET' &&
          ['document', 'script', 'stylesheet', 'font'].includes(
            request.resourceType(),
          )
        ) {
          return route.continue()
        }
        return route.abort()
      })
      await page.goto(
        `${origin}/src/features/remediation/quiet-hours.fixture.html`,
      )
      const table = page.getByRole('table', { name: 'Configured quiet hours' })
      const windowRow = table.getByRole('row').filter({ hasText: weekly.name })
      const search = page.getByRole('searchbox', { name: 'Search quiet hours' })
      const nameSort = table.getByRole('button', { name: 'Name' })
      try {
        await expect(
          page.getByRole('heading', { name: 'Quiet hours', exact: true }),
        ).toBeVisible()
        await expect(
          page.getByRole('status', { name: 'Loading quiet hours' }),
        ).toHaveAttribute('aria-busy', 'true')
        await expect(search).toBeEditable()
      } finally {
        initialRead.resolve()
      }
      await expect(windowRow).toContainText(
        'Monday, 09:00 to 10:00 (Europe/London)',
      )
      await expect(table.getByRole('row').nth(2)).toContainText(
        '2026-12-02T11:00:00 to 2026-12-02T12:00:00 device local',
      )
      await nameSort.click()
      await expect(table.getByRole('row').nth(1)).toContainText(oneOff.name)
      // A secondary group still finds the row even when it is hidden in the summary.
      await search.fill('Test Macs')
      await expect(
        table.getByRole('row').filter({ hasText: oneOff.name }),
      ).toHaveCount(0)
      await page.getByLabel('Show', { exact: true }).selectOption('on')
      await expect(windowRow).toBeVisible()
      const trigger = windowRow.getByRole('button', {
        name: weekly.name,
        exact: true,
      })
      // The filtered row is already visible. Fail here rather than waiting for
      // a click on an absent button to exhaust the test's timeout.
      assert.equal(
        await trigger.count(),
        1,
        `Loaded quiet hours row "${weekly.name}" must have one details-dialog button`,
      )
      await trigger.click()
      const details = page.getByRole('dialog', {
        name: weekly.name,
        exact: true,
      })
      await expect(details).toBeVisible()
      await expect(windowRow).toContainText('Lab Macs +2')
      await expect(windowRow).not.toContainText('Test Macs')
      await expect(details).toContainText(
        'Monday, 09:00 to 10:00 (Europe/London)',
      )
      await expect(details).toContainText('Test Macs')
      await expect(details).toContainText(groupIDs[2])
      await details
        .getByRole('listitem')
        .filter({ hasText: 'Test Macs' })
        .getByRole('button', { name: 'Copy group ID' })
        .click()
      await expect(page.locator('body')).toHaveAttribute(
        'data-copied-id',
        groupIDs[1],
      )
      await details.getByRole('button', { name: 'Copy quiet hours ID' }).click()
      await expect(page.locator('body')).toHaveAttribute(
        'data-copied-id',
        weekly.id,
      )
      await details
        .getByRole('button', { name: `Close ${weekly.name}` })
        .click()
      await expect(trigger).toBeFocused()
      await expect(search).toHaveValue('Test Macs')
      await expect(page.getByLabel('Show', { exact: true })).toHaveValue('on')
      await expect(
        table.getByRole('columnheader', { name: 'Name' }),
      ).toHaveAttribute('aria-sort', 'descending')

      await trigger.click()
      await details.getByRole('button', { name: 'Disable' }).click()
      await expect(page.getByText('Refresh is partial')).toBeVisible()
      await expect(windowRow).toContainText('Enabled')
      failRead = false
      await page.getByRole('button', { name: 'Try again' }).click()
      await expect(
        page.getByText('No quiet hours match these filters.'),
      ).toBeVisible()
      await page.getByLabel('Show', { exact: true }).selectOption('off')
      await expect(windowRow).toContainText('Disabled')

      await trigger.click()
      for (const accept of [false, true]) {
        const confirmation = page.waitForEvent('dialog')
        const click = details.getByRole('button', { name: 'Delete' }).click()
        const prompt = await confirmation
        const message = prompt.message()
        if (accept) await prompt.accept()
        else await prompt.dismiss()
        await click
        assert.equal(message, `Delete quiet hours "${weekly.name}"?`)
        if (!accept) {
          await expect(details).toBeVisible()
          assert.equal(deletes, 0)
        }
      }
      await expect(
        page.getByText('No quiet hours match these filters.'),
      ).toBeVisible()
      assert.equal(deletes, 1)

      await page.getByRole('button', { name: 'Create quiet hours' }).click()
      const create = page.getByRole('dialog', { name: 'Create quiet hours' })
      await expect(create.getByLabel('Name', { exact: true })).toBeEditable()
      await create.getByRole('button', { name: 'Cancel' }).click()
      items = []
      await page.reload()
      await expect(page.getByText('No quiet hours configured.')).toBeVisible()
      failRead = true
      await page.reload()
      await expect(
        page.getByText('The quiet hours could not be loaded'),
      ).toBeVisible()
      await expect(page.getByText('No quiet hours configured.')).toBeHidden()
    } finally {
      initialRead.resolve()
      await page.close()
    }
  },
)
