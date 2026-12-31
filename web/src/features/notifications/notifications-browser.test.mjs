import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const healthy = {
  id: '11111111-1111-4111-8111-111111111111',
  kind: 'webhook',
  destinationSource: 'sealed',
  destination: 'alpha.example.test',
  host: 'alpha.example.test',
  createdAt: '2026-08-25T08:00:00Z',
  lastSuccessAt: '2026-08-25T09:00:00Z',
  lastFailureAt: null,
  pausedAt: null,
  consecutiveFailures: 0,
  droppedWhilePaused: 0,
}
const paused = {
  ...healthy,
  id: '22222222-2222-4222-8222-222222222222',
  destination: 'bravo.example.test',
  host: 'bravo.example.test',
  lastFailureAt: '2026-08-25T10:00:00Z',
  pausedAt: '2026-08-25T10:00:00Z',
  consecutiveFailures: 5,
  droppedWhilePaused: 2,
}
const event = {
  eventType: 'operation.failed',
  displayName: 'Operation failed',
}
const subscriptions = [
  {
    id: '33333333-3333-4333-8333-333333333333',
    sinkId: paused.id,
    eventType: event.eventType,
    groupScoped: true,
    groupIds: ['44444444-4444-4444-8444-444444444444'],
    createdAt: '2026-08-25T08:00:00Z',
  },
]

function withNotifications(run, capabilities = ['notifications.manage']) {
  return async () => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      const feeds = new Map([
        ['/api/v1/notifications/events', [event]],
        ['/api/v1/notifications/sinks', [healthy, paused]],
        ['/api/v1/notifications/subscriptions', subscriptions],
      ])
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (request.method() === 'GET' && url.pathname === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: '55555555-5555-4555-8555-555555555555',
              displayName: 'Fixture owner',
              role: 'owner',
              ownerAuthority: true,
              scope: 'general',
              capabilities,
              idleExpiresAt: '2099-01-01T01:00:00Z',
              absoluteExpiresAt: '2099-01-01T02:00:00Z',
            },
          })
        const sinkPath = `/api/v1/notifications/sinks/${healthy.id}`
        if (request.method() === 'POST' && url.pathname === sinkPath + '/test')
          return route.fulfill({
            json: { outcome: 'succeeded', testedAt: '2026-08-25T11:00:00Z' },
          })
        if (request.method() === 'PUT' && url.pathname === sinkPath) {
          const host = new URL(request.postDataJSON().url).hostname
          const replacement = { ...healthy, host, destination: host }
          feeds.set('/api/v1/notifications/sinks', [replacement, paused])
          return route.fulfill({ json: replacement })
        }
        const items = feeds.get(url.pathname)
        if (request.method() === 'GET' && items)
          return route.fulfill({ json: { items } })
        return route.fulfill({ status: 404 })
      })

      await run(page, origin + '/settings/notifications', feeds)
    } finally {
      await browser?.close()
      await server.close()
    }
  }
}

test(
  'Notifications opens linked records and distinguishes test deliveries',
  { timeout: 40_000 },
  withNotifications(
    async (page, settings) => {
      const id = '77777777-7777-4777-8777-777777777777'
      const unknown = '66666666-6666-4666-8666-666666666666'
      const operation = '88888888-8888-4888-8888-888888888888'
      const device = '99999999-9999-4999-8999-999999999999'
      const endpoint = '/api/v1/notifications/event-records/'
      const reads = []
      await page.route('**/notifications/event-records/**', (route) => {
        const request = route.request()
        const url = new URL(request.url())
        reads.push([
          request.method(),
          url.pathname + url.search,
          request.postData(),
        ])
        if (url.pathname !== endpoint + id)
          return route.fulfill({ status: 400 })
        return route.fulfill({
          json: {
            id,
            eventType: event.eventType,
            occurredAt: healthy.createdAt,
            subject: { kind: 'operation', id: operation },
            related: { kind: 'device', id: device },
            consoleUrl: settings + '?recordId=' + id,
          },
        })
      })
      const table = page.getByRole('table', {
        name: 'Configured notification destinations',
      })
      const dismiss = (region) =>
        region.getByRole('button', { name: 'Dismiss', exact: true }).click()
      await page.goto(settings + '?keep=yes&recordId=' + id)
      await expect(table).toBeVisible()
      const panel = page.getByRole('region', {
        name: 'Notification event',
        exact: true,
      })
      await expect(panel).toContainText(id)
      await expect(panel).toContainText(event.displayName)
      await expect(panel).toContainText(event.eventType)
      await expect(
        panel.getByRole('link', { name: /operation/i }),
      ).toHaveAttribute('href', '/activity/operations/' + operation)
      await expect(
        panel.getByRole('link', { name: /device/i }),
      ).toHaveAttribute('href', '/devices/' + device)
      await panel
        .getByRole('button', { name: 'Show subscribed destinations' })
        .click()
      await expect(table).not.toContainText(healthy.destination)
      await expect(table).toContainText(paused.destination)
      await dismiss(panel)
      await expect(page).toHaveURL(settings + '?keep=yes')
      await expect(panel).toHaveCount(0)
      await page.goto(settings + '?recordId=' + unknown)
      await expect(panel.getByRole('alert')).toContainText(/event/i)
      await expect(table).toContainText(healthy.destination)
      await dismiss(panel)
      await expect(page).toHaveURL(settings)
      await expect(panel).toHaveCount(0)
      await page.goto(settings + '?testId=' + operation)
      const testPanel = page.getByRole('region', {
        name: 'Test delivery',
        exact: true,
      })
      await expect(testPanel).toContainText(operation)
      await expect(table).toBeVisible()
      await dismiss(testPanel)
      await expect(page).toHaveURL(settings)
      await expect(testPanel).toHaveCount(0)
      await expect(reads).toEqual([
        ['GET', endpoint + id, null],
        ['GET', endpoint + unknown, null],
      ])
    },
    ['notifications.manage', 'operations.read', 'fleet.read'],
  ),
)

test(
  'Notifications links MDM command outcomes to their enrolment instead of an operation',
  { timeout: 40_000 },
  withNotifications(
    async (page, settings) => {
      const command = '88888888-8888-4888-8888-888888888888'
      const enrolment = '99999999-9999-4999-8999-999999999999'
      const panel = page.getByRole('region', {
        name: 'Notification event',
        exact: true,
      })
      for (const [id, eventType] of [
        ['77777777-7777-4777-8777-777777777777', 'mdm.command.completed'],
        ['66666666-6666-4666-8666-666666666666', 'mdm.command.failed'],
      ]) {
        const consoleUrl = settings + '?recordId=' + id
        await page.route('**/notifications/event-records/' + id, (route) =>
          route.fulfill({
            json: {
              id,
              eventType,
              consoleUrl,
              occurredAt: healthy.createdAt,
              subject: { kind: 'operation', id: command },
              related: { kind: 'enrolment', id: enrolment },
            },
          }),
        )
        await page.goto(consoleUrl)
        await expect(panel).toContainText(eventType)
        await expect(panel).toContainText(command)
        await expect(
          panel.locator('a[href^="/activity/operations/"]'),
        ).toHaveCount(0)
        await expect(
          panel.getByRole('link', { name: /enrolment/i }),
        ).toHaveAttribute('href', '/devices/enrolments/' + enrolment)
        await expect(
          panel.getByRole('button', { name: 'Copy MDM command UUID' }),
        ).toBeVisible()
      }
    },
    ['notifications.manage', 'fleet.read'],
  ),
)

test(
  'Notifications orders delivery problems first and lets admins find a sink',
  { timeout: 40_000 },
  withNotifications(async (page, settings, feeds) => {
    feeds.set('/api/v1/notifications/events', [
      event,
      ...Array.from({ length: 48 }, (_, index) => ({
        eventType: `catalogue.check${index}`,
        displayName: `Catalogue check ${index + 1}`,
      })),
    ])
    await page.goto(settings)
    const table = page.getByRole('table', {
      name: 'Configured notification destinations',
    })
    const firstRow = table.getByRole('row').nth(1)
    const pausedRow = table.getByRole('row').filter({
      hasText: paused.destination,
    })
    await expect(pausedRow).toContainText('Device groups: 1')
    await expect(firstRow).toContainText(paused.destination)
    await expect(
      pausedRow.getByRole('button', { name: 'Resume deliveries' }),
    ).toBeVisible()
    await expect(
      pausedRow.getByRole('button', { name: 'Delete subscription' }),
    ).toBeVisible()

    await page.route(
      `**/api/v1/notifications/sinks/${paused.id}/resume`,
      (route) => {
        const resumed = {
          ...paused,
          pausedAt: null,
          consecutiveFailures: 0,
          droppedWhilePaused: 0,
        }
        feeds.set('/api/v1/notifications/sinks', [healthy, resumed])
        return route.fulfill({ json: resumed })
      },
    )
    await page.route(
      '**/api/v1/notifications/events',
      (route) => route.fulfill({ status: 503 }),
      { times: 1 },
    )
    const resume = pausedRow.getByRole('button', {
      name: 'Resume deliveries',
    })
    await resume.click()
    const retry = page.getByRole('button', { name: 'Try again' })
    await expect(retry).toBeVisible()
    await expect(resume).toBeDisabled()
    const remove = pausedRow.getByRole('button', {
      name: 'Delete destination',
    })
    await expect(remove).toBeDisabled()
    await retry.click()
    await expect(resume).toHaveCount(0)
    await expect(remove).toBeEnabled()

    const sinkSort = table.getByRole('button', {
      name: 'Destination',
      exact: true,
    })
    await sinkSort.click()
    await expect(firstRow).toContainText(healthy.destination)
    await sinkSort.click()
    await expect(firstRow).toContainText(paused.destination)

    await page
      .getByRole('combobox', { name: 'Delivery status' })
      .selectOption({ label: 'Ready' })
    await expect(firstRow).toContainText(healthy.destination)
    await expect(pausedRow).toHaveCount(0)
    await page.getByRole('button', { name: 'Clear filters' }).click()

    await page
      .getByRole('searchbox', { name: 'Search destinations' })
      .fill(event.displayName)
    await expect(firstRow).toContainText(paused.destination)
    await expect(
      table.getByRole('row').filter({ hasText: healthy.destination }),
    ).toHaveCount(0)

    await page.getByRole('button', { name: 'Clear filters' }).click()

    const original = table.getByRole('row').filter({
      hasText: healthy.destination,
    })
    await original.getByRole('button', { name: 'Send test delivery' }).click()
    await expect(original).toContainText('succeeded')
    await original.getByRole('button', { name: 'Edit destination' }).click()
    const dialog = page.getByRole('dialog', { name: 'Edit destination' })
    await dialog
      .getByLabel('HTTPS destination')
      .fill('https://new.example.test')
    await dialog.getByLabel('HMAC signing key').fill('fixture-signing-key')
    await dialog.getByRole('button', { name: 'Continue' }).click()
    await expect(dialog.getByRole('heading', { name: 'Review' })).toBeFocused()
    await expect(dialog).toContainText('Keep current events and device scope')
    await expect(dialog.getByLabel('HMAC signing key')).toHaveCount(0)
    await expect(dialog).not.toContainText('new.example.test')
    await dialog.getByRole('button', { name: 'Save replacement' }).click()
    const replacement = table.getByRole('row').filter({
      hasText: 'new.example.test',
    })
    await expect(replacement).toBeVisible()
    await expect(replacement).not.toContainText('succeeded')

    await page.setViewportSize({ width: 390, height: 844 })
    await page.emulateMedia({ colorScheme: 'dark' })
    await page
      .getByRole('button', { name: 'Create subscription', exact: true })
      .click()
    const subscription = page.getByRole('dialog', {
      name: 'Create a subscription',
    })
    await subscription
      .getByLabel('HTTPS destination')
      .fill('https://example.test/hooks')
    await subscription
      .getByLabel('HMAC signing key')
      .fill('fixture-signing-key')
    const advance = subscription.getByRole('button', { name: 'Continue' })
    await advance.click()
    await expect(advance).toBeDisabled()
    await expect(subscription.locator('details')).toHaveCount(2)
    const bounds = await subscription.boundingBox()
    expect(bounds.x).toBeGreaterThanOrEqual(0)
    expect(bounds.x + bounds.width).toBeLessThanOrEqual(390)
    expect(bounds.y + bounds.height).toBeLessThanOrEqual(844)

    const search = subscription.getByRole('searchbox', {
      name: 'Search events',
    })
    await search.fill('missing event')
    await expect(subscription).toContainText('No events match')
    await search.fill(event.eventType)
    await subscription
      .getByRole('checkbox', { name: /Operation failed/u })
      .check()
    await advance.click()
    await expect(
      subscription.getByRole('heading', { name: 'Device scope' }),
    ).toBeFocused()
    await advance.click()
    await expect(subscription).toContainText('Operation failed')
    await expect(subscription).toContainText('All devices')
    await expect(subscription).not.toContainText('fixture-signing-key')
    await expect(subscription).not.toContainText('example.test/hooks')
    await subscription.getByRole('button', { name: 'Cancel' }).click()
    await page
      .getByRole('dialog', { name: 'Discard unsaved changes?' })
      .getByRole('button', { name: /^Discard/u })
      .click()
    await expect(subscription).toBeHidden()
    await expect(table.getByText('example.test/hooks')).toHaveCount(0)
  }),
)
