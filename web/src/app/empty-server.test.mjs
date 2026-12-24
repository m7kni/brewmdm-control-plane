import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import owner from '../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import noToken from '../../../internal/httpapi/testdata/ade-read/no-token.json' with { type: 'json' }
import { consoleAnswer } from '../../test/fixtures/console-walk-api.mjs'

function firstRun(url) {
  const path = url.pathname
  const read = consoleAnswer(path, url)
  switch (path) {
    case '/api/v1/session':
      return {
        ...owner.authResponses.getSession,
        idleExpiresAt: '2099-01-01T12:00:00Z',
        absoluteExpiresAt: '2099-01-01T13:00:00Z',
      }
    case '/api/v1/mdm/ade-devices':
      return url.searchParams.get('view') === 'filtered'
        ? { ...noToken, fleetNoProfileCount: null }
        : noToken
    case '/api/v1/mdm/ade-profiles':
      return {
        ...read,
        status: 'no-token',
        profiles: [],
        unmatched: [],
        changes: [],
      }
    case '/api/v1/mdm/ade/onboarding':
      return {
        state: 'not-configured',
        activeVersion: null,
        serverUUID: null,
        serverName: null,
        expiresAt: null,
        accountHint: null,
        pending: null,
        candidate: null,
        renewalRequired: false,
        keyRotationRequired: false,
        inventoryStale: false,
      }
    case '/api/v1/mdm/apple-business/device-activities':
      return { connected: false }
    case '/api/v1/mdm/cohorts/sources':
      return { ...read, sources: [], workloads: [], devices: [] }
    case '/api/v1/mdm/builder/library':
      return { ...read, status: 'empty', items: [] }
    case '/api/v1/device-enrollment/preauthorizations':
      return {
        schemaVersion: 1,
        items: [],
        total: 0,
        nextAuthorizationId: null,
      }
    case '/api/v1/mdm/migration-waves':
      return { waves: [], nextCursor: null }
    case '/api/v1/mdm/enrolments':
      return { enrolments: [], nextCursor: null }
    case '/api/v1/settings/device-views':
      return {
        revision: 0,
        columns: '',
        views: [],
        sharedViews: [],
        canShare: true,
      }
    case '/api/v1/devices':
    case '/api/v1/directory-users/search':
    case '/api/v1/device-groups':
      return { ...read, items: [], nextCursor: null }
    default:
      return read
  }
}

test(
  'first-run links lead an Owner to the prerequisite on an empty server',
  { timeout: 150_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const page = await browser.newPage({
      serviceWorkers: 'block',
      reducedMotion: 'reduce',
    })
    page.setDefaultTimeout(8_000)
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      const json = firstRun(url)
      if (json === undefined) return route.fulfill({ status: 503, json: {} })
      return route.fulfill({
        json,
        headers:
          url.pathname === '/api/v1/session'
            ? {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              }
            : {},
      })
    })
    const content = page.locator('#console-content')
    const follow = async (name, destination) => {
      await content.getByRole('link', { name, exact: true }).click()
      await expect(page).toHaveURL(origin + destination)
    }
    const automated = '/devices/enrolment/automated'
    await t.test(
      'Automated enrolment profiles explain how to connect the service',
      async () => {
        await page.goto(origin + automated + '/profiles')
        await expect(content).toContainText('Manage ADE token')
        await follow('Back to Automated', automated)
        await page.getByRole('button', { name: 'Manage ADE token' }).click()
        await expect(
          page.getByRole('button', { name: 'Create certificate' }),
        ).toBeVisible()
      },
    )
    await t.test(
      'Managed administrator leads to the missing profile',
      async () => {
        await page.goto(origin + '/devices/enrolment/local-admin')
        await follow(
          'Open automated enrolment profiles',
          automated + '/profiles',
        )
        await expect(content).toContainText('No server token is stored')
      },
    )
    await t.test(
      'A proposal without sources leads to the configuration library',
      async () => {
        await page.goto(origin + '/devices/groups/assignments')
        await expect(content).toContainText('No workloads are available')
        await expect(
          content.getByRole('button', { name: 'Add workload' }),
        ).toBeDisabled()
        await follow('Open configuration library', '/library')
        await expect(content).toContainText('New configuration')
      },
    )
    await t.test(
      'Pre-authorisations lead to groups when there is no target',
      async () => {
        await page.goto(origin + '/devices/enrolment/pre-authorisations')
        await page.getByRole('button', { name: 'New authorisations' }).click()
        await page
          .getByRole('dialog')
          .getByRole('link', { name: 'Open device groups' })
          .click()
        await expect(page).toHaveURL(origin + '/devices/groups')
        await expect(content).toContainText('No saved groups')
      },
    )
    await t.test(
      'A filter without matches does not suggest starting again',
      async () => {
        await page.goto(origin + '/devices/certificates?state=expired')
        await expect(content).toContainText('No matching certificates.')
        await expect(
          content.getByRole('link', { name: 'Review devices' }),
        ).toHaveCount(0)
      },
    )
    for (const [source, action] of [
      ['/devices/certificates', 'Review devices'],
      ['/devices/users', 'Open All devices'],
      ['/software/taps', 'Review managed devices'],
    ]) {
      await t.test(source + ' leads to the device list', async () => {
        await page.goto(origin + source)
        await follow(action, '/devices')
        await expect(content).toContainText('No devices yet')
        await expect(
          content.getByRole('link', { name: 'Add a device' }),
        ).toHaveAttribute('href', '/devices/enrolment')
      })
    }
  },
)
