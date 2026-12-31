import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const zone = {
  key: 'mdm.ade.defaultTimeZone',
  label: 'Default time zone for iPhones and iPads',
  group: 'automated-device-enrolment',
  groupLabel: 'Automated Device Enrolment',
  description: 'An IANA name.',
  scope: 'Supervised iPhones and iPads',
  applies: 'At each new enrolment.',
  effect: null,
  kind: 'text',
  unit: null,
  minimum: null,
  maximum: null,
  maxItems: null,
  maxLength: 64,
  default: '',
  value: '',
  isDefault: true,
  followsDefault: true,
  revision: 0,
  updatedAt: null,
  updatedBy: null,
}
const conflict =
  'An assigned profile forces automatic date and time: Clock lockdown.'

test(
  'browser: the default time zone suggests known zones, shows its conflict and saves',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, hmr: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      let saved
      await context.route('**/*', (route) => {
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
              userId: '11111111-1111-4111-8111-111111111111',
              displayName: 'Fixture operator',
              role: 'custom',
              ownerAuthority: false,
              capabilities: ['governance.read', 'governance.mutate'],
              scope: 'general',
              idleExpiresAt: '2099-01-01T12:00:00Z',
              absoluteExpiresAt: '2099-01-01T13:00:00Z',
            },
          })
        if (url.pathname === '/api/v1/settings/runtime')
          return route.fulfill({
            json: {
              settings: [
                zone,
                { ...zone, key: 'fixture.other', label: 'Another setting' },
                {
                  ...zone,
                  key: 'fixture.pinned',
                  label: 'Pinned setting',
                  followsDefault: false,
                },
                {
                  ...zone,
                  key: 'fixture.ignored',
                  label: 'Ignored setting',
                  followsDefault: false,
                  savedValueIgnored: true,
                },
              ],
              features: [],
              notices: { [zone.key]: conflict },
              writeAvailable: true,
            },
          })
        if (
          request.method() === 'PUT' &&
          url.pathname === `/api/v1/settings/runtime/${zone.key}`
        ) {
          saved = request.postDataJSON()
          return route.fulfill({
            json: {
              setting: {
                ...zone,
                value: saved.value,
                isDefault: false,
                followsDefault: false,
                revision: 1,
              },
            },
          })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      await page.goto(`${origin}/settings/features#setting-${zone.key}`)
      const row = page.locator(`[data-setting-key="${zone.key}"]`)
      await expect(row.getByTestId('runtime-setting-notice')).toHaveText(
        `Conflict ${conflict}`,
      )
      await expect(page.getByTestId('runtime-setting-notice')).toHaveCount(1)
      await expect(
        row.locator('datalist option[value="Europe/London"]'),
      ).toHaveCount(1)
      const input = row.getByLabel(zone.label)
      assert.equal(
        await input.getAttribute('list'),
        await row.locator('datalist').getAttribute('id'),
      )
      await input.fill('Europe/London')
      await row.getByRole('button', { name: 'Save', exact: true }).click()
      await expect(row.getByText('In force: Europe/London')).toBeVisible()
      assert.equal(saved.value, 'Europe/London')

      const related = page.getByRole('navigation', { name: 'Related settings' })
      await expect(
        related.getByRole('link', { name: 'Another setting' }),
      ).toBeVisible()
      await expect(
        page.locator('[data-setting-key="fixture.other"]'),
      ).toHaveCount(0)
      await page
        .getByRole('main')
        .getByRole('link', { name: 'All settings', exact: true })
        .click()
      await page
        .getByRole('checkbox', { name: 'Show only explicitly set values' })
        .check()
      await expect(
        page.getByRole('link', { name: 'Another setting' }),
      ).toHaveCount(0)
      const pinned = page
        .getByRole('row')
        .filter({ has: page.getByRole('link', { name: 'Pinned setting' }) })
      await expect(pinned).toContainText(
        'Set explicitly, same as the shipped default',
      )
      const ignored = page
        .getByRole('row')
        .filter({ has: page.getByRole('link', { name: 'Ignored setting' }) })
      await expect(ignored).toContainText(
        'Saved value ignored, the shipped default is in force',
      )
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
