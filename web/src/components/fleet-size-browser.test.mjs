import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../test/fixtures/console-walk-api.mjs'

const many = (make) => Array.from({ length: 101 }, (_, i) => make(i + 1))
const id = (n) => '11111111-1111-4111-8111-' + String(n).padStart(12, '0')
const at = '2026-12-01T00:00:00Z'

test(
  'large fleet tables keep the full result within reach',
  { timeout: 60000 },
  async (t) => {
    const server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
    t.after(() => server.close())
    const origin = 'http://127.0.0.1:' + server.httpServer.address().port
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    let groupReads = 0
    const history = []
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      const path = url.pathname
      if (!path.startsWith('/api/')) return route.continue()
      if (path === '/api/v1/device-groups') groupReads++
      if (path === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: id(501),
            displayName: 'Fixture owner',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: [
              'fleet.read',
              'brewfiles.manage',
              'brew-configuration.read',
              'catalogue.requests.read',
              'catalogue.requests.manage',
            ],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T13:00:00Z',
          },
        })
      if (path === '/api/v1/brewfiles')
        return route.fulfill({
          json: {
            items: many((n) => ({
              id: id(n),
              name: 'Item ' + n,
              source: 'brew "git"',
              authoritative: false,
              targetGroup: null,
              targetDeviceId: null,
              compiledPolicyRevision: 1,
              currentPolicyRevision: 1,
              configurationRevision: 1,
              createdAt: at,
              updatedAt: at,
              ownership: null,
            })),
          },
        })
      if (path.startsWith('/api/v1/brewfiles/') && path.endsWith('/history')) {
        history.push(path.split('/')[4])
        return route.fulfill({ json: { items: [] } })
      }
      if (path === '/api/v1/brew-configuration/effective')
        return route.fulfill({
          json: {
            items: many((n) => ({
              endpointId: id(n),
              intended: null,
              effective: null,
              acknowledgedRevision: null,
              drifted: false,
              attestations: 'unknown',
            })),
          },
        })
      if (path === '/api/v1/catalogue')
        return route.fulfill({
          json: {
            items: many((n) => ({
              identity: 'homebrew/core/tool-' + n,
              kind: 'formula',
              displayName: 'Tool ' + n,
              description: null,
              homepage: null,
              availableVersion: null,
              globalPopularity: null,
              required: false,
              selfInstallable: true,
              selfInstallUnavailableReason: null,
            })),
            nextCursor: null,
          },
        })
      const json = consoleAnswer(path, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })
    const next = page.getByRole('button', { name: 'Next page', exact: true })
    const table = (name) => page.getByRole('table', { name })
    await t.test(
      'Homebrew settings searches beyond the displayed devices',
      async () => {
        await page.goto(origin + '/software/homebrew-settings')
        const states = table('Effective Brew configuration state by device')
        await expect(states.locator('tbody tr')).toHaveCount(50)
        await next.click()
        await expect(states).toContainText(id(51))
        await page.getByLabel('Search revisions and devices').fill(id(101))
        await expect(states.locator('tbody tr')).toHaveCount(1)
        await expect(states).toContainText(id(101))
        assert.equal(groupReads, 0)
      },
    )
    await t.test(
      'eligible software keeps later request targets available',
      async () => {
        await page.goto(origin + '/software/requests')
        await page.getByRole('link', { name: 'Catalogue and filters' }).click()
        const eligible = table('Eligible software')
        await expect(eligible.locator('tbody tr')).toHaveCount(50)
        const more = page.getByRole('button', {
          name: 'Load more catalogue entries',
        })
        await more.click()
        await expect(eligible.locator('tbody tr')).toHaveCount(100)
        await more.click()
        await expect(eligible.locator('tbody tr')).toHaveCount(101)
        await expect(more).toHaveCount(0)
        await eligible
          .getByRole('row')
          .filter({ hasText: 'Tool 101' })
          .getByRole('button', { name: 'Request policy change' })
          .click()
        await expect(page.getByLabel('Package identity')).toHaveValue(
          'homebrew/core/tool-101',
        )
      },
    )
    await t.test(
      'Brewfiles reads deployment history only for the displayed page',
      async () => {
        await page.goto(origin + '/library/brewfiles')
        const saved = table('Saved Brewfiles')
        await expect(saved.getByText('Item 1', { exact: true })).toBeVisible()
        await expect(saved).not.toContainText('Loading deployment')
        assert.deepEqual([...history].sort(), many(id).slice(0, 50))
        await expect(saved.locator('tbody tr')).toHaveCount(50)
        await next.click()
        await expect(saved.getByText('Item 51', { exact: true })).toBeVisible()
        await expect(saved).not.toContainText('Loading deployment')
        assert.deepEqual([...history].sort(), many(id).slice(0, 100))
        await page.getByLabel('Search Brewfiles').fill('Item 101')
        await expect(saved.locator('tbody tr')).toHaveCount(1)
        await expect(saved.getByText('Item 101', { exact: true })).toBeVisible()
        await expect(saved).not.toContainText('Loading deployment')
        assert.deepEqual([...history].sort(), many(id))
      },
    )
  },
)
