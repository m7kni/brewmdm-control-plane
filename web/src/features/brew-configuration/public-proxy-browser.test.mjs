import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

test(
  'Homebrew settings publishes, revises and clears public proxies on the mounted page',
  { timeout: 60_000 },
  async (t) => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    t.after(() => server.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const api = '/api/v1/brew-configuration'
    const items = []
    const writes = []
    let failRefresh = false
    const proxy = {
      https_proxy: 'https://[2400:123::1]:443',
      http_proxy: 'http://[2400:123::2]:8080',
      all_proxy: 'socks5://[2400:123::3]:1080',
      no_proxy: '2400:123::4',
    }
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '44444444-4444-4444-8444-444444444444',
            displayName: 'Fixture administrator',
            role: 'admin',
            ownerAuthority: false,
            scope: 'general',
            capabilities: [
              'brew-configuration.read',
              'brew-configuration.manage',
            ],
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      if (url.pathname === api && request.method() === 'POST') {
        const body = request.postDataJSON()
        if (body.proxy?.no_proxy === '::1')
          return route.fulfill({ status: 400, json: {} })
        writes.push(body)
        const revision = writes.length
        const createdAt = '2026-12-14T10:00:00Z'
        const item = {
          id: `11111111-1111-4111-8111-11111111111${revision}`,
          revision,
          createdAt,
          targetGroup: body.targetGroup,
          document: {
            hashRevision: `brewmdm.brew-configuration/v${body.proxy ? 3 : 1}`,
            revision,
            issuedAt: createdAt,
            settings: body.settings,
            proxy: body.proxy,
          },
        }
        items.unshift(item)
        return route.fulfill({ status: 201, json: item })
      }
      if (url.pathname === api)
        return failRefresh
          ? route.fulfill({ status: 503, json: {} })
          : route.fulfill({ json: { items } })
      if (url.pathname === `${api}/effective`) {
        const effective = items[0]?.document
        return route.fulfill({
          json: {
            items: effective
              ? [
                  {
                    endpointId: '22222222-2222-4222-8222-222222222222',
                    intended: effective,
                    effective: effective.revision === 1 ? null : effective,
                    acknowledgedRevision: effective.revision,
                    drifted: effective.revision === 1,
                    attestations: 'not configured',
                  },
                ]
              : [
                  {
                    endpointId: '22222222-2222-4222-8222-222222222222',
                    intended: null,
                    effective: null,
                    acknowledgedRevision: null,
                    drifted: false,
                    attestations: 'unknown',
                  },
                ],
          },
        })
      }
      return route.fulfill({ status: 404, json: {} })
    })
    await page.goto(`${origin}/software/homebrew-settings`)
    await expect(
      page.getByText('No published configuration revisions.'),
    ).toBeVisible()
    const table = page.getByRole('table', {
      name: 'Effective Brew configuration state by device',
    })
    await expect(table).toContainText('No configuration')
    await expect(table).not.toContainText(/not reported|unknown/i)
    await page.getByRole('button', { name: 'New configuration' }).click()
    const dialog = page.getByRole('dialog')
    const submit = dialog.getByRole('button', { name: 'Publish configuration' })
    const fleet = dialog.getByRole('radio', { name: 'Fleet default' })
    await expect(fleet).toBeChecked()
    await dialog.getByRole('radio', { name: 'One saved group' }).check()
    await expect(submit).toBeDisabled()
    await expect(dialog.getByLabel('Exact saved-group revision')).toBeVisible()
    await fleet.check()
    await expect(submit).toBeEnabled()
    const field = (name) => dialog.getByRole('textbox', { name, exact: true })
    await field('https_proxy').fill('https://proxy.example.test:443')
    await expect(submit).toBeDisabled()
    for (const [key, value] of Object.entries(proxy))
      await field(key).fill(value)
    await field('no_proxy').fill('::1')
    await submit.click()
    await expect(dialog.getByText(/Private and special-purpose/)).toBeVisible()
    await expect(field('all_proxy')).toHaveValue(proxy.all_proxy)
    await field('no_proxy').fill(proxy.no_proxy)
    await submit.click()
    await expect(dialog).toBeHidden()
    await expect(table).toContainText(proxy.https_proxy)
    await expect(table).toContainText('Not reported')
    await expect(table).toContainText('Configuration: drift detected')
    assert.deepEqual(writes, [{ targetGroup: null, settings: [], proxy }])
    const revise = page.getByRole('button', { name: 'Revise', exact: true })
    await revise.first().click()
    await expect(field('no_proxy')).toHaveValue(proxy.no_proxy)
    const changed = '2400:123::5'
    await field('no_proxy').fill(changed)
    await submit.click()
    await expect(table).toContainText(changed)
    await expect(table).toContainText('Configuration: current')
    assert.deepEqual(writes[1].proxy, { ...proxy, no_proxy: changed })
    await revise.first().click()
    for (const key of Object.keys(proxy)) await field(key).fill('')
    failRefresh = true
    await submit.click()
    await expect(
      page.getByText(/Configuration was published, but/),
    ).toBeVisible()
    await expect(table).toContainText(changed)
    assert.deepEqual(writes[2], { targetGroup: null, settings: [] })
    failRefresh = false
    await page.reload()
    await expect(table).toContainText('None')
    await expect(table).not.toContainText(changed)
  },
)
