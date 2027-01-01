import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

test(
  'whoever may retire a key can follow Old keys through every page to a device record',
  { timeout: 90000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })

    const last = consoleAnswer('/api/v1/devices', new URL(origin)).items[0]
    const first = '00000000-0000-4000-8000-000000000001'
    const key = {
      epoch: 2,
      state: 'active',
      fingerprint: 'a'.repeat(64),
      createdAt: '2026-12-22T09:00:00Z',
      opens: true,
      macs: 0,
    }
    const pages = []
    const capabilities = ['fleet.read', 'policy.read']
    // Strict Mode unmounts the first effect. Count the responses the browser
    // receives, excluding a request aborted on that unmount.
    page.on('response', (response) => {
      const params = new URL(response.url()).searchParams
      const epoch = params.get('devicesForEpoch')
      if (epoch) pages.push([epoch, params.get('cursor')])
    })
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '11111111-1111-4111-8111-111111111111',
            displayName: 'Fixture operator',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities,
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (url.pathname === '/api/v1/policy/signing-key') {
        const epoch = url.searchParams.get('devicesForEpoch')
        if (!epoch)
          return route.fulfill({
            json: {
              format: 'brewmdm.policy-signing-key.v1',
              keys: [key, { ...key, epoch: 1, state: 'retiring', macs: 2 }],
              macsAbleToMove: 0,
            },
          })
        const cursor = url.searchParams.get('cursor')
        const item = cursor
          ? {
              id: last.id,
              name: last.name,
              platform: last.platform,
              heldBy: 'both',
            }
          : {
              id: first,
              name: 'Build host',
              platform: 'linux',
              heldBy: 'agent',
            }
        return route.fulfill({
          json: { epoch: 1, items: [item], nextCursor: cursor ? null : first },
        })
      }
      const answer = consoleAnswer(url.pathname, url)
      return answer === undefined
        ? route.fulfill({ status: 503, json: {} })
        : route.fulfill({ json: answer })
    })
    await page.goto(origin + '/settings/all?q=policy+signing+key')
    await page
      .getByRole('main')
      .locator('a[href="/settings/policy-signing-key"]')
      .first()
      .click()
    await expect(page.getByRole('heading', { name: 'Old keys' })).toBeVisible()
    // Keep the session's role and authority flag unchanged. Only the
    // capability to retire a key enables the list.
    await expect(
      page.getByRole('button', { name: 'View 2 devices' }),
    ).toHaveCount(0)
    capabilities.push('policy.activate')
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Old keys' })).toBeVisible()
    assert.deepEqual(pages, [])
    await page
      .getByRole('button', { name: 'View 2 devices' })
      .click({ timeout: 5000 })
    await expect(
      page.getByRole('link', { name: 'Build host' }),
    ).toHaveAttribute('href', '/devices/' + first)
    await expect(page.getByText('Linux', { exact: true })).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Stop using this key' }),
    ).toHaveCount(0)
    await page.getByRole('button', { name: 'Next page' }).click()
    const link = page.getByRole('link', { name: last.name, exact: true })
    await expect(link).toHaveAttribute('href', '/devices/' + last.id)
    await expect(
      page.getByText('Agent and script runner', { exact: true }),
    ).toBeVisible()
    assert.deepEqual(pages, [
      ['1', null],
      ['1', first],
    ])
    await link.click()
    await expect(page).toHaveURL(
      origin + '/devices/' + last.id + '?tab=overview',
    )
    await expect(
      page.getByRole('heading', { name: last.name, exact: true }).first(),
    ).toBeVisible()
  },
)
