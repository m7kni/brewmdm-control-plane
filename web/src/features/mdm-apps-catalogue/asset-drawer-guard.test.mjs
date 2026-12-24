import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

test(
  'closing an asset drawer asks before its group edits are lost',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch(browserLaunchOptions())
      const page = await browser.newPage()
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        if (url.origin !== origin) return route.abort()
        if (url.pathname.startsWith('/api/'))
          return route.fulfill({ json: { items: [], nextCursor: null } })
        return route.continue()
      })
      await page.goto(`${origin}/test/fixtures/asset-drawer.fixture.html`)
      const drawer = page.getByRole('dialog', {
        name: 'Asset opaque-id (STDQ)',
      })
      const question = page.getByRole('dialog', {
        name: 'Discard unsaved changes?',
      })
      const mode = drawer.getByLabel('Install mode for selected groups')
      const close = drawer.getByRole('button', {
        name: 'Close Asset opaque-id (STDQ)',
      })
      await mode.selectOption('optional')
      await close.click()
      await question.getByRole('button', { name: 'Keep editing' }).click()
      await expect(mode).toHaveValue('optional')
      await close.click()
      await question.getByRole('button', { name: /^Discard/u }).click()
      await expect(drawer).toHaveCount(0)
      assert.equal(await question.count(), 0)
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)

test(
  'changing automatic updates on installed apps asks first and names the devices',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch(browserLaunchOptions())
      const page = await browser.newPage()
      await page.addInitScript(() =>
        Object.defineProperty(document, 'cookie', {
          get: () => '__Host-brewmdm-csrf=synthetic',
        }),
      )
      const at = '2026-11-27T09:00:00Z'
      const group = (id, name) => ({
        id,
        name,
        ownership: null,
        description: null,
        kind: 'static',
        currentRevision: 1,
        memberCount: 3,
        endpointCount: 0,
        createdAt: at,
        updatedAt: at,
      })
      const kiosks = '33333333-3333-4333-8333-333333333333'
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        if (url.origin !== origin) return route.abort()
        if (url.pathname.startsWith('/api/'))
          return route.fulfill({
            json: {
              items:
                url.pathname === '/api/v1/device-groups'
                  ? [
                      group(kiosks, 'Kiosks'),
                      group('44444444-4444-4444-8444-444444444444', 'Lobby'),
                    ]
                  : [],
              nextCursor: null,
            },
          })
        return route.continue()
      })
      await page.goto(`${origin}/test/fixtures/asset-drawer.fixture.html`)
      const drawer = page.getByRole('dialog', {
        name: 'Asset opaque-id (STDQ)',
      })
      const question = page.getByRole('dialog', {
        name: 'Change automatic updates for installed apps?',
      })
      const saved = () => page.locator('body').getAttribute('data-saved')
      const updates = drawer.getByRole('combobox', { name: /^Kiosks/u })
      const save = drawer.getByRole('button', {
        name: 'Save automatic updates',
      })
      await updates.selectOption('always-off')
      await save.click()
      await expect(question).toContainText(
        'Up to 3 devices already have this app',
      )
      await expect(question).toContainText('may lose the data')
      await question.getByRole('button', { name: 'Cancel' }).click()
      await expect(question).toHaveCount(0)
      await expect(updates).toHaveValue('always-off')
      await expect(drawer.getByText(/Assignment saved/u)).toHaveCount(0)
      assert.equal(await saved(), null)
      await save.click()
      await question
        .getByRole('button', { name: 'Save and change installed apps' })
        .click()
      await expect.poll(saved).not.toBeNull()
      assert.deepEqual(JSON.parse(await saved()).groupAutomaticUpdates, [
        { groupId: kiosks, automaticUpdates: 'always-off' },
      ])
      // A new group starts always on, which changes the two that are not.
      await page.reload()
      await drawer.getByLabel('Lobby', { exact: true }).check()
      await drawer.getByRole('button', { name: 'Save assignment' }).click()
      await expect(question).toContainText('Up to 2 devices')
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
