import test from 'node:test'
import assert from 'node:assert/strict'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

const anonymousSession = {
  absoluteExpiresAt: null,
  authenticated: false,
  capabilities: [],
  displayName: null,
  idleExpiresAt: null,
  role: null,
  ownerAuthority: false,
  scope: null,
  userId: null,
}

test(
  'the signed-out console is branded and honours appearance',
  { timeout: 60_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    let browser
    try {
      await server.listen()
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      const open = async (saved) => {
        const page = await browser.newPage({
          colorScheme: 'dark',
          viewport: { width: 1280, height: 800 },
          storageState: {
            cookies: [],
            origins: saved
              ? [
                  {
                    origin,
                    localStorage: [
                      { name: 'brewmdm.appearance', value: saved },
                    ],
                  },
                ]
              : [],
          },
        })
        await page.route('**/api/v1/**', (route) =>
          new URL(route.request().url()).pathname === '/api/v1/session'
            ? route.fulfill({ json: anonymousSession })
            : route.fulfill({ status: 401, json: {} }),
        )
        await page.goto(origin)
        await expect(
          page.getByRole('button', {
            name: 'Sign in with organisation account',
          }),
        ).toBeVisible({ timeout: 30_000 })
        return page
      }

      await t.test('a dark browser gets a dark page', async () => {
        const page = await open()
        await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark')
        await page.emulateMedia({ colorScheme: 'light' })
        await expect(page.locator('html')).toHaveCSS('color-scheme', 'light')
        await page.close()
      })

      await t.test('a saved Light choice overrides the browser', async () => {
        const page = await open('light')
        await expect(page.locator('html')).toHaveAttribute(
          'data-theme',
          'light',
        )
        await page.close()
      })

      await t.test('the page is a centred, named card', async () => {
        const page = await open()
        const main = page.getByRole('main')
        await expect(
          main.getByRole('heading', { level: 1, name: 'Sign in' }),
        ).toBeVisible()
        await expect(main.getByText('BrewMDM', { exact: true })).toBeVisible()
        const card = await main.locator('section').boundingBox()
        assert.ok(card.width <= 480, `card is ${card.width}px wide`)
        assert.ok(Math.abs(card.x + card.width / 2 - 640) <= 1)
        assert.ok(Math.abs(card.y + card.height / 2 - 400) <= 1)
        await page.close()
      })
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
