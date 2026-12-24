import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../e2e/fixtures/browser-network-isolation.ts'

const signedOutEnrolment = {
  schemaVersion: 1,
  open: true,
  organisation: {},
  signedIn: false,
  expiresAt: null,
  profile: { offered: false, issued: false },
  agent: { offered: false, issued: false },
  agentVersion: null,
}

const standalonePages = [
  { path: '/enrol', heading: 'Enrol your Mac', link: 'Sign in' },
  {
    path: '/sign-in/error',
    heading: 'Could not sign in',
    link: 'Return to sign-in',
  },
]

function readColours(page) {
  return page.locator('main > section').evaluate((panel) => ({
    canvas: getComputedStyle(document.body).backgroundColor,
    panel: getComputedStyle(panel).backgroundColor,
    text: getComputedStyle(panel).color,
  }))
}

test(
  'standalone documents honour saved appearance without a console session',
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
      for (const { path, heading, link } of standalonePages) {
        await t.test(path, async () => {
          const page = await browser.newPage({
            colorScheme: 'light',
            storageState: {
              cookies: [],
              origins: [
                {
                  origin,
                  localStorage: [{ name: 'brewmdm.appearance', value: 'dark' }],
                },
              ],
            },
          })
          try {
            await page.route('**/api/v1/**', (route) =>
              new URL(route.request().url()).pathname ===
              '/api/v1/user-enrolment'
                ? route.fulfill({ json: signedOutEnrolment })
                : route.fulfill({ status: 401, json: {} }),
            )
            await page.goto(`${origin}${path}`)
            await expect(
              page.getByRole('heading', { name: heading }),
            ).toBeVisible()
            await expect(
              page.getByRole('link', { name: link, exact: true }),
            ).toBeVisible()
            const root = page.locator('html')
            await expect(root).toHaveCSS('color-scheme', 'dark')
            const dark = await readColours(page)

            await page.emulateMedia({ colorScheme: 'dark' })
            await page.evaluate(() =>
              localStorage.setItem('brewmdm.appearance', 'light'),
            )
            await page.reload()
            await expect(root).toHaveCSS('color-scheme', 'light')
            const light = await readColours(page)
            assert.notEqual(light.canvas, dark.canvas)
            assert.notEqual(light.panel, dark.panel)
            assert.notEqual(light.text, dark.text)

            await page.evaluate(() =>
              localStorage.setItem('brewmdm.appearance', 'system'),
            )
            await page.reload()
            await expect(root).toHaveCSS('color-scheme', 'dark')
            assert.deepEqual(await readColours(page), dark)
            await page.emulateMedia({ colorScheme: 'light' })
            await expect(root).toHaveCSS('color-scheme', 'light')
            assert.deepEqual(await readColours(page), light)

            await page.evaluate(() =>
              localStorage.removeItem('brewmdm.appearance'),
            )
            await page.emulateMedia({ colorScheme: 'dark' })
            await page.reload()
            await expect(root).toHaveCSS('color-scheme', 'dark')

            await page.addInitScript(() => {
              Object.defineProperty(window, 'localStorage', {
                get() {
                  throw new DOMException(
                    'Storage is unavailable',
                    'SecurityError',
                  )
                },
              })
            })
            await page.reload()
            await expect(
              page.getByRole('heading', { name: heading }),
            ).toBeVisible()
            await expect(root).toHaveCSS('color-scheme', 'dark')
          } finally {
            await page.close()
          }
        })
      }
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
