import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

test(
  'busy overlays and copy feedback hold still',
  { timeout: 90_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch(browserLaunchOptions())
      const open = async (view) => {
        const page = await browser.newPage({
          viewport: { width: 1280, height: 720 },
        })
        await page.addInitScript(() => {
          Object.defineProperty(navigator, 'clipboard', {
            value: { writeText: () => Promise.resolve() },
          })
        })
        await page.route('**/*', (route) =>
          new URL(route.request().url()).origin === origin
            ? route.continue()
            : route.abort(),
        )
        await page.goto(
          `${origin}/test/fixtures/overlay-busy.fixture.html?view=${view}`,
        )
        return page
      }

      await t.test(
        'the removal drawer stays open while it reviews',
        async () => {
          const page = await open('removal')
          const drawer = page.getByRole('dialog', {
            name: 'Uninstall a managed app',
          })
          await drawer
            .getByLabel('App bundle identifier')
            .fill('test.example.app')
          await drawer
            .getByLabel('MDM enrolment ID')
            .fill('synthetic-enrolment')
          await drawer.getByRole('button', { name: 'Review devices' }).click()
          await expect(
            drawer.getByRole('button', { name: 'Review devices' }),
          ).toBeDisabled()
          await drawer.getByLabel('App bundle identifier').focus()
          await page.keyboard.press('Escape')
          await expect(drawer).toBeVisible()
          await page.mouse.click(10, 10)
          await expect(drawer).toBeVisible()
          await expect(
            drawer.getByRole('button', { name: /^Close / }),
          ).toBeDisabled()
          await page.close()
        },
      )

      await t.test('copying a request ID does not move the alert', async () => {
        const page = await open('request-id')
        const alert = page.getByTestId('alert')
        const before = await alert.boundingBox()
        await alert.getByRole('button', { name: 'Copy' }).click()
        await expect(page.getByText('Request ID copied')).toBeVisible()
        assert.deepEqual(await alert.boundingBox(), before)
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
