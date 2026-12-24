import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

test(
  'dismissing a typed role asks before discarding it',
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
      await page.route('**/*', (route) =>
        new URL(route.request().url()).origin === origin
          ? route.continue()
          : route.abort(),
      )
      await page.goto(
        `${origin}/test/fixtures/custom-roles-discard.fixture.html`,
      )
      await page.getByRole('button', { name: 'New role' }).click()
      const name = page.getByRole('textbox', { name: 'Role name' })
      await name.fill('Draft role')
      await page.keyboard.press('Escape')
      await expect(
        page.getByRole('dialog', { name: 'Discard unsaved changes?' }),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Keep editing' }).click()
      await expect(name).toHaveValue('Draft role')
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
