import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

async function canvasPixel(page) {
  // Clear canvas, outside the form panel and its shadow for either overlay.
  const png = await page.screenshot({
    clip: { x: 32, y: 680, width: 1, height: 1 },
    scale: 'css',
  })
  return page.evaluate(async (data) => {
    const image = new Image()
    image.src = `data:image/png;base64,${data}`
    await image.decode()
    const canvas = new OffscreenCanvas(1, 1).getContext('2d')
    canvas.drawImage(image, 0, 0)
    return Array.from(canvas.getImageData(0, 0, 1, 1).data.slice(0, 3))
  }, png.toString('base64'))
}

test(
  'dialog and drawer dim the same canvas pixel in both themes',
  { timeout: 60_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch(browserLaunchOptions())
      const page = await browser.newPage({
        viewport: { width: 1280, height: 720 },
      })
      await page.route('**/*', (route) =>
        new URL(route.request().url()).origin === origin
          ? route.continue()
          : route.abort(),
      )
      for (const theme of ['light', 'dark']) {
        await page.goto(
          `${origin}/test/fixtures/overlay.fixture.html?theme=${theme}`,
        )
        await expect(page.getByText('Fixture record')).toBeVisible()
        for (const [kind, title] of [
          ['drawer', 'Drawer form'],
          ['dialog', 'Centred form'],
        ]) {
          await t.test(`${theme} ${kind}`, async () => {
            const trigger = page.getByRole('button', { name: `Open ${kind}` })
            const before = await canvasPixel(page)
            await trigger.click()
            const form = page.getByRole('dialog', { name: title })
            await expect(
              form.getByRole('textbox', { name: 'Name' }),
            ).toBeFocused()
            const after = await canvasPixel(page)
            await page.keyboard.press('Escape')
            await expect(form).toBeHidden()
            await expect(trigger).toBeFocused()
            assert.ok(
              after.every((channel, index) => channel < before[index]),
              `Expected canvas to dim: RGB ${before} before, ${after} with ${kind} open`,
            )
          })
        }
      }
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
