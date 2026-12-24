import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

test(
  'StepUpPrompt confirms only identity-provider sessions and refuses unsupported methods in place',
  { timeout: 60_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage({
        viewport: { width: 1280, height: 720 },
      })
      await page.route('**/*', (route) =>
        new URL(route.request().url()).origin === origin
          ? route.continue()
          : route.abort(),
      )

      const dialog = page.getByRole('dialog', {
        name: 'Confirm with your identity provider',
      })
      const continueButton = dialog.getByRole('button', {
        name: 'Continue to identity provider',
      })
      const cancelButton = dialog.getByRole('button', {
        name: 'Cancel',
        exact: true,
      })

      await t.test(
        'method none shows cannot-confirm-in-place text with no provider action',
        async () => {
          await page.goto(
            `${origin}/test/fixtures/step-up-prompt.fixture.html?method=none`,
          )
          await page.getByRole('button', { name: 'Open prompt' }).click()
          await expect(dialog).toBeVisible()
          await expect(dialog).toContainText(
            'this session cannot confirm in place',
          )
          await expect(continueButton).toHaveCount(0)
          await expect(cancelButton).toBeVisible()
          await cancelButton.click()
          await expect(dialog).toBeHidden()
          await expect(page.getByTestId('prompt-outcome')).toHaveText(
            'declined',
          )
          await expect(page.getByTestId('provider-calls')).toHaveText('0')
        },
      )

      await t.test(
        'method identity-provider enables provider confirmation and settles true',
        async () => {
          await page.goto(
            `${origin}/test/fixtures/step-up-prompt.fixture.html?method=identity-provider`,
          )
          await page.getByRole('button', { name: 'Open prompt' }).click()
          await expect(dialog).toBeVisible()
          await expect(dialog).toContainText(
            'Your identity provider opens in a small window',
          )
          await expect(continueButton).toBeEnabled()
          await continueButton.click()
          await expect(dialog).toBeHidden()
          await expect(page.getByTestId('prompt-outcome')).toHaveText(
            'confirmed',
          )
          await expect(page.getByTestId('provider-calls')).toHaveText('1')
        },
      )
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
