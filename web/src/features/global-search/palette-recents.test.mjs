import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const cachedRecents = [
  {
    kind: 'device',
    id: 'fixture-endpoint',
    label: 'Cached fixture endpoint',
    description: 'FIXTURE-CACHED-SERIAL · fixture-endpoint',
    href: '/devices/fixture-endpoint',
  },
  {
    kind: 'enrolment',
    id: 'fixture-enrolment',
    label: 'Cached fixture enrolment',
    description: 'FIXTURE-ENROLMENT-SERIAL · fixture-enrolment',
    href: '/devices/enrolments/fixture-enrolment',
  },
]

test(
  'scoped palette hides cached targets and can still select a fresh result',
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
      await page.addInitScript((recents) => {
        localStorage.setItem(
          'brewmdm.global-search.recent.v2:fixture-operator',
          JSON.stringify(
            recents.map((item) => ({
              ...item,
              recent: true,
              selectedAt: Date.now(),
            })),
          ),
        )
      }, cachedRecents)
      await page.goto(
        `${origin}/src/features/global-search/palette-recents.fixture.html`,
      )
      const trigger = page.getByRole('button', { name: /^Search/ })
      await trigger.click()
      const dialog = page.getByRole('dialog')
      const input = dialog.getByRole('combobox')
      const options = dialog.getByRole('option')
      await expect(options).toHaveCount(1)
      await expect(options.first()).toContainText('Cached fixture endpoint')
      await expect(options.first()).toContainText('FIXTURE-CACHED-SERIAL')
      await expect(options.first()).toContainText('Recent')

      const setScope = async (scope) => {
        await page.evaluate((detail) => {
          window.dispatchEvent(new CustomEvent('fixture-scope', { detail }))
        }, scope)
        await expect(page.getByTestId('scope')).toHaveText(scope)
      }
      await setScope('empty')
      await expect(input).toHaveValue('')
      await expect(options).toHaveCount(0)
      await input.press('Enter')
      await expect(page.getByTestId('selection')).toBeEmpty()

      await setScope('group')
      await expect(options).toHaveCount(0)
      await input.fill('Current fixture endpoint')
      await expect(options).toHaveCount(1)
      await expect(options.first()).toContainText('Current fixture endpoint')
      await expect(options.first()).toContainText('FIXTURE-CURRENT-SERIAL')
      await input.press('Enter')
      await expect(page.getByTestId('selection')).toHaveText(
        '/devices/fixture-endpoint',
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
