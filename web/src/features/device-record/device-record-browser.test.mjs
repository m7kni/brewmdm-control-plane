// Isolated frame fixture: proves browser behaviour that server rendering cannot run.
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const fixturePath = '/src/features/device-record/device-record.fixture.html'
const testTimeout = 60_000
const enrolmentId = '22222222-2222-4222-8222-222222222222'

async function withFrame(entry, body) {
  const server = await createServer({
    server: { host: '127.0.0.1', port: 0 },
  })
  await server.listen()
  let browser
  try {
    browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    const page = await browser.newPage()
    const url = `http://127.0.0.1:${server.httpServer.address().port}${fixturePath}?entry=${encodeURIComponent(entry)}`
    // A gate host can drop an in-flight module request, which is final for
    // the document, so a load that never renders is retried.
    for (let attempt = 1; ; attempt++) {
      await page.goto(url)
      try {
        await page
          .getByRole('heading', { name: 'Fixture device' })
          .waitFor({ timeout: 15_000 })
        break
      } catch (error) {
        if (attempt === 3) throw error
      }
    }
    await body(page)
  } finally {
    await browser?.close()
    await server.close()
  }
}

test(
  'browser: a legacy tab replaces the URL and keeps its fragment and state',
  { timeout: testTimeout },
  () =>
    withFrame(
      `/devices/${enrolmentId}?tab=security&from=fleet#panel`,
      async (page) => {
        await expect(page.getByTestId('location')).toHaveText(
          `/devices/${enrolmentId}?tab=compliance&from=fleet#panel`,
        )
        await expect(page.getByTestId('navigation')).toHaveText('REPLACE')
        await expect(page.getByTestId('state')).toHaveText('"kept"')
        await expect(page.getByTestId('body')).toHaveText('compliance')
      },
    ),
)

test(
  'browser: a record with no tab opens Overview at a canonical URL',
  { timeout: testTimeout },
  () =>
    withFrame('/devices/automated/QUNUSVZF', async (page) => {
      await expect(page.getByTestId('location')).toHaveText(
        '/devices/automated/QUNUSVZF?tab=overview',
      )
      await expect(page.getByTestId('body')).toHaveText('overview')
    }),
)

test(
  'browser: mobile tabs omit Attributes but a saved Attributes URL still explains why',
  { timeout: testTimeout },
  () =>
    withFrame(
      `/devices/enrolments/${enrolmentId}?tab=overview&from=fleet`,
      async (page) => {
        const tabs = page.getByRole('navigation', {
          name: 'Device record tabs',
        })
        await expect(tabs.getByRole('link')).toHaveCount(6)
        await expect(
          tabs.getByRole('link', { name: 'Attributes' }),
        ).toHaveCount(0)
        await tabs.getByRole('link', { name: 'Software' }).click()
        await expect(page.getByTestId('location')).toHaveText(
          `/devices/enrolments/${enrolmentId}?tab=software&from=fleet`,
        )
        await expect(page.getByTestId('body')).toHaveText('software')
        const saved = new URL(page.url())
        saved.searchParams.set(
          'entry',
          `/devices/enrolments/${enrolmentId}?tab=attributes&from=fleet`,
        )
        await page.goto(saved.href)
        await expect(page.getByTestId('location')).toHaveText(
          `/devices/enrolments/${enrolmentId}?tab=attributes&from=fleet`,
        )
        await expect(page.getByTestId('body')).toHaveCount(0)
        await expect(
          page.getByText('The BrewMDM agent does not run on iPadOS'),
        ).toBeVisible()
        await tabs.getByRole('link', { name: 'Inventory' }).click()
        await expect(page.getByTestId('body')).toHaveText('inventory')
      },
    ),
)

test(
  'browser: a text link in the device header keeps 4.5:1 contrast in Light and Dark',
  { timeout: testTimeout },
  () =>
    withFrame(`/devices/${enrolmentId}?tab=overview`, async (page) => {
      // The record header is flat on the page canvas, with no banner behind it.
      // Probe the link styling on that real surface without adding a product link.
      await page.locator('.device-record__header').evaluate((header) => {
        const link = document.createElement('a')
        link.href = '#fixture'
        link.textContent = 'Fixture header link'
        header.append(link)
      })
      const link = page.getByRole('link', { name: 'Fixture header link' })
      const measureContrast = () =>
        link.evaluate((element) => {
          // The first opaque ancestor paints the surface the text sits on.
          let surface = null
          for (let node = element; node; node = node.parentElement) {
            const colour = getComputedStyle(node).backgroundColor
            if (!/^rgba\(.*,\s*0\)$|^transparent$/u.test(colour)) {
              surface = colour
              break
            }
          }
          if (surface === null)
            throw new Error('No opaque surface behind the link')

          const canvas = document.createElement('canvas')
          canvas.width = canvas.height = 1
          const context = canvas.getContext('2d')
          const luminance = (colour) => {
            // Canvas silently retains the previous fill for an invalid colour.
            context.fillStyle = 'black'
            context.fillStyle = colour
            const parsed = context.fillStyle
            context.fillStyle = 'white'
            context.fillStyle = colour
            if (context.fillStyle !== parsed)
              throw new Error(`Cannot paint the colour: ${colour}`)
            context.fillRect(0, 0, 1, 1)
            const [r, g, b] = context.getImageData(0, 0, 1, 1).data
            const linear = (channel) => {
              const value = channel / 255
              return value <= 0.04045
                ? value / 12.92
                : ((value + 0.055) / 1.055) ** 2.4
            }
            return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
          }
          const background = luminance(surface)
          const foreground = luminance(getComputedStyle(element).color)
          return (
            (Math.max(foreground, background) + 0.05) /
            (Math.min(foreground, background) + 0.05)
          )
        })

      for (const theme of ['light', 'dark']) {
        await page.locator('html').evaluate((root, theme) => {
          root.dataset.theme = theme
        }, theme)
        await page.mouse.move(0, 0)
        expect(await measureContrast(), `${theme} link`).toBeGreaterThanOrEqual(
          4.5,
        )
        await link.hover()
        expect(
          await measureContrast(),
          `${theme} hovered link`,
        ).toBeGreaterThanOrEqual(4.5)
      }
    }),
)
