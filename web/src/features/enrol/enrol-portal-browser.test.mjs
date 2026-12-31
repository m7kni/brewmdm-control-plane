import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

let server
let origin
let browser

before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, hmr: false, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})

after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

test(
  'the served enrolment page copies the command and sees the Mac enrol',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const check = expect.configure({ timeout: 15_000 })
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', {
        value: {
          writeText: async (text) => {
            window.copiedText = text
          },
        },
      })
    })
    let enrolled = false
    await page.route('**/api/v1/user-enrolment', (route) =>
      route.fulfill({
        json: {
          schemaVersion: 1,
          open: true,
          organisation: {},
          signedIn: true,
          expiresAt: '2026-12-01T10:00:00Z',
          profile: { offered: true, issued: true },
          ...(enrolled ? { profileEnrolled: true } : {}),
          agent: { offered: true, issued: false },
          agentVersion: '1.0.0',
        },
      }),
    )
    await page.goto(`${origin}/enrol`, { waitUntil: 'domcontentloaded' })

    await page.getByRole('button', { name: 'Copy command' }).click()
    await check(page.getByRole('button', { name: 'Copied' })).toBeVisible()
    await check
      .poll(() => page.evaluate(() => window.copiedText))
      .toBe('sudo /bin/sh ~/Downloads/brewmdm-setup.sh')

    await check(page.getByText('Waiting for this Mac')).toBeVisible()
    // Nothing is clicked: the page reads the status again by itself.
    enrolled = true
    await check(page.getByText('Mac enrolment confirmed.')).toBeVisible()
    await check(page.getByText('Waiting for this Mac')).toHaveCount(0)
  },
)

test(
  'a new employee link requests a download and an expired link closes safely',
  { timeout: 60_000 },
  async (t) => {
    const recipient = await browser.newPage({ acceptDownloads: true })
    const expired = await browser.newPage()
    t.after(async () => {
      await recipient.close()
      await expired.close()
    })
    const bearer = 'A'.repeat(43)
    const link = `${origin}/enrol#link=${bearer}`
    const requestPath = '**/api/v1/user-enrolment/link-profile'

    await recipient.route(requestPath, (route) => {
      const request = route.request()
      expect(request.method()).toBe('POST')
      expect(new URL(request.url()).search).toBe('')
      expect(new URLSearchParams(request.postData()).get('token')).toBe(bearer)
      return route.fulfill({
        headers: {
          'Content-Disposition': 'attachment; filename="fixture.mobileconfig"',
        },
        body: 'Synthetic enrolment profile',
      })
    })
    await recipient.goto(link)
    const download = recipient.getByRole('button', {
      name: 'Download enrolment profile',
    })
    await expect(download).toBeVisible()
    await expect(recipient).toHaveURL(`${origin}/enrol`)
    const [attachment] = await Promise.all([
      recipient.waitForEvent('download'),
      download.click(),
    ])
    expect(attachment.suggestedFilename()).toBe('fixture.mobileconfig')
    await expect(recipient.getByRole('status')).toContainText(
      'Download requested',
    )

    await expired.route(requestPath, (route) =>
      route.fulfill({
        status: 303,
        headers: { Location: '/enrol?invitation=closed' },
      }),
    )
    await expired.goto(link)
    await expired
      .getByRole('button', { name: 'Download enrolment profile' })
      .click()
    await expect(
      expired.getByText('Link unavailable', { exact: true }),
    ).toBeVisible()
    await expect(expired.getByRole('status')).toContainText(
      'ask your administrator for a new one',
    )
    await expect(
      expired.getByRole('button', { name: 'Download enrolment profile' }),
    ).toHaveCount(0)
    await expect(expired.locator('input[name=token]')).toHaveCount(0)
    await expect(expired).toHaveURL(`${origin}/enrol`)
  },
)
