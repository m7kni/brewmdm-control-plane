import limits from '../../../../internal/mdm/enrolmentlife/link-limits.v1.json' with { type: 'json' }
import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import jsQR from 'jsqr'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

test(
  'enrolment link refusals tell administrators how to recover from the fleet page',
  { timeout: 60000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({
      serviceWorkers: 'block',
      timezoneId: 'UTC',
    })

    let refusal = 400
    let readStatus = 200
    const now = Date.now()
    const expiresAt = new Date(now + 3600000).toISOString()
    const link = {
      id: '22222222-2222-4222-8222-222222222222',
      platform: 'iOS',
      maxUses: null,
      requireSignIn: false,
      uses: 0,
      revokedAt: null,
      expiresAt,
    }
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '11111111-1111-4111-8111-111111111111',
            displayName: 'Fixture operator',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: ['fleet.read', 'mdm.enrolment-links.manage'],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })

      if (url.pathname.startsWith('/api/v1/mdm/enrolment-links')) {
        if (request.method() === 'GET' && readStatus === 200)
          return route.fulfill({
            json: {
              items: [link],
              next: null,
              observedAt: new Date(now).toISOString(),
            },
          })
        return route.fulfill({
          status: request.method() === 'GET' ? readStatus : refusal,
          json: { error: 'invalid-request', cause: 'private response' },
        })
      }
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })
    await page.goto(origin + '/devices')
    await page
      .locator('summary')
      .filter({ hasText: /^More actions$/u })
      .click({ timeout: 10000 })
    await page
      .getByRole('link', { name: 'Manage enrolment links', exact: true })
      .click({ timeout: 10000 })
    await page.getByLabel('Expiry', { exact: true }).selectOption('custom')
    await page
      .getByLabel('Custom expiry', { exact: true })
      .fill(expiresAt.slice(0, 16))
    const create = page.getByRole('button', { name: 'Create enrolment link' })
    const alert = page.locator('#console-content [role=alert]')
    await create.click()
    await expect(alert).toContainText(String(limits.maximumUses))
    await expect(alert).toContainText(
      String(limits.maximumLifetimeSeconds / 86400) + ' days',
    )
    for (const [status, reason] of [
      [401, 'Sign in again'],
      [403, 'permission'],
      [409, 'different link'],
      [429, 'Wait'],
      [503, 'Creation was not confirmed'],
    ]) {
      refusal = status
      await create.click()
      await expect(alert).toContainText(reason)
      await expect(alert).not.toContainText('private response')
    }
    refusal = 404
    await page.getByRole('button', { name: 'Revoke' }).click()
    await expect(alert).toContainText('no longer available')
    readStatus = 403
    await page.getByRole('button', { name: 'Refresh links' }).click()
    await expect(page.getByText(/Showing the last result/)).toContainText(
      'permission',
    )
    await expect(page.getByRole('button', { name: 'Revoke' })).toBeDisabled()
  },
)

async function decodeSvgQr(locator) {
  const image = await locator.evaluate(async (svg) => {
    const xml = new XMLSerializer().serializeToString(svg)
    const blob = new Blob([xml], { type: 'image/svg+xml' })
    const blobUrl = URL.createObjectURL(blob)
    try {
      const img = new Image()
      img.src = blobUrl
      await img.decode()
      const size = 320
      const canvas = document.createElement('canvas')
      canvas.width = size
      canvas.height = size
      const context = canvas.getContext('2d')
      if (context === null) throw new Error('missing 2d canvas context')
      context.drawImage(img, 0, 0, size, size)
      const { data, width, height } = context.getImageData(0, 0, size, size)
      return { data: Array.from(data), width, height }
    } finally {
      URL.revokeObjectURL(blobUrl)
    }
  })
  return (
    jsQR(new Uint8ClampedArray(image.data), image.width, image.height)?.data ??
    null
  )
}

test(
  'creating a link with preset or custom expiry renders an in-browser QR code decoding to the exact link without leaking it over the network',
  { timeout: 60000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({
      serviceWorkers: 'block',
      timezoneId: 'UTC',
    })

    const createdRequests = []
    const outboundRequests = []
    const items = []
    let sequence = 0
    let failNextCreate = false

    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      outboundRequests.push({
        origin: url.origin,
        url: request.url(),
        headers: request.headers(),
        body: request.postData() ?? '',
      })
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '11111111-1111-4111-8111-111111111111',
            displayName: 'Fixture operator',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: ['fleet.read', 'mdm.enrolment-links.manage'],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })

      if (url.pathname === '/api/v1/mdm/enrolment-links') {
        if (request.method() === 'GET') {
          return route.fulfill({
            json: {
              items,
              next: null,
              observedAt: new Date().toISOString(),
            },
          })
        }
        if (request.method() === 'POST') {
          const payload = request.postDataJSON()
          createdRequests.push({
            ...payload,
            idempotencyKey: request.headers()['idempotency-key'],
          })
          if (failNextCreate) {
            failNextCreate = false
            return route.fulfill({ status: 503, json: {} })
          }
          sequence += 1
          const token = `syntheticToken_${sequence}_ABCDEF123456`
          const link = {
            id: `33333333-3333-4333-8333-33333333333${sequence}`,
            platform: payload.platform,
            expiresAt: payload.expiresAt,
            maxUses: payload.maxUses ?? null,
            requireSignIn: Boolean(payload.requireSignIn),
            uses: 0,
            revokedAt: null,
          }
          items.unshift(link)
          return route.fulfill({
            status: 201,
            json: {
              link,
              shareUrl: `${origin}/enrol#link=${token}`,
            },
          })
        }
      }
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })

    await page.goto(origin + '/devices')
    await page
      .locator('summary')
      .filter({ hasText: /^More actions$/u })
      .click({ timeout: 10000 })
    await page
      .getByRole('link', { name: 'Manage enrolment links', exact: true })
      .click({ timeout: 10000 })

    // 1. Preset expiry (7 days), including an uncertain failure retry that must
    // preserve the exact expiresAt and Idempotency-Key.
    failNextCreate = true
    await page.getByLabel('Expiry', { exact: true }).selectOption('7d')
    const beforePreset = Date.now()
    await page.getByRole('button', { name: 'Create enrolment link' }).click()
    await expect(page.locator('#console-content [role=alert]')).toContainText(
      'Creation was not confirmed',
    )
    await page.waitForTimeout(20)
    await page.getByRole('button', { name: 'Create enrolment link' }).click()
    const afterPreset = Date.now()

    assert.equal(createdRequests[1].expiresAt, createdRequests[0].expiresAt)
    assert.equal(
      createdRequests[1].idempotencyKey,
      createdRequests[0].idempotencyKey,
    )

    const expectedPresetUrl = `${origin}/enrol#link=syntheticToken_1_ABCDEF123456`
    await expect(page.getByLabel('Shareable link (shown once)')).toHaveValue(
      expectedPresetUrl,
    )
    const presetExpiryMs = Date.parse(createdRequests[1].expiresAt)
    const sevenDaysMs = 7 * 86400 * 1000
    assert.ok(presetExpiryMs >= beforePreset + sevenDaysMs - 1000)
    assert.ok(presetExpiryMs <= afterPreset + sevenDaysMs + 1000)
    assert.ok(
      presetExpiryMs <= afterPreset + limits.maximumLifetimeSeconds * 1000,
    )

    const qr = page.getByRole('img', { name: 'QR code for enrolment link' })
    await expect(qr).toBeVisible()
    assert.equal(await decodeSvgQr(qr), expectedPresetUrl)

    const caption = page.getByText('Scan on iPhone or iPad', { exact: true })
    await expect(caption).toBeVisible()
    const contrasts = []
    for (const theme of ['light', 'dark']) {
      await page.emulateMedia({ colorScheme: theme })
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
      const contrast = await caption.evaluate((element) => {
        const card = element.closest('section')
        if (!card) throw new Error('No card behind the QR caption')
        const canvas = document.createElement('canvas')
        canvas.width = canvas.height = 1
        const context = canvas.getContext('2d')
        const luminance = (colour) => {
          context.clearRect(0, 0, 1, 1)
          context.fillStyle = colour
          context.fillRect(0, 0, 1, 1)
          const [r, g, b, alpha] = context.getImageData(0, 0, 1, 1).data
          if (alpha !== 255)
            throw new Error(`Expected opaque colour: ${colour}`)
          const linear = (channel) => {
            const value = channel / 255
            return value <= 0.04045
              ? value / 12.92
              : ((value + 0.055) / 1.055) ** 2.4
          }
          return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
        }
        const ink = luminance(getComputedStyle(element).color)
        const surface = luminance(getComputedStyle(card).backgroundColor)
        return (Math.max(ink, surface) + 0.05) / (Math.min(ink, surface) + 0.05)
      })
      contrasts.push({ theme, contrast })
    }
    assert.ok(
      contrasts.every(({ contrast }) => contrast >= 4.5),
      `QR caption contrast below 4.5:1: ${contrasts
        .map(({ theme, contrast }) => `${theme} ${contrast.toFixed(3)}:1`)
        .join(', ')}`,
    )

    for (const req of outboundRequests) {
      assert.equal(req.origin, origin)
      assert.ok(!req.url.includes('syntheticToken_1_ABCDEF123456'))
      assert.ok(!req.body.includes('syntheticToken_1_ABCDEF123456'))
      assert.ok(
        !JSON.stringify(req.headers).includes('syntheticToken_1_ABCDEF123456'),
      )
    }

    await page.getByRole('button', { name: 'Hide link' }).click()
    await expect(qr).toHaveCount(0)

    // 2. Custom expiry
    const customExpiry = new Date(Date.now() + 3 * 3600 * 1000)
      .toISOString()
      .slice(0, 16)
    await page.getByLabel('Expiry', { exact: true }).selectOption('custom')
    await page.getByLabel('Custom expiry', { exact: true }).fill(customExpiry)
    await page.getByRole('button', { name: 'Create enrolment link' }).click()

    const expectedCustomUrl = `${origin}/enrol#link=syntheticToken_2_ABCDEF123456`
    await expect(page.getByLabel('Shareable link (shown once)')).toHaveValue(
      expectedCustomUrl,
    )
    assert.equal(
      createdRequests[2].expiresAt,
      new Date(customExpiry).toISOString(),
    )
    assert.notEqual(
      createdRequests[2].idempotencyKey,
      createdRequests[1].idempotencyKey,
    )
    assert.equal(await decodeSvgQr(qr), expectedCustomUrl)
    for (const req of outboundRequests) {
      assert.equal(req.origin, origin)
      assert.ok(!req.url.includes('syntheticToken_2_ABCDEF123456'))
      assert.ok(!req.body.includes('syntheticToken_2_ABCDEF123456'))
    }
  },
)
