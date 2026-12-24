import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const owner = ownerFixture.ownerResponses
const issuerPath = '/api/v1/mdm/enrolment-issuer'
const active = {
  id: '33333333-3333-4333-8333-333333333333',
  state: 'active',
  displayName: 'Corporate device CA',
  urlScheme: 'https',
  urlHost: 'ca.example.test',
  trustAnchorSubject: 'CN=Example Root',
  trustAnchorSha256: 'a'.repeat(64),
  intermediates: 1,
  trustNotAfter: '2036-12-12T10:00:00Z',
  savedAt: '2026-12-21T10:00:00Z',
  activatedAt: '2026-12-21T11:00:00Z',
}
const due = (serialNumber) => ({
  certificateSha256: serialNumber.repeat(16),
  serialNumber,
  issuer: { id: active.id, displayName: active.displayName },
  expiresAt: '2027-03-01T00:00:00Z',
  reason: 'superseded',
})
const pages = {
  '': { items: [due('0a01')], next: 'two' },
  two: { items: [due('0a02')], next: 'three' },
  three: { items: [due('0a03')] },
}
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
  'renewal keeps the name, loads a PEM file and pages back through revocations',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    await page.route('**/api/v1/**', (route) => {
      const url = new URL(route.request().url())
      switch (url.pathname) {
        case '/api/v1/session':
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              ...ownerFixture.authResponses.getSession,
              capabilities: ['fleet.read', 'endpoint-secrets.manage'],
            },
          })
        case '/api/v1/oidc/connection':
          return route.fulfill({ json: owner.getOIDCConnection })
        case issuerPath:
          return route.fulfill({
            json: {
              format: 'brewmdm.mdm-enrolment-issuer.v1',
              newIdentities: { scep: 'external', acme: 'built-in' },
              expiryWarningDays: 30,
              chainWarnings: [],
              active,
            },
          })
        case `${issuerPath}/external/revocations-due`:
          return route.fulfill({
            json: pages[url.searchParams.get('after') ?? ''],
          })
        default:
          return route.fulfill({ json: {}, status: 503 })
      }
    })
    await page.goto(`${origin}/settings/enrolment-identity-issuer`, {
      waitUntil: 'domcontentloaded',
    })

    const serial = (value) => page.getByText(value, { exact: false }).first()
    const press = (name) =>
      page.getByRole('button', { name, exact: true }).click()
    await check(serial('0a01')).toBeVisible()
    await press('Next page')
    await check(serial('0a02')).toBeVisible()
    await press('Next page')
    await check(serial('0a03')).toBeVisible()
    await press('Previous page')
    await check(serial('0a02')).toBeVisible()
    await press('First page')
    await check(serial('0a01')).toBeVisible()

    await press('Configure external CA')
    const dialog = page.getByRole('dialog')
    await check(dialog.getByLabel('Name', { exact: true })).toHaveValue(
      active.displayName,
    )
    await check(dialog.getByLabel('SCEP URL')).toHaveValue('')
    await check(
      dialog.getByText('https://ca.example.test', { exact: false }),
    ).toBeVisible()
    await check(dialog.getByLabel('Challenge')).toHaveValue('')
    await dialog.getByLabel('Choose a PEM file (optional)').setInputFiles({
      name: 'chain.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from('synthetic chain text\n'),
    })
    await check(dialog.getByLabel('CA chain (PEM)')).toHaveValue(
      'synthetic chain text\n',
    )
  },
)
