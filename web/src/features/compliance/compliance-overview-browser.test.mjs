import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerDeviceFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import postureFleet from '../mdm-posture/fleet.fixture.json' with { type: 'json' }

const [postureMac] = postureFleet.devices
const failingId = postureMac.deviceId
const otherAssessedId = '22222222-2222-4222-8222-222222222222'
const unassessedId = '33333333-3333-4333-8333-333333333333'
const { asOf } = postureFleet
const agent = (id, name, mdmEnrolment = null) => ({
  ...ownerDeviceFixture.ownerDevice,
  id,
  name,
  facts: null,
  mdmEnrolment,
})
const failingMac = agent(failingId, 'Fixture Mac with forbidden package', {
  status: 'enrolled',
  supervised: true,
  enrolmentId: postureMac.enrolmentId,
})
const devices = [
  failingMac,
  agent(otherAssessedId, 'Fixture Mac with missing licence evidence'),
  agent(unassessedId, 'Fixture Mac without inventory'),
]
const finding = (deviceId, rule, outcome) => ({
  deviceId,
  kind: 'formula',
  identity: 'fixture-package',
  tap: null,
  licenceExpression: null,
  finding: rule,
  outcome,
  collectedAt: asOf,
  observationId: '44444444-4444-4444-8444-444444444444',
  changeObservationId: '44444444-4444-4444-8444-444444444444',
})

test(
  'Compliance overview counts missing findings as unknown only when the read is truncated',
  { timeout: 60_000 },
  async (t) => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      let truncated = false
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (request.method() !== 'GET') return route.fulfill({ status: 405 })
        switch (url.pathname) {
          case '/api/v1/session':
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: ownerDeviceFixture.ownerDevice.approvingOwnerUserId,
                displayName: 'Fixture operator',
                role: 'owner',
                ownerAuthority: true,
                scope: 'general',
                capabilities: ['fleet.read', 'conformance.read'],
                idleExpiresAt: '2099-01-01T01:00:00Z',
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
              },
            })
          case '/api/v1/devices':
            return route.fulfill({
              json: {
                ...ownerDeviceFixture.ownerResponses.listDevices,
                items: url.searchParams.has('policyDeviation')
                  ? [failingMac]
                  : devices,
                nextCursor: null,
              },
            })
          case '/api/v1/mdm/enrolments':
            return route.fulfill({ json: { enrolments: [], nextCursor: null } })
          case '/api/v1/mdm/ade-devices':
            return route.fulfill({
              json: {
                status: 'no-token',
                asOf,
                sync: { status: 'unknown', startedAt: null, completedAt: null },
                devices: [],
                nextCursor: null,
              },
            })
          case '/api/v1/posture/devices':
            return route.fulfill({
              json: {
                ...postureFleet,
                devices: [postureMac],
                counts: {
                  compliant: 1,
                  nonCompliant: 0,
                  unknown: 0,
                  stale: 0,
                  evaluationError: 0,
                },
              },
            })
          case '/api/v1/mdm/declaration-drift':
            return route.fulfill({
              json: {
                readAt: asOf,
                items: [
                  {
                    enrolmentId: postureMac.enrolmentId,
                    channel: 'device',
                    verdict: 'in-sync',
                    assignedCount: 1,
                    lastReportAt: asOf,
                  },
                ],
                nextCursor: null,
              },
            })
          case '/api/v1/conformance':
            return route.fulfill({
              json: {
                items: [
                  finding(failingId, 'forbidden-package', 'forbidden'),
                  finding(otherAssessedId, 'licence-coverage-gap', 'unknown'),
                ],
                candidateEvidence: [],
                assessedDeviceIds: [failingId, otherAssessedId],
                truncated,
              },
            })
          default:
            return route.fulfill({ status: 404 })
        }
      })

      const counts = (rule) =>
        page
          .getByRole('row')
          .filter({ has: page.getByText(rule, { exact: true }) })
          .getByRole('link')
          .and(page.locator('a[href^="/devices?compliance="]'))
      const packages = counts('No forbidden package installed')
      const licences = counts('Licence evidence covers every package')
      const conformanceNote = page
        .getByRole('list', { name: 'What these counts leave out' })
        .getByText(/conformance findings/i)

      await page.goto(`${origin}/compliance`)
      await expect(
        page.getByRole('heading', { name: 'Compliance overview' }),
      ).toBeVisible({ timeout: 10_000 })
      // In order: passing, failing, unknown. The unassessed device never passes.
      await expect(packages).toHaveText(['1', '1', '1'])
      await expect(licences).toHaveText(['1', '0', '2'])
      await expect(conformanceNote).toHaveCount(0)

      const table = page.getByRole('table', {
        name: 'Compliance findings by rule',
      })
      const licenceRow = table
        .getByRole('row')
        .filter({ hasText: 'Licence evidence covers every package' })
      const count = licences.last()
      const inspect = licenceRow.getByRole('link', {
        name: /Inspect unknown devices/,
      })
      await expect(inspect).toBeVisible()
      await page.evaluate(() => document.fonts.ready)
      for (const width of [1280, 1440]) {
        await page.setViewportSize({ width, height: 800 })
        const layout = await licenceRow.evaluate((row) => {
          const frame = row.closest('table').parentElement
          const label = document.querySelector('label[for="compliance-search"]')
          const singleLine = (node) =>
            node.getBoundingClientRect().height <=
            parseFloat(getComputedStyle(node).lineHeight) + 1
          return {
            height: row.getBoundingClientRect().height,
            overflow: frame.scrollWidth - frame.clientWidth,
            singleLabel: singleLine(label),
            singleName: singleLine(row.querySelector('strong')),
            timeLines: row.querySelector('time').getClientRects().length,
          }
        })
        t.diagnostic(JSON.stringify({ width, ...layout }))
        expect(layout).toEqual({
          height: 36,
          overflow: 0,
          singleLabel: true,
          singleName: true,
          timeLines: 1,
        })
        const countBox = await count.boundingBox()
        const inspectBox = await inspect.boundingBox()
        expect(Math.abs(countBox.y - inspectBox.y)).toBeLessThan(2)
        expect(inspectBox.x).toBeGreaterThan(countBox.x + countBox.width)
      }
      await expect(
        licenceRow.getByText('Conformance checks', { exact: true }),
      ).toBeVisible()
      const details = licenceRow.locator('summary')
      await details.focus()
      await page.keyboard.press('Enter')
      await expect(
        licenceRow.getByText(
          'A package with no licence evidence is unknown, not a violation and not a pass.',
        ),
      ).toBeVisible()
      await expect(count).toBeVisible()
      await page.keyboard.press('Space')
      await expect(licenceRow.locator('details')).not.toHaveAttribute(
        'open',
        '',
      )
      await expect(licenceRow.locator('time')).toBeVisible()

      // Hold all evidence fixed except completeness, including other sources.
      truncated = true
      await page.reload()
      await expect(counts('OS up to date')).toHaveText(['1', '0', '0'])
      await expect(counts('No policy deviation')).toHaveText(['2', '1', '0'])
      await expect(counts('macOS declaration drift')).toHaveText([
        '1',
        '0',
        '0',
      ])
      await expect(packages).toHaveText(['0', '1', '2'])
      await expect(licences).toHaveText(['0', '0', '3'])
      await expect(conformanceNote).toBeVisible()
      await expect(conformanceNote).toContainText(/incomplete.*unknown/i)
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
