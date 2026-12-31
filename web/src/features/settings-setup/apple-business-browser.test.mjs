import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const adePage = JSON.parse(
  await readFile(
    new URL('../fleet/ade-page.fixture.json', import.meta.url),
    'utf8',
  ),
)
const pending = adePage.devices.find(({ serial }) => serial === 'PENDING')
const runtimePath = '/api/v1/settings/runtime'
const csrf = 'fixture-csrf'
const owner = {
  authenticated: true,
  userId: '33333333-3333-4333-8333-333333333333',
  displayName: 'Fixture Owner',
  role: 'owner',
  ownerAuthority: true,
  capabilities: ['governance.read', 'governance.mutate', 'fleet.read'],
  scope: 'general',
  idleExpiresAt: '2099-01-01T12:00:00Z',
  absoluteExpiresAt: '2099-01-01T13:00:00Z',
}
const disconnected = {
  key: 'mdm.appleBusiness.binding',
  group: 'apple-business',
  groupLabel: 'Apple Business',
  label: 'Device management service and key version',
  description: 'Synthetic connection for the browser test.',
  effect: null,
  kind: 'text',
  unit: null,
  minimum: null,
  maximum: null,
  maxItems: null,
  maxLength: null,
  default: '',
  value: '',
  isDefault: true,
  revision: 0,
  updatedAt: null,
  updatedBy: null,
}
const features = [
  {
    id: 'apple-business',
    name: 'Apple Business',
    state: 'needs-setup',
    detail: 'No active connection.',
    settingKey: disconnected.key,
    issue: null,
  },
]

test(
  'browser: Apple Business Settings link reaches Setup and saving asks for a restart',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, hmr: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      const updatePath = `${runtimePath}/${disconnected.key}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      let readAvailable = true
      let setting = disconnected
      let betaStatus = 'unavailable'
      const choices = []
      await context.route('**/*', (route) => {
        const request = route.request()
        const { origin: destination, pathname } = new URL(request.url())
        if (destination !== origin) return route.abort()
        if (request.method() === 'GET') {
          if (pathname === '/api/v1/session')
            return route.fulfill({
              headers: {
                'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
              },
              json: owner,
            })
          if (pathname === '/api/v1/mdm/ade/token-status')
            return route.fulfill({
              json: {
                asOf: '2026-06-08T11:00:00Z',
                token: {
                  serverName: 'Fixture enrolment service',
                  expiresAt: '2027-06-08T10:00:00Z',
                  expiryWindow: null,
                },
                betaCatalogue: {
                  status: betaStatus,
                  observedAt: '2026-06-08T10:00:00Z',
                  lastAttemptAt: '2026-06-08T11:00:00Z',
                  programmes:
                    betaStatus === 'empty'
                      ? []
                      : [{ os: 'macOS', title: 'Fixture Pilot' }],
                },
              },
            })
          if (pathname === `/api/v1/mdm/ade-devices/${pending.id}`)
            return route.fulfill({
              json: {
                status: adePage.status,
                asOf: adePage.asOf,
                sync: adePage.sync,
                device: pending,
              },
            })
          if (pathname === runtimePath && !readAvailable)
            return route.fulfill({ status: 503 })
          if (pathname === runtimePath)
            return route.fulfill({
              json: { settings: [setting], features, writeAvailable: true },
            })
          if (!pathname.startsWith('/api/')) return route.continue()
        }
        if (
          request.method() === 'POST' &&
          pathname === '/api/v1/mdm/beta-choice'
        ) {
          choices.push({
            body: request.postDataJSON(),
            csrf: request.headers()['x-csrf-token'],
          })
          return route.fulfill({ status: choices.length === 1 ? 400 : 204 })
        }
        if (request.method() === 'PUT' && pathname === updatePath) {
          // A canned acknowledgement and subsequent read, not persistence.
          readAvailable = false
          setting = {
            ...disconnected,
            value: 'fixture-service@fixture-version',
            isDefault: false,
            revision: 1,
          }
          return route.fulfill({ json: { setting } })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      const link = page.getByRole('link', {
        name: disconnected.label,
        exact: true,
      })
      // As in the device record harness, reload if a dropped Vite module request
      // prevents the first document from rendering. Never retry the write.
      for (let attempt = 1; ; attempt++) {
        try {
          await page.goto(`${origin}/settings/all?q=apple+business`, {
            waitUntil: 'commit',
            timeout: 5_000,
          })
          await expect(link).toBeVisible({ timeout: 10_000 })
          break
        } catch (error) {
          if (attempt === 2) throw error
        }
      }
      await link.click()
      const anchor = 'apple-business-connection'
      await expect(page).toHaveURL(`${origin}/settings#${anchor}`, {
        timeout: 10_000,
      })
      const connection = page.getByRole('region', {
        name: 'Apple Business connection',
      })
      await expect(connection).toHaveAttribute('id', anchor)
      const catalogue = page.getByRole('region', {
        name: 'Apple beta programmes',
      })
      await expect(
        catalogue.getByText('Unavailable', { exact: true }),
      ).toBeVisible()
      await expect(
        catalogue.getByRole('row', { name: /Fixture Pilot.*macOS/ }),
      ).toBeVisible()
      await expect(
        catalogue.locator('time[datetime="2026-06-08T10:00:00.000Z"]'),
      ).toBeVisible()
      await connection
        .getByRole('textbox', { name: 'Device management service ID' })
        .fill('fixture-service')
      await connection
        .getByRole('textbox', { name: 'Key file version' })
        .fill('fixture-version')
      await page
        .getByRole('navigation', { name: 'Sections', exact: true })
        .getByRole('link', { name: 'Settings', exact: true })
        .click()
      const blocker = page.getByRole('dialog', {
        name: 'Discard unsaved changes?',
      })
      await expect(blocker).toBeVisible()
      await blocker.getByRole('button', { name: 'Keep editing' }).click()
      await expect(
        connection.getByRole('textbox', { name: 'Key file version' }),
      ).toHaveValue('fixture-version')
      const [submission] = await Promise.all([
        page.waitForRequest(
          (request) =>
            request.method() === 'PUT' &&
            request.url() === `${origin}${updatePath}`,
          { timeout: 5_000 },
        ),
        connection
          .getByRole('button', { name: 'Save connection', exact: true })
          .click(),
      ])
      expect(submission.postDataJSON()).toEqual({
        value: 'fixture-service@fixture-version',
        expectedRevision: 0,
      })
      await expect(
        connection.getByRole('status').filter({ hasText: 'Change saved.' }),
      ).toHaveText('Change saved. Restart the control plane to apply it.')
      const retry = connection.getByRole('button', { name: 'Try again' })
      await expect(retry).toBeVisible()
      const version = connection.getByRole('textbox', {
        name: 'Key file version',
      })
      await expect(version).toHaveValue('fixture-version')
      await expect(version).toBeDisabled()
      await expect(
        connection.getByRole('button', {
          name: 'Save connection',
          exact: true,
        }),
      ).toHaveCount(0)
      readAvailable = true
      await retry.click()
      await expect(version).toBeEnabled()
      await expect(
        connection.getByRole('button', { name: 'Save connection changes' }),
      ).toBeDisabled()
      await expect(
        connection.getByRole('button', { name: 'Disconnect', exact: true }),
      ).toBeVisible()
      betaStatus = 'empty'
      await page.reload()
      await expect(catalogue.getByText('No programmes available')).toBeVisible()
      betaStatus = 'available'
      await page.reload()
      await expect(
        catalogue.getByText('Available', { exact: true }),
      ).toBeVisible()
      await expect(catalogue.getByLabel('Beta policy')).toHaveCount(0)

      // A Mac that has not enrolled: its ADE record fills in serial and OS.
      await page.goto(`${origin}/devices/automated/${pending.id}`)
      const record = page.getByRole('region', { name: 'Apple beta policy' })
      await expect(record).toContainText('Serial number PENDING · macOS')
      const policy = record.getByLabel('Beta policy')
      await expect(policy.locator('option[value="offer"]')).toHaveCount(0)
      await policy.selectOption('require')
      const save = record.getByRole('button', { name: 'Save choice' })
      await record
        .getByLabel('Beta programme', { exact: true })
        .selectOption('Fixture Pilot')
      await expect(save).toBeDisabled()
      await record.getByLabel('Minimum macOS version').fill('28.0')
      await expect(save).toBeDisabled()
      await record.getByLabel('Minimum build').fill('27A301a')
      await save.click()
      await expect(record.getByText(/Could not save/)).toBeVisible()
      await save.click()
      await expect(record.getByText(/Choice saved/)).toBeVisible()
      await policy.selectOption('none')
      await record.getByRole('button', { name: 'Withdraw choice' }).click()
      await expect(record.getByText('Choice withdrawn.')).toBeVisible()

      // An enrolled device may require a programme without a minimum build.
      await page.goto(
        `${origin}/src/features/fleet/ade-browser.fixture.html?entry=/beta-policy`,
      )
      await policy.selectOption('require')
      await record
        .getByLabel('Beta programme', { exact: true })
        .selectOption('Fixture Pilot')
      await expect(record.getByText(/does not install a beta/)).toBeVisible()
      await save.click()
      await expect(record.getByText(/Choice saved/)).toBeVisible()

      const minimum = {
        minimumOSVersion: '28.0',
        minimumBuildVersion: '27A301a',
      }
      expect(choices).toEqual(
        [
          [csrf, 'PENDING', 'require', minimum],
          [csrf, 'PENDING', 'require', minimum],
          [csrf, 'PENDING', 'none', {}],
          ['synthetic-browser-csrf', 'SYNTHETICBETA02', 'require', {}],
        ].map(([token, serialNumber, policyMode, extra]) => ({
          csrf: token,
          body: {
            serialNumber,
            operatingSystem: 'macOS',
            policyMode,
            programme: policyMode === 'none' ? '' : 'Fixture Pilot',
            ...extra,
          },
        })),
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
