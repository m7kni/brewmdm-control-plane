import { readFileSync } from 'node:fs'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const fixture = (name) =>
  JSON.parse(readFileSync(new URL(`./${name}.fixture.json`, import.meta.url)))
const body = fixture('device')
const { enrolmentId, verdict } = body.device
const observation = verdict.rules.find(
  (rule) => rule.ruleId === 'storage-encryption',
).evidence[0]
const fleetPath = '/api/v1/posture/devices'
const devicePath = `${fleetPath}/${enrolmentId}`
const csrf = 'fixture-csrf'

// Exercise the real sections and requests, with only the network replaced.
async function withPostureFixture(handleAPI, check) {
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
    const page = await browser.newPage({ timezoneId: 'America/New_York' })
    await page.addInitScript((value) => {
      document.cookie = `__Host-brewmdm-csrf=${value}; Path=/; Secure`
    }, csrf)
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      return handleAPI(route, url.pathname)
    })
    await page.goto(
      `${origin}/src/features/mdm-posture/device-posture.fixture.html`,
    )
    const section = page.getByRole('region', { name: 'Device posture detail' })
    await check(page, section)
  } finally {
    try {
      await browser?.close()
    } finally {
      await server.close()
    }
  }
}

test(
  'Device posture shows only current Command Line Tools evidence',
  { timeout: 60_000 },
  async () => {
    const device = {
      ...body.device,
      deviceId: '44444444-4444-4444-8444-444444444444',
    }
    const collectedAt = '2026-10-30T11:55:00Z'
    const absent = { state: 'not-installed', version: null, collectedAt }
    let reply = { ...body, device, commandLineTools: absent }
    let status = 200
    await withPostureFixture(
      (route, path) => {
        if (route.request().method() !== 'GET' || path !== devicePath)
          return route.abort()
        return route.fulfill({ status, json: status === 200 ? reply : {} })
      },
      async (_page, section) => {
        const tools = section.getByRole('region', {
          name: 'Command Line Tools',
        })
        const missing = tools.getByText('Not installed', { exact: true })
        const refresh = section.getByRole('button', { name: 'Refresh' })
        await expect(
          missing,
          'Device posture did not show the reported missing Command Line Tools',
        ).toBeVisible()
        await expect(tools.locator('time')).toHaveAttribute(
          'datetime',
          collectedAt,
        )

        status = 503
        await refresh.click()
        const retry = section.getByRole('button', { name: 'Try again' })
        await expect(retry).toBeEnabled()
        await expect(tools).toHaveCount(0)

        status = 200
        reply = { ...body, device }
        await retry.click()
        await expect(
          section.getByText('The current result for macOS'),
        ).toBeVisible()
        await expect(tools).toHaveCount(0)

        reply = {
          ...body,
          device,
          commandLineTools: {
            state: 'installed',
            version: '27.0.0.1',
            collectedAt,
          },
        }
        await refresh.click()
        await expect(tools.getByText('Receipt version 27.0.0.1')).toBeVisible()
        await expect(missing).toHaveCount(0)

        reply = {
          ...body,
          device,
          commandLineTools: { ...absent, state: 'incomplete' },
        }
        await refresh.click()
        await expect(retry).toBeEnabled()
        await expect(tools).toHaveCount(0)
      },
    )
  },
)

test(
  'a failed posture refresh keeps dated evidence without presenting it as current',
  { timeout: 60_000 },
  async () => {
    let status = 200
    await withPostureFixture(
      (route, path) => {
        if (
          route.request().method() !== 'GET' ||
          !path.startsWith(`${fleetPath}/`)
        )
          return route.abort()
        return status === 200 && path === devicePath
          ? route.fulfill({ json: body })
          : route.fulfill({ status, json: {} })
      },
      async (page, section) => {
        const refresh = section.getByRole('button', { name: 'Refresh' })
        const current = section.getByText('The current result for macOS')
        const evidence = section
          .locator('#posture-result-storage-encryption')
          .getByText('MDM security query reported off')
        const evaluated = section.locator(
          `time[datetime="${new Date(verdict.evaluatedAt).toISOString()}"]`,
        )
        const grant = section.getByRole('button', { name: 'Grant exception' })
        await expect(current).toBeVisible()
        await expect(evidence).toBeVisible()
        await expect(evidence.locator('time')).toHaveAttribute(
          'datetime',
          observation.observedAt,
        )
        await expect(evidence.locator('time')).toHaveAttribute(
          'title',
          '30 Oct 2026, 10:00:00 UTC',
        )
        await expect(evidence.locator('time')).toHaveText('30 Oct 2026, 06:00')
        await expect(evaluated).toBeVisible()
        await expect(grant).toBeEnabled()

        status = 503
        await refresh.click()
        const retry = section.getByRole('button', { name: 'Try again' })
        await expect(retry).toBeEnabled()
        await expect(current).toHaveCount(0)
        await expect(
          section.getByText(/refresh failed.*last successful/u),
        ).toBeVisible()
        await expect(evidence).toBeVisible()
        await expect(evidence.locator('time')).toHaveAttribute(
          'datetime',
          observation.observedAt,
        )
        await expect(evidence.locator('time')).toHaveAttribute(
          'title',
          '30 Oct 2026, 10:00:00 UTC',
        )
        await expect(evidence.locator('time')).toHaveText('30 Oct 2026, 06:00')
        await expect(evaluated).toBeVisible()
        await expect(grant).toBeDisabled()

        status = 200
        await retry.click()
        await expect(current).toBeVisible()
        await expect(retry).toHaveCount(0)
        await expect(grant).toBeEnabled()

        status = 403
        await refresh.click()
        await expect(
          section.getByText(/session is not permitted/u),
        ).toBeVisible()
        await expect(evidence).toHaveCount(0)
        await expect(grant).toHaveCount(0)

        status = 200
        await refresh.click()
        await expect(current).toBeVisible()
        status = 503
        await page.getByRole('link', { name: 'Other fixture device' }).click()
        await expect(retry).toBeEnabled()
        await expect(evidence).toHaveCount(0)
        await expect(evaluated).toHaveCount(0)

        status = 200
        await page.getByRole('link', { name: 'First fixture device' }).click()
        await expect(current).toBeVisible()
        status = 503
        await page
          .getByRole('button', { name: 'Replace fixture session' })
          .click()
        await expect(retry).toBeEnabled()
        await expect(evidence).toHaveCount(0)
        await expect(evaluated).toHaveCount(0)
      },
    )
  },
)

test(
  'an Owner can grant a device exception and an Auditor can only read it',
  { timeout: 60_000 },
  async () => {
    const receipt = fixture('grant')
    const excepted = fixture('device-excepted')
    const writes = []
    let role = 'owner'
    await withPostureFixture(
      (route, path) => {
        const request = route.request()
        if (request.method() === 'GET' && path === devicePath)
          return route.fulfill({ json: writes.length === 0 ? body : excepted })
        if (request.method() === 'POST') {
          writes.push({
            path,
            csrf: request.headers()['x-csrf-token'],
            idempotencyKey: request.headers()['idempotency-key'],
            body: request.postDataJSON(),
          })
          if (role === 'owner' && path === `${devicePath}/exceptions`)
            return route.fulfill({ json: receipt })
          return route.fulfill({ status: 403, json: {} })
        }
        return route.abort()
      },
      async (page, section) => {
        const rule = section.getByLabel('Rule to set aside')
        const grant = section.getByRole('button', { name: 'Grant exception' })
        const revoke = section.getByRole('button', {
          name: /^Revoke .* exception$/u,
        })
        const active = section
          .getByRole('list', { name: 'Exceptions' })
          .getByRole('listitem')
          .filter({ hasText: 'FileVault on: active, expires' })
        const checkActive = async () => {
          await expect(active).toBeVisible()
          await expect(active.locator('time')).toHaveAttribute(
            'datetime',
            new Date(receipt.exception.expiresAt).toISOString(),
          )
          await expect(active.locator('time')).toHaveText('1 Dec 2026, 18:59')
          await expect(active.locator('time')).toHaveAttribute(
            'title',
            '1 Dec 2026, 23:59:59 UTC',
          )
        }
        await rule.selectOption('storage-encryption')
        await section
          .getByLabel('Expires at the end of (UTC)')
          .fill(receipt.exception.expiresAt.slice(0, 10))
        await grant.click()
        await checkActive()
        await expect(revoke).toBeEnabled()

        role = 'auditor'
        await page
          .getByRole('button', { name: 'Use Auditor fixture session' })
          .click()
        await checkActive()
        await expect(grant).toHaveCount(0)
        await expect(revoke).toHaveCount(0)
        expect(writes).toEqual([
          {
            path: `${devicePath}/exceptions`,
            csrf,
            idempotencyKey: undefined,
            body: {
              ruleId: receipt.exception.ruleId,
              expiresAt: receipt.exception.expiresAt,
            },
          },
        ])
      },
    )
  },
)

test(
  'the linked fleet posture view drops rows and writes after a read refusal',
  { timeout: 60_000 },
  async () => {
    const fleet = fixture('fleet')
    fleet.devices[0].deviceName = 'Studio Mac'
    let fleetStatus = 200
    await withPostureFixture(
      (route, path) => {
        if (route.request().method() !== 'GET') return route.abort()
        if (path === devicePath) return route.fulfill({ json: body })
        if (path !== fleetPath) return route.abort()
        if (fleetStatus === null) return route.abort()
        return fleetStatus === 200
          ? route.fulfill({ json: fleet })
          : route.fulfill({ status: fleetStatus, json: {} })
      },
      async (page, section) => {
        await section
          .locator('#posture-result-storage-encryption')
          .getByRole('link', { name: 'Open posture rule' })
          .click()
        const linkedRule = page.locator(
          '#posture-rule-macos-storage-encryption',
        )
        const refresh = page.getByRole('button', { name: 'Refresh' })
        const devices = page.getByRole('table', {
          name: 'Devices',
          exact: true,
        })
        const grant = page.getByRole('button', { name: 'Grant exception' })
        const switches = page.getByRole('button', {
          name: /^Switch (off|on)$/u,
        })
        const loadedDevice = devices.getByRole('link', {
          name: 'Studio Mac',
          exact: true,
        })
        await expect(linkedRule).toBeVisible()
        await expect(loadedDevice).toHaveCount(0)
        await expect(grant).toBeEnabled()
        await expect(switches.first()).toBeVisible()

        fleetStatus = null
        await refresh.click()
        await expect(
          page.getByRole('button', { name: 'Try again' }),
        ).toBeEnabled()
        await expect(linkedRule).toBeVisible()
        await expect(page.getByText(/session is not permitted/u)).toHaveCount(0)

        for (const status of [403, 401]) {
          fleetStatus = status
          await refresh.click()
          await expect(refresh).toBeEnabled()
          // The original destination leaves the populated table and actions
          // mounted when the refresh settles, even after HTTP refusal.
          await expect(devices).toHaveCount(0)
          await expect(grant).toHaveCount(0)
          await expect(switches).toHaveCount(0)
          await expect(linkedRule).toHaveCount(0)
          await expect(
            page.getByText(/session is not permitted/u),
          ).toBeVisible()

          fleetStatus = 200
          await refresh.click()
          await expect(linkedRule).toBeVisible()
          await expect(grant).toBeEnabled()
        }

        await page
          .getByRole('button', { name: 'Use Auditor fixture session' })
          .click()
        await expect(linkedRule).toBeVisible()
        await expect(grant).toHaveCount(0)
        await expect(switches).toHaveCount(0)
        await page
          .getByRole('link', { name: 'Open fixture device posture' })
          .click()
        await expect(loadedDevice).toBeVisible()
        await expect(loadedDevice).toHaveAttribute(
          'href',
          new RegExp(
            `^/compliance/devices/${fleet.devices[0].enrolmentId}\\?`,
            'u',
          ),
        )
        await expect(linkedRule).toHaveCount(0)
      },
    )
  },
)

test(
  'Device posture shows open remediation episode status and retry exhaustion',
  { timeout: 60_000 },
  async () => {
    const device = {
      ...body.device,
      deviceId: '44444444-4444-4444-8444-444444444444',
      remediationStatus: 'exhausted',
    }
    const episodeId = '55555555-5555-4555-8555-555555555555'
    const policyId = '66666666-6666-4666-8666-666666666666'
    const scriptId = '77777777-7777-4777-8777-777777777777'
    const reply = {
      ...body,
      device,
      remediations: [
        {
          episodeId,
          policyId,
          policyName: 'Mac firewall baseline',
          policyRevision: 2,
          scriptId,
          scriptRevision: 3,
          attempts: 1,
          retryCap: 0,
          status: 'exhausted',
          startedAt: '2026-10-30T11:00:00Z',
          lastAttemptAt: '2026-10-30T11:05:00Z',
          lastOutcome: 'exited',
          lastExitCode: 1,
        },
      ],
    }
    await withPostureFixture(
      (route, path) => {
        if (route.request().method() !== 'GET' || path !== devicePath)
          return route.abort()
        return route.fulfill({ status: 200, json: reply })
      },
      async (_page, section) => {
        const remediations = section.getByRole('region', {
          name: 'Remediation scripts',
        })
        await expect(remediations).toBeVisible()
        await expect(
          remediations.getByText('Mac firewall baseline (revision 2)'),
        ).toBeVisible()
        await expect(
          remediations.getByText('Retries exhausted', { exact: true }),
        ).toBeVisible()
        await expect(
          remediations.getByText('Attempt 1 of 1 (retry cap 0).'),
        ).toBeVisible()
        await expect(remediations.getByText(/exit code 1/u)).toBeVisible()
        await expect(
          remediations.getByText(
            /Retries are used up for this failure episode/u,
          ),
        ).toBeVisible()
      },
    )
  },
)
