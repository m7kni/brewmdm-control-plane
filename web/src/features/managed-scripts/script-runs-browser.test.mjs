import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const deviceId = '22222222-2222-4222-8222-222222222222'
const scriptId = '11111111-1111-4111-8111-111111111111'
const tiedAt = '2026-12-13T10:00:00.123456Z'
const olderAt = '2026-12-13T10:00:00.123455Z'

for (const kind of ['script', 'device']) {
  test(
    `${kind} run history crosses a full page without skipping tied results`,
    { timeout: 60_000 },
    async (t) => {
      const server = await createServer({
        server: { host: '127.0.0.1', port: 0, ws: false },
      })
      t.after(() => server.close())
      await server.listen()
      const browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      t.after(() => browser.close())
      const page = await browser.newPage()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      const path =
        kind === 'script'
          ? `/api/v1/scripts/${scriptId}/runs`
          : `/api/v1/devices/${deviceId}/script-runs`
      const run = (n, receivedAt = tiedAt) => ({
        runId: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
        deviceId,
        deviceName: `Result ${n}`,
        scriptId,
        scriptName: `Result ${n}`,
        scriptRevision: 1,
        trigger: 'assignment',
        runAs: 'root',
        startedAt: '2026-12-13T09:59:59Z',
        endedAt: '2026-12-13T09:59:59.500Z',
        durationMilliseconds: 500,
        outcome: 'exited',
        exitCode: 1,
        failed: true,
        mayStillBeRunning: false,
        stdout: { text: 'fixture output [REDACTED]', truncated: false },
        stderr: null,
        receivedAt,
      })
      // The newest bounded response is full, but the exact next row ties with its boundary.
      const first = Array.from({ length: 100 }, (_, i) => run(i + 1))
      const boundary = first.at(-1)
      // Nobody signed in before the last request expired. It never ran.
      const expired = {
        ...run(103),
        runAs: 'signed-in-user',
        outcome: 'not-started',
        exitCode: null,
        failed: false,
        stdout: null,
      }
      const waiting = {
        deviceId: '33333333-3333-4333-8333-333333333333',
        deviceName: 'Waiting result',
        scriptId: '44444444-4444-4444-8444-444444444444',
        scriptName: 'Waiting result',
        scriptRevision: 4,
        trigger: 'run-now',
        reportedAt: tiedAt,
      }
      // One ended when its Mac stopped. The other is from before root scripts.
      const later = [
        {
          ...run(101),
          trigger: 'package',
          outcome: 'interrupted',
          exitCode: null,
        },
        { ...run(102, olderAt), runAs: null },
        expired,
      ]
      let olderAttempts = 0
      await page.route(`${origin}${path}*`, async (route) => {
        const request = route.request()
        const { searchParams } = new URL(request.url())
        if (request.method() !== 'GET') {
          return route.fulfill({ status: 405 })
        }
        if (!searchParams.has('before')) {
          return route.fulfill({
            json: {
              items: searchParams.get('failed') === 'true' ? [run(1)] : first,
              closedRequests:
                searchParams.get('failed') === 'true'
                  ? []
                  : [
                      {
                        id: '55555555-5555-4555-8555-555555555555',
                        deviceId,
                        deviceName: 'Closed request',
                        scriptId,
                        scriptName: 'Closed request',
                        scriptRevision: 3,
                        closedReason: 'requester-ended',
                        closedAt: tiedAt,
                      },
                    ],
              waitingForUser:
                searchParams.get('failed') === 'true' ? [] : [waiting],
            },
          })
        }
        if (
          searchParams.get('before') !== boundary.receivedAt ||
          searchParams.get('beforeRunId') !== boundary.runId ||
          searchParams.get('beforeDeviceId') !== boundary.deviceId ||
          searchParams.get('limit') !== '100' ||
          searchParams.get('failed') !== 'false'
        ) {
          return route.fulfill({ status: 400 })
        }
        olderAttempts++
        if (olderAttempts === 1) return route.fulfill({ status: 503 })
        return route.fulfill({ json: { items: later, waitingForUser: [] } })
      })

      await page.goto(
        `${origin}/test/fixtures/script-runs.fixture.html?kind=${kind}`,
      )
      const table = page.getByRole('table', {
        name: kind === 'script' ? 'Script runs' : 'Managed scripts',
      })
      await expect(
        table.getByRole('link', { name: 'Result 100', exact: true }),
      ).toBeVisible()
      await expect(
        table.getByRole('button', { name: 'View output' }),
      ).toHaveCount(100)
      // A script on a Mac with nobody signed in waits. It is not among the runs.
      const waits = page.getByRole('table', {
        name: 'Waiting for someone to sign in',
      })
      const closed = page.getByRole('table', {
        name: 'Withdrawn Run now requests',
      })
      await expect(closed.getByRole('link')).toHaveText(['Closed request'])
      await expect(closed.getByRole('row').nth(1)).toContainText(
        'permission to run',
      )
      await expect(waits.getByRole('link')).toHaveText(['Waiting result'])
      await expect(waits.getByRole('row').nth(1)).toContainText('Run now')
      await expect(
        waits.getByRole('cell', {
          name: 'Waiting for someone to sign in',
          exact: true,
        }),
      ).toBeVisible()
      await page
        .getByRole('button', { name: 'Older runs' })
        .click({ timeout: 5_000 })
      await page.getByRole('button', { name: 'Try again' }).click()
      await expect(table.getByRole('link')).toHaveText([
        'Result 101',
        'Result 102',
        'Result 103',
      ])
      await expect(waits).toHaveCount(0)
      await expect(closed).toHaveCount(0)
      const unstarted = table.getByRole('row').nth(3)
      await expect(unstarted).toContainText('Signed-in user')
      await expect(unstarted).toContainText('Not started')
      await unstarted.getByRole('button', { name: 'View output' }).click()
      const expiredRun = page.getByRole('dialog', { name: 'Result 103 (r1)' })
      await expect(
        expiredRun.getByText(/waits until someone signs in, so this is not/u),
      ).toBeVisible()
      await expect(expiredRun.getByText(/is not proof/u)).toHaveCount(0)
      await expiredRun
        .getByRole('button', { name: 'Close', exact: true })
        .click()
      await expect(table.getByRole('row').nth(1)).toContainText('Interrupted')
      await expect(table.getByRole('row').nth(1)).toContainText('Package')
      await expect(
        table.getByRole('cell', { name: 'Root', exact: true }),
      ).toHaveCount(1)
      await expect(
        table.getByRole('cell', { name: 'Not recorded', exact: true }),
      ).toHaveCount(1)
      assert.equal(olderAttempts, 2)
      await expect(
        page.getByRole('button', { name: 'Older runs' }),
      ).toHaveCount(0)

      await table.getByRole('button', { name: 'View output' }).first().click()
      const dialog = page.getByRole('dialog', { name: 'Result 101 (r1)' })
      await expect(dialog.getByText('fixture output [REDACTED]')).toBeVisible()
      await expect(
        dialog.getByText(
          'The Mac stopped during the script. It may have finished.',
        ),
      ).toBeVisible()
      await expect(dialog.getByText('Root', { exact: true })).toBeVisible()
      await expect(
        dialog.getByText(later[0].runId, { exact: true }),
      ).toBeVisible()
      await expect(
        dialog.locator(`time[datetime="${new Date(tiedAt).toISOString()}"]`),
      ).toBeVisible()
      await dialog.getByRole('button', { name: 'Close', exact: true }).click()
      await page.getByRole('button', { name: 'Newer runs' }).click()
      await expect(
        table.getByRole('link', { name: 'Result 100', exact: true }),
      ).toBeVisible()
      await expect(waits).toBeVisible()
      await page.getByRole('button', { name: 'Older runs' }).click()
      await expect(table.getByRole('link')).toHaveText([
        'Result 101',
        'Result 102',
        'Result 103',
      ])
      await page.getByRole('checkbox', { name: 'Failures only' }).check()
      await expect(table.getByRole('link')).toHaveText(['Result 1'])
      await expect(waits).toHaveCount(0)
      await expect(closed).toHaveCount(0)
      await expect(
        page.getByRole('button', { name: 'Newer runs' }),
      ).toHaveCount(0)
    },
  )
}
