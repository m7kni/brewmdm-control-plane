import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

test(
  'both catalogues keep refused Git edits and submit only portable assignment policy',
  { timeout: 60000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const origin = 'http://127.0.0.1:' + server.httpServer.address().port
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    for (const kind of ['package', 'app-store']) {
      const page = await browser.newPage()
      page.on('pageerror', (e) => assert.fail(e.message))
      await page.addInitScript(() =>
        Object.defineProperty(document, 'cookie', {
          get: () => '__Host-brewmdm-csrf=synthetic',
        }),
      )
      const pkg = kind === 'package'
      const field = pkg ? 'mode' : 'installMode'
      const next = pkg ? 'update-only' : 'optional'
      const spec = {
        groupKey: 'office',
        [field]: 'required',
        ...(pkg
          ? {
              installerIdentifier: 'com.example.editor',
              versionPolicy: 'follow-approved',
              deadlineDays: 7,
            }
          : { adamId: '1234', pricingParam: 'STDQ', removeOnUnenrol: true }),
      }
      const draft = {
        repository: 'example/config',
        ref: 'main',
        environment: 'prod',
        shared: pkg,
        commit: 'c'.repeat(40),
        revision: 'f'.repeat(64),
        spec,
      }
      const requests = []
      const pull = 'https://github.com/example/config/pull/17'
      let saved = false
      await page.route('**/*', (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (url.pathname === '/api/v1/settings/git-proposal-token')
          return route.fulfill({ json: { saved, revision: 1 } })
        if (
          url.pathname !==
          '/api/v1/fleet-config/git-' +
            kind +
            '-assignments/11111111-1111-4111-8111-111111111111/proposal'
        )
          return route.abort()
        if (request.method() === 'GET') return route.fulfill({ json: draft })
        requests.push(request.postDataJSON())
        return requests.length === 1
          ? route.fulfill({
              status: 409,
              json: { cause: 'The Git branch has changed.' },
            })
          : route.fulfill({ status: 201, json: { url: pull } })
      })
      await page.goto(
        origin + '/test/fixtures/git-assignments.fixture.html?' + kind,
      )
      await expect(page.getByText(/This assignment is read-only/)).toBeVisible()
      saved = true
      await page.reload()
      await page.getByRole('button', { name: 'Propose a change' }).click()
      const form = page.locator('form').filter({ hasText: 'Open pull request' })
      const layer = form.getByLabel('Where should this change apply?')
      if (pkg) await layer.selectOption('base')
      else {
        await expect(layer).toHaveCount(0)
        await expect(form).toContainText(
          'environments/prod/app-store-assignments.json',
        )
      }
      const mode = form.getByLabel('Install mode', { exact: true })
      await mode.selectOption(next)
      if (pkg) {
        await form.getByLabel('Version policy').selectOption('fixed')
        await form.getByLabel('Approved package SHA-256').fill('a'.repeat(64))
        await form.getByLabel('Version policy').selectOption('follow-approved')
        await form.getByLabel('Release delay (days)').fill('3')
        await form.getByLabel('Minimum macOS version').fill('15.0')
      } else {
        await form.getByLabel('Remove the app when unassigned').check()
      }
      const submit = form.getByRole('button', { name: 'Open pull request' })
      await submit.click()
      await expect(form.getByRole('alert')).toContainText(
        'The Git branch has changed.',
      )
      await expect(mode).toHaveValue(next)
      await submit.click()
      await expect(
        page.getByRole('link', { name: 'View pull request on GitHub' }),
      ).toHaveAttribute('href', pull)
      await expect(
        page.getByText(/assignment here stays unchanged/),
      ).toBeVisible()
      const expected = {
        revision: draft.revision,
        target: pkg ? 'base' : 'prod',
        spec: {
          ...spec,
          [field]: next,
          ...(pkg
            ? { releaseDelayDays: 3, minimumOsVersion: '15.0' }
            : { removeOnUnassign: true }),
        },
      }
      assert.deepEqual(requests, [expected, expected])
      await page.close()
    }
  },
)
