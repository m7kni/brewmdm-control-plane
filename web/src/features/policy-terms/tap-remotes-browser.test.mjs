import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const { getPolicy } = ownerFixture.ownerResponses
const refusal = 'This remote is too long.'
const remote = 'https://git.example.com/owner/homebrew-tools'

test(
  'Policy terms shows a tap remote, keeps it through other edits and clears it',
  { timeout: 60_000 },
  async () => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    const sent = []
    let status = 200
    const policy = {
      ...getPolicy.policy,
      allowedTaps: ['homebrew/core', 'owner/tools'],
      tapTrustTerms: [{ identity: 'owner/tools', remote }],
    }
    let browser
    try {
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (url.pathname === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              ...ownerFixture.authResponses.getSession,
              idleExpiresAt: '2099-01-01T12:00:00Z',
              absoluteExpiresAt: '2099-01-01T13:00:00Z',
            },
          })
        if (url.pathname === '/api/v1/policy')
          return route.fulfill({ json: { policy } })
        if (url.pathname === '/api/v1/policy/terms/activate') {
          sent.push(request.postDataJSON())
          if (status === 200) policy.revision += 1
          return route.fulfill({
            status,
            json:
              status === 200
                ? {}
                : {
                    error: 'invalid-request',
                    cause: refusal,
                    parameter: 'tapTrustTerms.0.remote',
                  },
          })
        }
        if (url.pathname === '/api/v1/policy/version-ceilings')
          return route.fulfill({
            json: {
              revision: policy.revision,
              ceilings: [],
              items: [],
              truncated: false,
            },
          })
        return route.fulfill({ json: { items: [] } })
      })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      const check = expect.configure({ timeout: 10_000 })
      await page.goto(`${origin}/software/policy-terms`)
      const table = page.getByRole('table', {
        name: 'Policy terms',
        exact: true,
      })
      await check(
        table.getByRole('row', { name: /owner\/tools/u }),
      ).toContainText(remote)
      const edit = page.getByRole('button', { name: 'Edit terms', exact: true })
      const dialog = page.getByRole('dialog', { name: 'Edit policy terms' })
      const field = dialog.getByLabel('Remote for owner/tools')
      const submit = dialog.getByRole('button', {
        name: 'Sign and activate terms',
      })
      const confirm = page.getByRole('button', {
        name: 'Sign and activate changes',
      })

      await edit.click()
      await check(field).toHaveValue(remote)
      await dialog.getByLabel('Forbidden SPDX licences').fill('Apache-2.0')
      await submit.click()
      await confirm.click()
      await check.poll(() => sent.length).toBe(1)
      check(sent[0].tapTrustTerms).toEqual([
        { identity: 'owner/tools', remote },
      ])
      await check(
        page.getByRole('status').filter({
          hasText: `Fleet baseline revision ${policy.revision}.`,
        }),
      ).toBeVisible()

      await edit.click()
      await field.fill('http://git.example.com/owner/tools')
      await check(
        dialog.getByText('Start the address with https://.'),
      ).toBeVisible()
      await submit.click()
      await check(dialog.getByRole('alert')).toContainText(
        'Correct or remove the refused tap remotes',
      )
      check(sent).toHaveLength(1)

      status = 400
      await field.fill('https://git.example.com/owner/other')
      await submit.click()
      await check(
        page.getByText('is not repointed', { exact: false }).last(),
      ).toBeVisible()
      await confirm.click()
      await check(
        dialog.locator('.ui-field__error', { hasText: refusal }),
      ).toBeVisible()
      await check(field).toHaveAttribute('aria-invalid', 'true')

      status = 200
      await dialog
        .getByRole('button', { name: 'Remove remote for owner/tools' })
        .click()
      await check(field).toHaveValue('')
      await submit.click()
      await confirm.click()
      await check.poll(() => sent.length).toBe(3)
      check(sent[2].tapTrustTerms).toEqual([])
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
