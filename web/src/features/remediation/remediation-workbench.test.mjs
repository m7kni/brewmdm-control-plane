import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const groupId = '11111111-1111-4111-8111-111111111111'
const changedAt = '2026-12-01T10:00:00Z'
const settings = {
  globalEnabled: true,
  minimumSeverity: 'high',
  minimumConfidence: 0.8,
  minimumDwellSeconds: 3600,
  maximumEvidenceAgeSeconds: 86400,
  remediateKnownExploited: false,
  manualHalted: false,
  failureHalted: false,
  revision: 3,
  items: [
    {
      ring: 'canary',
      enabled: true,
      waveLimit: 7,
      rateWindowSeconds: 43200,
      changedAt,
      revision: 1,
    },
  ],
  promotedRings: ['early'],
  excludedPackages: ['fixture-formula'],
  excludedGroupIds: [groupId],
}
const group = {
  ownership: null,
  id: groupId,
  name: 'Design pilot',
  description: null,
  kind: 'static',
  currentRevision: 1,
  memberCount: 1,
  endpointCount: 1,
  createdAt: changedAt,
  updatedAt: changedAt,
}
const fixture = '/src/features/remediation/remediation-workbench.fixture.html'
const settingsPath = '/api/v1/remediation'
let server, browser, origin

test.before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
    timeout: 15_000,
  })
})
test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

async function withPage(responses, groupResponse, check, release = () => {}) {
  const page = await browser.newPage({ serviceWorkers: 'block' })
  const writes = []
  try {
    await page.addInitScript(() => {
      document.cookie =
        '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure; SameSite=Strict'
    })
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (request.method() !== 'GET') {
        writes.push(`${request.method()} ${url.pathname}`)
        return route.abort()
      }
      if (url.pathname === settingsPath) {
        const [status, json] = (await responses.shift()) ?? [503, {}]
        return route.fulfill({ status, json })
      }
      if (url.pathname === '/api/v1/device-groups') {
        const [status, json] = await groupResponse
        return route.fulfill({ status, json })
      }
      if (url.pathname === '/api/v1/inventory/homebrew/package-rollups') {
        return route.fulfill({ json: { items: [], truncated: false } })
      }
      if (!url.pathname.startsWith('/api/')) return route.continue()
      return route.abort()
    })
    await page.goto(`${origin}${fixture}`)
    await check(page)
    assert.deepEqual(writes, [], 'Opening and cancelling must not write')
  } finally {
    release()
    await page.close()
  }
}

test(
  'remediation settings recover from a failed load into searchable rollout and exclusion rows',
  { timeout: 30_000 },
  async () => {
    const first = Promise.withResolvers()
    const retried = Promise.withResolvers()
    const groups = Promise.withResolvers()
    const rings = (page) =>
      page.getByRole('table', { name: 'Bounded rollout rings' })
    const exclusions = (page) =>
      page.getByRole('table', { name: 'Automatic-remediation exclusions' })
    await withPage(
      [first.promise, retried.promise],
      groups.promise,
      async (page) => {
        const entryURL = page.url()
        try {
          await expect(
            page.getByRole('status', {
              name: 'Loading remediation settings',
            }),
          ).toHaveAttribute('aria-busy', 'true')
        } finally {
          first.resolve([503, {}])
        }
        await expect(
          page.getByRole('heading', {
            name: 'Remediation settings could not be loaded',
          }),
        ).toBeVisible()
        await expect(rings(page)).toHaveCount(0)
        await page.getByRole('button', { name: 'Retry' }).click()
        try {
          await expect(
            page.getByRole('status', {
              name: 'Loading remediation settings',
            }),
          ).toHaveAttribute('aria-busy', 'true')
          await expect(
            page.getByRole('heading', {
              name: 'Remediation settings could not be loaded',
            }),
          ).toHaveCount(0)
        } finally {
          retried.resolve([200, settings])
        }
        await expect(
          page.getByRole('heading', { name: 'Bounded rollout rings' }),
        ).toBeVisible()
        assert.equal(
          await rings(page).count(),
          1,
          'Loaded rollout rings must be presented as one table',
        )

        const canary = rings(page)
          .getByRole('row')
          .filter({
            has: page.getByRole('cell', { name: 'canary', exact: true }),
          })
        await expect(canary).toContainText('Up to 7 upgrades per 12 hours')
        const promotion = rings(page).getByRole('checkbox', {
          name: 'Explicitly promote to early',
        })
        await expect(promotion).toBeChecked()
        await promotion.click()
        await page
          .getByRole('dialog', { name: 'Remove promotion from early?' })
          .getByRole('button', { name: 'Cancel' })
          .click()
        await expect(promotion).toBeChecked()
        await expect(rings(page).getByRole('row').nth(1)).toContainText(
          'canary',
        )
        await rings(page)
          .getByRole('button', { name: 'Ring', exact: true })
          .click()
        await expect(rings(page).getByRole('row').nth(1)).toContainText('broad')
        const search = page.getByRole('searchbox', { name: 'Search rings' })
        await search.fill('CANARY')
        await expect(rings(page).getByRole('row')).toHaveCount(2)
        const edit = canary.getByRole('button', {
          name: 'Edit rate limit',
          exact: true,
        })
        await edit.click()
        const rate = page.getByRole('dialog', {
          name: 'Edit canary rate limit',
        })
        await expect(
          rate.getByRole('spinbutton', {
            name: 'Maximum upgrades per window',
          }),
        ).toHaveValue('7')
        await rate
          .getByRole('button', { name: 'Close Edit canary rate limit' })
          .click()
        await expect(edit).toBeFocused()
        await expect(search).toHaveValue('CANARY')

        const toggle = canary.getByRole('checkbox', {
          name: 'Explicitly enable this ring',
        })
        await toggle.click()
        const confirm = page.getByRole('dialog', {
          name: 'Disable canary ring?',
        })
        await expect(confirm).toContainText(
          'every device that is or becomes eligible for the canary ring',
        )
        await confirm.getByRole('button', { name: 'Cancel' }).click()
        await expect(toggle).toBeChecked()

        await expect(
          exclusions(page).getByText(groupId, { exact: false }),
        ).toBeVisible()
        groups.resolve([200, { items: [group], nextCursor: null }])
        const displayName = exclusions(page).getByText(group.name, {
          exact: true,
        })
        await expect(displayName).toBeVisible()
        await page
          .getByRole('searchbox', { name: 'Search exclusions' })
          .fill(groupId)
        await expect(
          exclusions(page).getByText('fixture-formula', { exact: false }),
        ).toBeHidden()
        await displayName.click()
        await expect(
          exclusions(page).getByRole('button', { name: 'Copy group ID' }),
        ).toBeVisible()
        await page.getByLabel('Exclusion type').selectOption('package')
        await expect(exclusions(page)).toContainText(
          'No exclusions match these filters.',
        )

        const add = page.getByRole('button', { name: 'Add exclusions' })
        await add.click()
        const picker = page.getByRole('dialog', { name: 'Add exclusions' })
        await expect(
          picker.getByRole('button', { name: 'Exclude selected packages' }),
        ).toBeDisabled()
        await expect(
          picker.getByRole('button', { name: 'Exclude selected groups' }),
        ).toBeDisabled()
        await picker
          .getByRole('button', { name: 'Close Add exclusions' })
          .click()
        await expect(add).toBeFocused()
        await expect(page.getByLabel('Exclusion type')).toHaveValue('package')
        await expect(
          page.getByRole('searchbox', { name: 'Search exclusions' }),
        ).toHaveValue(groupId)
        await page
          .getByRole('button', { name: 'Global safety controls' })
          .click()
        await expect(
          page.getByRole('heading', { name: 'Global safety controls' }),
        ).toBeFocused()
        assert.equal(page.url(), entryURL, 'List actions keep the page URL')
      },
      () => {
        first.resolve([503, {}])
        groups.resolve([503, {}])
      },
    )
  },
)

test(
  'remediation distinguishes no exclusions from failed option lookup',
  { timeout: 30_000 },
  async () => {
    await withPage(
      [
        [
          200,
          {
            ...settings,
            excludedPackages: [],
            excludedGroupIds: [],
            items: [],
          },
        ],
      ],
      [503, {}],
      async (page) => {
        await expect(
          page.getByRole('heading', {
            name: 'Automatic-remediation exclusions',
          }),
        ).toBeVisible()
        const exclusions = page.getByRole('table', {
          name: 'Automatic-remediation exclusions',
        })
        assert.equal(
          await exclusions.count(),
          1,
          'An empty exclusion list must still show its table',
        )
        await expect(exclusions).toContainText(
          'No packages or groups are excluded.',
        )
        await expect(
          page
            .getByRole('table', { name: 'Bounded rollout rings' })
            .getByRole('row')
            .nth(1),
        ).toContainText('No saved limit')
        await expect(page.getByRole('alert')).toContainText(
          'Remediation exclusion options could not be loaded.',
        )
        await page.getByRole('button', { name: 'Add exclusions' }).click()
        await expect(
          page.getByRole('dialog', { name: 'Add exclusions' }),
        ).toContainText('Paste group IDs')
      },
    )
  },
)
