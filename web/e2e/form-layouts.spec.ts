import type { Page } from '@playwright/test'
import { expect, test } from './fixtures/console-test'
import { localOrigin } from './fixtures/local-origin'
import roles from './fixtures/role-capabilities.json' with { type: 'json' }
import { consoleAnswer } from '../test/fixtures/console-walk-api.mjs'

async function installFormFixtures(page: Page) {
  const writes: string[] = []
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== localOrigin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (request.method() !== 'GET') {
      writes.push(url.pathname)
      return route.fulfill({ status: 503 })
    }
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
          capabilities: roles.owner,
          scope: 'general',
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T13:00:00Z',
        },
      })
    const response = consoleAnswer(url.pathname, url)
    if (url.pathname === '/api/v1/mdm/builder/types') {
      const catalogue = response as {
        readonly types: readonly Record<string, unknown>[]
      }
      return route.fulfill({
        json: {
          ...catalogue,
          types: catalogue.types.map((type) => ({
            ...type,
            help: 'Configure `Screen Sharing` on a **managed Mac**.',
          })),
        },
      })
    }
    return response === undefined
      ? route.fulfill({ status: 503 })
      : route.fulfill({ json: response })
  })
  return writes
}

test('New operation spaces its fields and aligns the action at the end', async ({
  page,
}) => {
  const writes = await installFormFixtures(page)
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.goto('/activity?create=1')
  const dialog = page.getByRole('dialog', { name: 'New operation' })
  await expect(
    dialog.getByRole('heading', { name: 'New operation' }),
  ).toBeVisible()
  const kind = dialog.getByLabel('Package kind', { exact: true })
  await expect(kind).toBeVisible()
  const operation = dialog.getByLabel('Operation', { exact: true })
  const parent = (input: typeof kind) =>
    input.locator(
      'xpath=ancestor::*[contains(concat(" ", normalize-space(@class), " "), " ui-field ")][1]',
    )
  const [kindBox, operationBox] = await Promise.all([
    parent(kind).boundingBox(),
    parent(operation).boundingBox(),
  ])
  expect(kindBox).not.toBeNull()
  expect(operationBox).not.toBeNull()
  expect(operationBox!.y - kindBox!.y - kindBox!.height).toBe(16)
  const create = dialog.getByRole('button', {
    name: 'Create operation',
    exact: true,
  })
  const [actionBox, footerBox] = await Promise.all([
    create.boundingBox(),
    create.locator('..').boundingBox(),
  ])
  expect(actionBox).not.toBeNull()
  expect(footerBox).not.toBeNull()
  expect(actionBox!.x + actionBox!.width).toBeCloseTo(
    footerBox!.x + footerBox!.width,
    0,
  )
  expect(writes).toEqual([])
})

test('Upload script places a missing name error on the name field', async ({
  page,
}) => {
  const writes = await installFormFixtures(page)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/library/scripts')
  await page.getByRole('button', { name: 'Upload script' }).click()
  const dialog = page.getByRole('dialog', { name: 'Upload script' })
  await dialog.getByRole('button', { name: 'Create script' }).click()
  const name = dialog.getByRole('textbox', { name: 'Name', exact: true })
  await expect(name).toHaveAccessibleDescription('Enter a script name.')
  await expect(name).toHaveAttribute('aria-invalid', 'true')
  expect(writes).toEqual([])
})

test('configuration type search presents schema help without Markdown punctuation', async ({
  page,
}) => {
  const writes = await installFormFixtures(page)
  await page.goto('/library/configuration/new')
  await page
    .getByRole('textbox', { name: 'Search types' })
    .fill('Screen Sharing')
  await expect(
    page.getByText('Configure Screen Sharing on a managed Mac.', {
      exact: true,
    }),
  ).toBeVisible()
  expect(writes).toEqual([])
})

test('healthy package details load with no category record or failed reads', async ({
  page,
}) => {
  const writes = await installFormFixtures(page)
  const identity = 'homebrew/core/tree'
  const failed: string[] = []
  page.on('response', (response) => {
    const url = new URL(response.url())
    if (url.pathname.startsWith('/api/') && response.status() >= 400) {
      failed.push(url.pathname)
    }
  })
  await page.route('**/api/v1/package-taxonomy/packages/**', (route) =>
    route.fulfill({ json: null }),
  )
  await page.goto(`/software/packages/formula~${encodeURIComponent(identity)}`)
  await expect(
    page.getByRole('table', { name: `${identity} installations` }),
  ).toBeVisible()
  await expect(
    page.getByText('No category record is available for this package.'),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Edit categories' }),
  ).toHaveCount(0)
  expect(failed).toEqual([])
  expect(writes).toEqual([])
})

for (const [reason, message] of [
  ['group-managed', 'This configuration is published through a group.'],
  ['protected-values', 'This configuration contains a protected value.'],
  [
    'unsupported-editor',
    'The builder does not support editing this configuration.',
  ],
] as const) {
  test(`blocked edit names the configuration and the ${reason} reason`, async ({
    page,
  }) => {
    const writes = await installFormFixtures(page)
    const id = '11111111-1111-4111-8111-111111111111'
    await page.route(`**/api/v1/mdm/declarations/${id}/document`, (route) =>
      route.fulfill({ status: 404, json: { error: 'not_found', reason } }),
    )
    await page.goto(`/library/configuration/declaration/${id}/edit`)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Edit com.example.screenshare.host',
    )
    await expect(page.getByRole('alert')).toContainText(message)
    await expect(
      page.getByRole('button', { name: 'Save', exact: true }),
    ).toHaveCount(0)
    expect(writes).toEqual([])
  })
}
