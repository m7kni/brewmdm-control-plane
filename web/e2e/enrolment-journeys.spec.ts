import type { Page } from '@playwright/test'
import { expect, test } from './fixtures/console-test'
import { localOrigin } from './fixtures/local-origin'
import roles from './fixtures/role-capabilities.json' with { type: 'json' }
import { consoleAnswer } from '../test/fixtures/console-walk-api.mjs'

const at = '2026-10-15T10:00:00Z'
const expiry = '2026-10-15T10:10:00Z'
const id = '11111111-1111-4111-8111-111111111111'

async function installEnrolmentFixture(
  page: Page,
  { retirementAvailable = true } = {},
) {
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
          userId: id,
          displayName: 'Fixture operator',
          role: 'owner',
          ownerAuthority: true,
          capabilities: roles.owner,
          scope: 'general',
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T13:00:00Z',
        },
      })
    if (url.pathname === '/api/v1/mdm/onboarding/status')
      return route.fulfill({
        json: { readAt: at, pending: false, certificate: null },
      })
    if (url.pathname === '/api/v1/mdm/enrolment-profiles')
      return route.fulfill({
        json: {
          schemaVersion: 1,
          profiles: [
            {
              issuanceId: id,
              issuedAt: at,
              expiresAt: expiry,
              state: 'unused',
              issuedByOwnerUserId: id,
              issuedByOwnerName: 'Fixture operator',
              credential: null,
            },
          ],
        },
      })
    if (url.pathname === '/api/v1/mdm/inactive-retirement/settings')
      return retirementAvailable
        ? route.fulfill({
            json: {
              schemaVersion: 1,
              minimumDays: 1,
              maximumDays: 365,
              settings: {
                thresholdDays: 0,
                excludedGroupIds: [],
                revision: 0,
                updatedAt: null,
                updatedByOwnerUserId: null,
              },
            },
          })
        : route.fulfill({ status: 404 })
    const response = consoleAnswer(url.pathname, url)
    return response === undefined
      ? route.fulfill({ status: 503 })
      : route.fulfill({ json: response })
  })
  return writes
}

test('mobile enrolment preserves the selected method across Apple setup and issued profiles', async ({
  page,
}) => {
  const writes = await installEnrolmentFixture(page)
  await page.setViewportSize({ width: 390, height: 844 })
  await page.emulateMedia({ colorScheme: 'dark' })
  const add = '/devices/enrolment?platform=ios&method=profile'
  const content = page.locator('#console-content')
  await page.goto(add)
  await expect(
    content.getByRole('heading', {
      name: 'Enrol an iPhone or iPad with a manual MDM profile',
    }),
  ).toBeVisible()
  await content
    .getByRole('link', { name: 'Check the Apple push certificate' })
    .click()
  const back = page.getByRole('link', {
    name: 'Back to iPhone or iPad · Manual MDM profile',
  })
  await expect(back).toHaveAttribute('href', add)
  await back.click()
  await expect(page).toHaveURL(add)
  const method = content.getByRole('group', { name: 'Method' })
  await expect(
    method.getByRole('link', { name: 'Manual MDM profile' }),
  ).toHaveAttribute('aria-current', 'true')
  await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark')

  await content
    .getByRole('link', { name: 'Issued profiles', exact: true })
    .click()
  await expect(page).toHaveURL('/devices/enrolment/mdm?work=issued')
  const issued = page.getByRole('dialog', { name: 'Issued profiles' })
  await expect(
    issued.getByRole('table', { name: 'Issued enrolment profiles' }),
  ).toContainText('Not used yet')
  await expect(
    issued.locator(`time[datetime="${new Date(expiry).toISOString()}"]`),
  ).toBeVisible()
  await expect(issued.getByRole('link', { name: /device/ })).toHaveCount(0)
  await issued.getByRole('button', { name: 'Close Issued profiles' }).click()
  await page
    .getByRole('link', { name: 'Back to Add a device', exact: true })
    .click()
  await expect(page).toHaveURL(add)

  const platform = content.getByRole('group', { name: 'Platform' })
  await platform.getByRole('link', { name: 'Apple TV', exact: true }).click()
  await expect(
    content.getByRole('heading', {
      name: 'Enrol an Apple TV with a manual MDM profile',
    }),
  ).toBeVisible()
  await platform
    .getByRole('link', { name: 'Apple Vision', exact: true })
    .click()
  await expect(
    content.getByRole('heading', {
      name: 'Enrol an Apple Vision with a manual MDM profile',
    }),
  ).toBeVisible()
  expect(writes).toEqual([])
})

test('Mac requests and Linux check-in are reachable from Add a device', async ({
  page,
}) => {
  const writes = await installEnrolmentFixture(page)
  const content = page.locator('#console-content')
  await page.goto('/devices/enrolment')
  await content.getByRole('link', { name: 'Agent enrolment requests' }).click()
  await expect(page).toHaveURL(
    '/devices/enrolment?platform=mac&method=agent#enrolment-requests',
  )
  await expect(
    content.getByRole('heading', { name: 'Enrol a Mac with the agent' }),
  ).toBeVisible()
  await expect(
    content.getByRole('link', { name: 'All devices', exact: true }),
  ).toHaveAttribute('href', '/devices?platform=macos')
  await content
    .getByRole('group', { name: 'Platform' })
    .getByRole('link', { name: 'Linux' })
    .click()
  await expect(
    content.getByRole('heading', { name: 'Enrol a Linux machine' }),
  ).toBeVisible()
  await expect(
    content.getByRole('heading', { name: '3. Check the machine' }),
  ).toBeVisible()
  await expect(
    content.getByRole('link', { name: 'All devices', exact: true }),
  ).toHaveAttribute('href', '/devices?platform=linux')
  expect(writes).toEqual([])
})

test('closing a retained retirement draft does not ask to discard it or block unrelated work', async ({
  page,
}) => {
  const writes = await installEnrolmentFixture(page)
  await page.goto('/devices/enrolment/mdm?work=retire')
  const drawer = page.getByRole('dialog', {
    name: 'Retire inactive enrolments',
  })
  const days = drawer.getByRole('textbox', {
    name: /Inactive for at least N days/,
  })
  await expect(days).toHaveValue('0')
  await days.fill('45')
  await drawer
    .getByRole('button', { name: 'Close Retire inactive enrolments' })
    .click()
  await expect(drawer).toBeHidden()
  await page
    .getByRole('button', { name: 'Issued profiles', exact: true })
    .click()
  const profiles = page.getByRole('dialog', { name: 'Issued profiles' })
  await expect(profiles).toBeVisible()
  await profiles.getByRole('button', { name: 'Close Issued profiles' }).click()
  await page
    .getByRole('button', { name: 'Retire inactive enrolments', exact: true })
    .click()
  await expect(days).toHaveValue('45')
  expect(writes).toEqual([])
})

test('MDM-only enrolments stays usable when inactive retirement is unavailable', async ({
  page,
}) => {
  const writes = await installEnrolmentFixture(page, {
    retirementAvailable: false,
  })
  const unavailable = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname ===
        '/api/v1/mdm/inactive-retirement/settings' && response.status() === 404,
  )
  await page.goto('/devices/enrolment/mdm')
  await unavailable
  await expect(
    page.getByRole('button', { name: 'Retire inactive enrolments' }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('table', { name: 'MDM-only device enrolments' }),
    'The enrolment inventory remains visible after the retirement settings 404',
  ).toBeVisible()
  expect(writes).toEqual([])
})
