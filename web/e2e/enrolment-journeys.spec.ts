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
  {
    appleMDMDisabled = false,
    retirementAvailable = true,
    role = 'owner',
  }: {
    appleMDMDisabled?: boolean
    retirementAvailable?: boolean
    role?: 'owner' | 'custom'
  } = {},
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
          ...(appleMDMDisabled ? { appleMDMDisabled: true } : {}),
          role,
          ownerAuthority: role === 'owner',
          capabilities:
            role === 'owner' ? roles.owner : ['fleet.read', 'device.approve'],
          scope: 'general',
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T13:00:00Z',
        },
      })
    if (url.pathname === '/api/v1/mdm/onboarding/status')
      return route.fulfill({
        json: { readAt: at, pending: false, certificate: null },
      })
    if (url.pathname === '/api/v1/mdm/ade/token-status')
      return route.fulfill({ json: { asOf: at, token: null } })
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

test('Add a device recommends one path and names missing setup first', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  const writes = await installEnrolmentFixture(page)
  await page.goto('/devices/enrolment')
  const content = page.locator('#console-content')
  const situations = content.getByRole('group', {
    name: 'What are you adding?',
  })
  await expect(situations).toBeInViewport()
  await situations
    .getByRole('link', { name: 'Bought through Apple or a reseller' })
    .click()
  await content
    .getByRole('group', { name: 'Platform' })
    .getByRole('link', { name: 'Mac', exact: true })
    .click()
  const automated = content.getByRole('region', {
    name: 'Automated enrolment for Macs',
  })
  await expect(automated.getByRole('status')).toHaveText([
    'The Apple push certificate is missing. Check the Apple push certificate.',
    /The Apple Business server token is missing/,
  ])
  await expect(
    automated.getByText('Assign the device to this server in Apple Business.'),
  ).toBeVisible()
  await expect(
    content.getByRole('heading', { name: /manual MDM profile/ }),
  ).toHaveCount(0)

  await situations.getByRole('link', { name: 'Already in use' }).click()
  await content
    .getByRole('group', { name: 'Platform' })
    .getByRole('link', { name: 'Mac', exact: true })
    .click()
  await expect(
    content.getByText('Agent, MDM or both.', { exact: true }),
  ).toBeVisible()
  await expect(automated).toHaveCount(0)
  await expect(
    content.getByRole('link', { name: 'Open the Mac enrolment page' }),
  ).toHaveAttribute('href', '/enrol')
  expect(writes).toEqual([])
})

test('Add a device names the reduced-role prerequisite before manual steps', async ({
  page,
}) => {
  const writes = await installEnrolmentFixture(page, { role: 'custom' })
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.goto('/devices/enrolment')
  const content = page.locator('#console-content')
  await content.getByRole('link', { name: 'No Apple Business account' }).click()
  await content
    .getByRole('link', { name: 'iPhone or iPad', exact: true })
    .click()
  const manual = content.getByRole('region', {
    name: 'Enrol an iPhone or iPad with a manual MDM profile',
  })
  await expect(manual.getByText('MDM only.', { exact: true })).toBeInViewport()
  await expect(manual.getByRole('status')).toHaveText([
    'An active Apple push certificate is required.',
    'Your current role does not include permission to issue enrolment profiles.',
  ])
  await expect(manual.getByRole('button', { name: /Download/ })).toHaveCount(0)
  expect(writes).toEqual([])
})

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
  const situation = content.getByRole('group', { name: 'What are you adding?' })
  await expect(
    situation.getByRole('link', { name: 'No Apple Business account' }),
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
    .getByRole('group', { name: 'What are you adding?' })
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

test('copied enrolment setup keeps only the explicitly selected platform and method', async ({
  isolatedPage: fresh,
  page,
}) => {
  const writes = await installEnrolmentFixture(page)
  const freshWrites = await installEnrolmentFixture(fresh)
  const selected = '/devices/enrolment?platform=ios&method=profile'
  const setup = '/settings/mdm-onboarding'
  const contextualSetup = `${setup}?fromPlatform=ios&fromMethod=profile`
  const setupLink = page.locator('#console-content').getByRole('link', {
    name: 'Check the Apple push certificate',
  })

  await page.goto(`${selected}&unrelated=fixture`)
  await expect(setupLink).toHaveAttribute('href', contextualSetup)
  await fresh.goto((await setupLink.getAttribute('href')) ?? setup)
  const back = fresh.getByRole('link', {
    name: 'Back to iPhone or iPad · Manual MDM profile',
  })
  await expect(back).toHaveAttribute('href', selected)
  await back.click()
  await expect(fresh).toHaveURL(selected)

  const pushHeading = fresh.getByRole('heading', {
    name: 'Push certificate onboarding',
    exact: true,
  })
  await fresh.goto(setup)
  await expect(pushHeading).toBeVisible()
  await expect(back).toHaveCount(0)
  for (const search of [
    'fromPlatform=ios&fromMethod=agent',
    'fromPlatform=linux&fromMethod=profile&returnTo=https%3A%2F%2Foutside.invalid',
    'fromPlatform=ios&fromPlatform=mac&fromMethod=profile',
  ]) {
    await fresh.goto(`${setup}?${search}`)
    await expect(pushHeading).toBeVisible()
    await expect(
      fresh.getByRole('link', { name: /^Back to .* · /u }),
    ).toHaveCount(0)
  }
  await fresh.goto('/settings/system?fromPlatform=ios&fromMethod=profile')
  await expect(
    fresh.getByRole('heading', { name: 'System', exact: true }),
  ).toBeVisible()
  await expect(back).toHaveCount(0)

  // An implicit method still uses the existing state-backed trip.
  const implicit = '/devices/enrolment?platform=ios'
  await page.goto(implicit)
  await expect(setupLink).toHaveAttribute('href', setup)
  await setupLink.click()
  await expect(
    page.getByRole('link', {
      name: 'Back to iPhone or iPad · Manual MDM profile',
    }),
  ).toHaveAttribute('href', implicit)

  await page.goto('/devices/enrolment?platform=ios&method=account-driven')
  const setting = page.locator('#console-content').getByRole('link', {
    name: 'iPhone enrolment settings',
    exact: true,
  })
  const href = new URL((await setting.getAttribute('href')) ?? '', localOrigin)
  expect(href.pathname).toBe('/settings/features')
  expect(href.searchParams.get('fromPlatform')).toBe('ios')
  expect(href.searchParams.get('fromMethod')).toBe('account-driven')
  expect(href.hash).toBe('#setting-mdm.accountDriven.iphone')
  await fresh.goto(href.href)
  await expect(fresh).toHaveURL(href.href)
  await expect(
    fresh.getByRole('link', {
      name: 'Back to iPhone or iPad · Account-driven enrolment',
    }),
  ).toHaveAttribute(
    'href',
    '/devices/enrolment?platform=ios&method=account-driven',
  )
  expect([...writes, ...freshWrites]).toEqual([])
})

test('Mac portal still offers agent enrolment without MDM', async ({
  page,
}) => {
  const writes = await installEnrolmentFixture(page, { appleMDMDisabled: true })
  await page.goto('/devices/enrolment?platform=mac&method=portal')
  const content = page.locator('#console-content')
  await expect(
    content.getByRole('link', { name: 'Open the Mac enrolment page' }),
  ).toHaveAttribute('href', '/enrol', { timeout: 2500 })
  await expect(content.getByText('Agent only.', { exact: true })).toBeVisible()
  await expect(
    content.getByRole('link', {
      name: 'Enrol directly with a Managed Apple Account',
    }),
  ).toHaveCount(0)
  expect(writes).toEqual([])
})
