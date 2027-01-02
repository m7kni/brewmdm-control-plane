import { test, expect, gotoWithoutShell } from './fixtures/console-test'
import { consoleAnswer } from '../test/fixtures/console-walk-api.mjs'
import roles from './fixtures/role-capabilities.json' with { type: 'json' }

const at = '2026-10-18T07:14:00Z'
const userId = '33333333-3333-4333-8333-333333333333'

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url())
    const path = url.pathname
    if (path === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId,
          displayName: 'Fixture admin',
          role: 'owner',
          ownerAuthority: true,
          scope: 'general',
          capabilities: roles.owner,
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T12:00:00Z',
        },
      })
    if (path === '/api/v1/fleet-config/git-refresh')
      return route.fulfill({
        json: {
          connected: true,
          refresh: {
            repository: 'example/config',
            ref: 'main',
            environment: 'prod',
            attemptedAt: at,
            failingSince: at,
            cause: 'access-refused',
            observedAt: '2026-10-18T06:14:00Z',
            commit: 'a'.repeat(40),
            resources: [],
          },
        },
      })
    const json = structuredClone(consoleAnswer(path, url))
    if (!json) return route.fulfill({ status: 503, json: {} })
    switch (path) {
      case '/api/v1/catalogue/availability/package':
        Object.assign(json.items[0], {
          status: 'bottle',
          bottleTag: 'arm64_sonoma',
          sourceAsOf: at,
        })
        Object.assign(json.items[1], { status: 'bottle', sourceAsOf: at })
        Object.assign(json.items[2], { status: 'no-bottle', sourceAsOf: at })
        break
      case '/api/v1/mdm/self-service/requests':
        Object.assign(json.items[0], {
          state: 'failed',
          reason: 'install-refused',
        })
        break
      case '/api/v1/mdm/self-service/store-requests':
        Object.assign(json.items[0], {
          state: 'failed',
          reason: 'licence-rejected',
        })
        break
      case '/api/v1/scripts':
        Object.assign(json.items[0], { runs: 2, failedRuns: 1 })
        break
      case '/api/v1/mdm/ade/minimum-os-refusals':
        json.refusals = [
          {
            reason: 'no-eligible-release',
            receivedAt: at,
            minimumOS: '14.0',
            observedOS: '13.0',
            targetOS: null,
          },
        ]
        break
      case '/api/v1/policy-assignment-state':
        for (const item of json.items)
          item.state = 'policy-assigned-not-applied'
        break
      case '/api/v1/reports':
        json.types = ['operation-outcomes']
        break
    }
    return route.fulfill({ json })
  })
})

for (const { width, height, firstRowLimit } of [
  { width: 1440, height: 900, firstRowLimit: 200 },
  { width: 1280, height: 800, firstRowLimit: 220 },
  { width: 390, height: 844, firstRowLimit: 440 },
]) {
  test(`OS update cohort review fits at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await page.goto('/compliance/os-updates')
    const table = page.getByRole('table', { name: 'Enforce-latest cohorts' })
    const rows = table.locator('tbody tr')
    const laptop = rows.first()
    const reviewLaptop = laptop.getByRole('button', {
      name: 'Review Laptops',
      exact: true,
    })
    const reviewMobile = table.getByRole('button', {
      name: 'Review iPhone and iPad',
      exact: true,
    })
    await expect(reviewMobile).toBeVisible()
    await page.evaluate(() => document.fonts.ready)
    const geometry = await laptop.evaluate((row) => {
      const scroller = row.closest('[data-slot="table-container"]')
      const { top, height } = row.getBoundingClientRect()
      return {
        top,
        height,
        overflow: scroller.scrollWidth - scroller.clientWidth,
      }
    })
    const reviewHeight = (await reviewMobile.boundingBox()).height
    console.log('os-update-cohort', { width, ...geometry, reviewHeight })
    expect(geometry.top).toBeLessThan(firstRowLimit)
    expect(geometry.overflow).toBe(0)
    await expect.soft(reviewMobile).toHaveText('Review', { timeout: 1_000 })
    expect(reviewHeight).toBeLessThanOrEqual(36)
    await expect(reviewLaptop).toBeInViewport({ ratio: 1 })
    await expect(laptop).toContainText('macOS 27.0.1')
    await expect(laptop).toContainText('2 Oct 2026, 17:00')
    await expect(laptop).toContainText('Matches accepted')
    await reviewLaptop.click()
    const drawer = page.getByRole('dialog', { name: 'Laptops' })
    await expect(drawer).toContainText('26A434')
    await expect(drawer).toContainText(
      'the target would extend an existing deadline',
    )
    await expect(
      drawer.getByRole('group', { name: 'Laptops held extension' }),
    ).toBeVisible()
    await drawer.getByText('Target preview details', { exact: true }).click()
    await expect(
      drawer.getByRole('table', { name: 'Laptops hardware groups' }),
    ).toContainText('26A434')
  })
}

for (const role of ['owner', 'auditor']) {
  for (const theme of ['light', 'dark']) {
    test(`Home findings fit the laptop queue (${role}, ${theme})`, async ({
      page,
    }) => {
      await page.setViewportSize({ width: 1280, height: 800 })
      await page.route('**/api/v1/session', (route) =>
        route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId,
            displayName: 'Fixture operator',
            role,
            ownerAuthority: role === 'owner',
            scope: 'general',
            capabilities: roles[role],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        }),
      )
      await page.addInitScript(
        ({ theme, userId }) => {
          localStorage.setItem('brewmdm.appearance', theme)
          localStorage.setItem(
            `brewmdm.console.density.v1:${userId}`,
            'compact',
          )
        },
        { theme, userId },
      )
      await page.goto('/')
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
      await expect(page.locator('html')).toHaveAttribute(
        'data-density',
        'compact',
      )
      const findings = page.getByRole('table', { name: 'Attention findings' })
      await expect(findings).toContainText('Older than 24 hours')
      await page.evaluate(() => document.fonts.ready)
      await expect(findings.locator('tbody tr').nth(3)).toBeInViewport({
        ratio: 1,
      })
      await expect(
        findings.getByRole('button', { name: /^Snooze /u }).first(),
      ).toBeVisible()
      const scroller = page
        .locator('[data-slot="table-container"]')
        .filter({ has: findings })
      const overflow = () =>
        scroller.evaluate((node) => node.scrollWidth - node.clientWidth)
      await expect
        .poll(overflow, {
          message: 'the active queue fits without horizontal scrolling',
        })
        .toBe(0)
      await findings
        .getByRole('button', { name: /^Snooze /u })
        .first()
        .click()
      await expect(findings.getByLabel('Hidden until')).toBeVisible()
      await expect
        .poll(overflow, { message: 'the snooze form fits in the queue' })
        .toBe(0)
    })
  }
}

test('a failed Git comparison cannot predict an empty plan', async ({
  page,
}) => {
  await page.goto('/settings/all#git-plan')
  const panel = page.locator('#git-plan')
  await expect(panel).toContainText('GitHub refused access')
  await expect(panel).toContainText('Last result')
  await expect(panel).not.toContainText('A plan would change nothing')
})

test('package availability distinguishes a named release from an unversioned bottle', async ({
  page,
}) => {
  await page.goto('/software/packages/formula~homebrew%2Fcore%2Fopenssl%403')
  const list = page.getByLabel('Availability by platform')
  await expect(list).toContainText('macOS Sonoma')
  await expect(list).toContainText('macOS version not reported')
  await expect(list).toContainText('Linux')
  await expect(list).toContainText('No prebuilt binary')
  await expect(page.getByText(/Homebrew list as of/u)).toBeVisible()
})

test('failed signed package and App Store requests retain both reasons', async ({
  page,
}) => {
  await page.goto('/software/requests')
  await page.getByRole('link', { name: 'All requests', exact: true }).click()
  await expect(page.getByText(/The Mac refused the install/u)).toBeVisible()
  await expect(page.getByText(/Apple refused the licence/u)).toBeVisible()
})

test('script list counts failed runs', async ({ page }) => {
  await page.goto('/library/scripts')
  await expect(page.getByText('1 failed', { exact: true })).toBeVisible()
})

test('configuration library keeps a single failed profile visible', async ({
  page,
}) => {
  await page.goto('/library')
  await expect(
    page.getByRole('row').filter({ hasText: 'Screen capture' }),
  ).toContainText(/fail/iu)
})

test('automated enrolment shows the refusal reason', async ({ page }) => {
  await page.goto('/devices/enrolment/automated')
  await expect(
    page.getByText('No eligible macOS update', { exact: true }),
  ).toBeVisible()
})

test('an unapplied policy is distinguished from an applied policy', async ({
  page,
}) => {
  await page.goto('/devices/11111111-1111-4111-8111-111111111111')
  await expect(
    page.getByText('Policy assigned, not applied', { exact: true }),
  ).toBeVisible()
})

test('failed report generation offers a retry instead of an empty report', async ({
  page,
}) => {
  await page.goto('/activity/reports')
  await page.getByRole('button', { name: 'View report', exact: true }).click()
  await expect(
    page.getByRole('button', { name: 'Try again' }).first(),
  ).toBeVisible()
  await expect(page.getByText(/No .*rows/u)).toHaveCount(0)
})

test('App Auto-Patch rollout names both refused steps and the Mac error', async ({
  page,
}) => {
  await page.route(
    '**/api/v1/settings/third-party-patcher/app-auto-patch/assignments',
    (route) =>
      route.fulfill({
        json: {
          optedIn: true,
          truncated: false,
          assignments: [],
          macs: ['definitions', 'installer'].map((step, i) => ({
            enrolmentId: `44444444-4444-4444-8444-44444444444${i}`,
            deviceName: '',
            state: 'assigned',
            contentSha256: 'd'.repeat(64),
            rolloutState: 'eligible',
            rolloutReason: `${step}-install-failed`,
            rolloutFailure: {
              domain: 'NSOSStatusErrorDomain',
              code: '-67050',
              reason: '',
              at,
            },
            observedInstallation: '',
            installedBuild: '',
            patcherLeftBehind: false,
            definitionFiles: i ? 'installed' : 'incomplete',
            definitionFilesObservedAt: at,
            definitionFilesCurrent: Boolean(i),
          })),
        },
      }),
  )
  await page.goto('/settings/third-party-patcher')
  for (const step of ['the definition files', 'App Auto-Patch']) {
    const row = page
      .getByRole('row')
      .filter({ hasText: `could not install ${step}` })
    await expect(row).toContainText('Failed.')
    await expect(row).toContainText('NSOSStatusErrorDomain -67050')
    await expect(row).toContainText('/var/log/install.log')
  }
})

test('a failed reload keeps the previous Git result without predicting a plan', async ({
  page,
}) => {
  const endpoint = '**/api/v1/fleet-config/git-refresh'
  await page.route(endpoint, (route) =>
    route.fulfill({
      json: {
        connected: true,
        refresh: {
          repository: 'example/config',
          ref: 'main',
          environment: 'prod',
          attemptedAt: at,
          observedAt: at,
          commit: 'a'.repeat(40),
          resources: [],
        },
      },
    }),
  )
  await page.goto('/settings/all#git-plan')
  const panel = page.locator('#git-plan')
  await expect(panel).toContainText('matched Git')
  await page.route(endpoint, (route) =>
    route.fulfill({ status: 503, json: {} }),
  )
  await panel.getByRole('button', { name: 'Reload this result' }).click()
  await expect(panel.getByRole('button', { name: 'Try again' })).toBeVisible()
  await expect(panel).toContainText('example/config')
  await expect(panel).not.toContainText('A plan would change nothing')
})

test('first Mac setup leads from the dashboard through push to a manual profile', async ({
  page,
}) => {
  let pending = false
  let active = false
  await page.route('**/api/v1/mdm/onboarding/status', (route) =>
    route.fulfill({
      json: {
        readAt: at,
        certificate: active
          ? {
              status: 'active',
              topic: 'com.apple.mgmt.External.fixture',
              expiresAt: '2099-01-02T03:04:05Z',
              accountHint: 'Fixture',
            }
          : null,
        pending,
        readiness: {
          assetOriginConfigured: true,
          hostedAssetKeyLoaded: false,
          scepAuthorityReady: true,
          signingCredentialAvailable: true,
          pushCredentialReady: active,
        },
      },
    }),
  )
  await page.route('**/api/v1/mdm/onboarding/start', (route) => {
    pending = true
    return route.fulfill({
      json: {
        id: '11111111-1111-4111-8111-111111111111',
        signedRequest: 'fixture',
      },
    })
  })
  await page.route('**/api/v1/mdm/onboarding/*/certificate', (route) => {
    active = true
    pending = false
    return route.fulfill({ status: 204 })
  })
  await page.goto('/')
  const setup = page.getByRole('link', { name: 'Set up push certificate' })
  await expect(setup).toBeVisible()
  await expect
    .soft(page.locator('body'))
    .toContainText(
      'For a Mac, set up Apple push, then go to Devices > Add devices.',
    )
  await expect
    .soft(page.locator('body'))
    .toContainText('Apple push does not need this key')
  await setup.click()
  await page.getByRole('button', { name: 'Create signing request' }).click()
  await expect(
    page.getByRole('button', { name: 'Download signed request' }),
  ).toBeVisible()
  await expect
    .soft(page.locator('body'))
    .toContainText('Your signed request is ready')
  await page.getByLabel('Apple Account hint').fill('Fixture')
  await page.getByLabel('Returned certificate').setInputFiles({
    name: 'fixture.cer',
    mimeType: 'application/octet-stream',
    buffer: Buffer.from('fixture'),
  })
  await page.getByRole('button', { name: 'Save push certificate' }).click()
  await expect(page.getByText(/Recorded certificate: unexpired/)).toBeVisible()
  await expect
    .soft(page.getByRole('link', { name: 'Enrol an iPhone or iPad manually' }))
    .toHaveAttribute('href', '/devices/enrolment?platform=ios&method=profile')
  const enrol = page.getByRole('link', { name: 'Enrol a Mac manually' })
  await expect(enrol).toBeVisible()
  await enrol.click()
  await expect(
    page.getByRole('button', { name: 'Download macOS enrolment profile' }),
  ).toBeVisible()
})

test('first Mac profile explains prerequisites, an empty history and an unavailable service', async ({
  page,
}) => {
  await page.route('**/api/v1/mdm/enrolment-profiles', (route) =>
    route.request().method() === 'POST'
      ? route.fulfill({ status: 503, json: {} })
      : route.fulfill({ json: { schemaVersion: 1, profiles: [] } }),
  )
  await page.goto('/devices/enrolment')
  await page.getByRole('link', { name: 'No Apple Business account' }).click()
  await page.getByText('Mac', { exact: true }).click()
  const download = page.getByRole('button', {
    name: 'Download macOS enrolment profile',
  })
  await expect(download).toBeVisible()
  await expect
    .soft(page.locator('body'))
    .toContainText('The agent alone does not enrol the Mac in MDM')
  const push = page.getByRole('link', {
    name: 'Check the Apple push certificate',
  })
  await expect
    .soft(push)
    .toHaveAttribute(
      'href',
      '/settings/mdm-onboarding?fromPlatform=mac&fromMethod=profile',
    )
  await expect
    .soft(page.locator('body'))
    .toContainText('Download a separate profile for each device')
  await download.click()
  await expect(page.locator('body')).toContainText(
    'The profile service is unavailable. Check the Apple push certificate',
  )
  await push.click()
  await expect(
    page.getByRole('heading', { name: 'Push certificate onboarding' }),
  ).toBeVisible()
  await expect(
    page.getByRole('link', { name: 'Back to Mac · Manual MDM profile' }),
  ).toHaveAttribute('href', '/devices/enrolment?platform=mac&method=profile')
})

test('first iPhone separates a manual profile from account-driven sign-in', async ({
  page,
}) => {
  await page.goto('/devices/enrolment')
  await page.getByRole('link', { name: 'No Apple Business account' }).click()
  await page.getByText('iPhone or iPad', { exact: true }).click()
  const content = page.locator('#console-content')
  await expect(
    content.getByRole('button', {
      name: 'Download iPhone/iPad enrolment profile',
    }),
  ).toBeVisible()
  await expect
    .soft(
      content.getByRole('link', { name: 'Check the Apple push certificate' }),
    )
    .toHaveAttribute(
      'href',
      '/settings/mdm-onboarding?fromPlatform=ios&fromMethod=profile',
    )
  await expect.soft(content).toContainText('Profile Downloaded')
  await expect(content).toContainText('Enrol in [organisation name]')
  await expect
    .soft(content)
    .not.toContainText('does not offer new account-driven enrolments')
  await expect
    .soft(content.getByRole('link', { name: 'iPhone enrolment settings' }))
    .toHaveAttribute(
      'href',
      '/settings/features?fromPlatform=ios&fromMethod=profile#setting-mdm.accountDriven.iphone',
    )
  await content.getByRole('link', { name: 'iPad enrolment settings' }).click()
  await expect(page).toHaveURL(
    '/settings/features?fromPlatform=ios&fromMethod=profile#setting-mdm.accountDriven.ipad',
  )
  await expect(
    page.getByRole('link', {
      name: 'Back to iPhone or iPad · Manual MDM profile',
    }),
  ).toHaveAttribute('href', '/devices/enrolment?platform=ios&method=profile')
})

test('account-driven enrolment shows where to sign in and how to check discovery', async ({
  page,
}) => {
  await page.route('**/api/v1/settings/runtime', (route) =>
    route.fulfill({
      json: {
        features: [],
        writeAvailable: true,
        settings: [
          {
            key: 'mdm.accountDriven.iphone',
            group: 'account-driven-enrolment',
            groupLabel: 'Account-driven enrolment',
            label: 'iPhone enrolment',
            description: 'Choose a mode.',
            effect: null,
            kind: 'text',
            unit: null,
            minimum: null,
            maximum: null,
            maxLength: 4,
            maxItems: null,
            default: 'BYOD',
            value: 'BYOD',
            isDefault: true,
            revision: 0,
            updatedAt: null,
            updatedBy: null,
          },
        ],
      },
    }),
  )
  await page.goto('/settings/features#setting-mdm.accountDriven.iphone')
  const group = page.getByRole('region', { name: 'Account-driven enrolment' })
  await expect(
    group.getByLabel('iPhone enrolment', { exact: true }),
  ).toHaveValue('BYOD')
  await expect.soft(group).toContainText('Sign In to Work or School Account')
  await expect(
    group.getByRole('link', { name: 'Check account-driven enrolment setup' }),
  ).toHaveAttribute('href', /apple-mdm-onboarding\/#account-driven-enrolment$/u)
})

test('group delivery matches a reported phone name to its enrolment', async ({
  page,
}) => {
  const assignmentId = '33333333-3333-4333-8333-333333333331'
  const groupId = '33333333-3333-4333-8333-333333333332'
  const enrolmentId = '33333333-3333-4333-8333-333333333334'
  await page.route('**/api/v1/mdm/enrolments*', (route) => {
    const original = consoleAnswer('/api/v1/mdm/enrolments').enrolments[0]
    return route.fulfill({
      json: {
        enrolments: [
          {
            ...original,
            enrolmentId,
            platform: 'ios',
            modelFamily: 'iPhone',
            deviceName: 'Pilot phone',
            state: 'active',
          },
        ],
        nextCursor: null,
      },
    })
  })
  await page.route('**/api/v1/mdm/layer-assignments', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            assignmentId,
            groupId,
            displayName: 'Pilot settings',
            groupName: 'Pilot group',
            currentRevision: 1,
            ownership: null,
          },
        ],
        nextCursor: null,
      },
    }),
  )
  await page.route(
    `**/api/v1/mdm/layer-assignments/${assignmentId}/members`,
    (route) =>
      route.fulfill({
        json: {
          assignmentId,
          items: [
            {
              enrolmentId,
              deviceName: null,
              membership: 'member',
              state: 'effective',
              selectedRoute: 'imperative',
              updatedAt: at,
            },
          ],
          nextCursor: null,
        },
      }),
  )
  await page.goto('/library/configuration/import')
  await expect(page.getByRole('option', { name: 'Pilot phone' })).toHaveCount(1)
  await page
    .getByRole('button', { name: 'View delivery for Pilot settings' })
    .click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Current member')
  await expect(dialog).toContainText('Effective')
  await expect(dialog).toContainText('Pilot phone')
})

test('custom role editor shows the six delegated capabilities and the software.manage boundary note', async ({
  page,
}) => {
  const saves = []
  await page.route('**/api/v1/access/custom-roles', (route) => {
    if (route.request().method() === 'POST') {
      saves.push(route.request().postDataJSON())
      return route.fulfill({
        status: 409,
        json: { error: 'custom-role-name-in-use' },
      })
    }
    return route.fulfill({
      json: {
        items: [],
        prerequisites: {
          'scripts.run': ['fleet.read'],
          'scripts.manage': ['scripts.run', 'fleet.read'],
          'software.manage': ['fleet.read'],
          'device-secrets.reveal': ['fleet.read'],
          'device.commands.cancel': ['fleet.read'],
          'diagnostics.manage': ['fleet.read'],
        },
        grantable: [
          'fleet.read',
          'scripts.run',
          'scripts.manage',
          'software.manage',
          'device-secrets.reveal',
          'device.commands.cancel',
          'diagnostics.manage',
        ],
      },
    })
  })
  await page.goto('/settings/people?tab=roles')
  const open = page.getByRole('button', { name: 'New role' })
  await open.click()
  const dialog = page.getByRole('dialog', { name: 'New role' })
  const permissionSearch = dialog.getByRole('searchbox', {
    name: 'Find a permission',
  })
  await permissionSearch.fill('software.manage')
  const software = dialog.getByRole('group', { name: 'Software and Homebrew' })
  await expect(
    software.getByRole('checkbox', { name: 'Manage software' }),
  ).toBeVisible()
  await expect(
    software.getByText(
      'Includes adding or changing Homebrew taps. Only Owners and Admins can import profiles, manage reusable data files or save declarations that deliver code.',
    ),
  ).toBeVisible()
  await permissionSearch.clear()

  await dialog.getByText(/^Device operations ·/u).click()
  const operations = dialog.getByRole('group', { name: 'Device operations' })
  for (const name of [
    'Device secrets: Reveal',
    'Cancel device commands',
    'Manage diagnostics',
  ])
    await expect(operations.getByRole('checkbox', { name })).toBeVisible()

  await dialog.getByText(/^Commands and scripts ·/u).click()
  const scripts = dialog.getByRole('group', { name: 'Commands and scripts' })
  const manageScripts = scripts.getByRole('checkbox', {
    name: 'Manage scripts',
  })
  const runScripts = scripts.getByRole('checkbox', { name: 'Run scripts' })
  await expect(manageScripts).toBeVisible()
  await expect(runScripts).toBeVisible()
  const name = dialog.getByRole('textbox', { name: 'Role name' })
  await name.fill('Script manager')
  const save = dialog.getByRole('button', { name: 'Save role' })
  const fleet = dialog.getByRole('checkbox', { name: 'View fleet' })
  await manageScripts.click()
  await expect(dialog.getByRole('alert')).toContainText(
    'Run scripts, View fleet',
  )
  await expect(fleet).not.toBeChecked()
  await expect(save).toBeDisabled()
  await runScripts.click()
  await expect(save).toBeDisabled()
  await fleet.click()
  await expect(save).toBeEnabled()
  await fleet.click()
  await expect(save).toBeDisabled()
  await fleet.click()
  const review = dialog.getByRole('region', { name: 'Role review' })
  await review.getByText('Review selected permissions').click()
  await expect(review.getByRole('listitem')).toHaveText([
    'Manage scripts',
    'Run scripts',
    'View fleet',
  ])
  await save.click()
  await expect(dialog.getByRole('alert')).toContainText(
    'Another role has this name',
  )
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(dialog).toBeHidden()
  await expect(open).toBeFocused()
  await open.click()
  await expect(name).toBeEmpty()
  await expect(fleet).not.toBeChecked()
  await expect(save).toBeDisabled()
  expect(saves).toEqual([
    {
      name: 'Script manager',
      capabilities: ['scripts.manage', 'scripts.run', 'fleet.read'],
    },
  ])
})

test('custom software manager sees package catalogue controls but not reserved profile imports', async ({
  page,
}) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333339',
        displayName: 'Custom software manager',
        role: 'custom',
        ownerAuthority: false,
        scope: 'general',
        capabilities: [
          'fleet.read',
          'software.manage',
          'operations.read',
          'operations.create',
        ],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.goto('/library/signed-packages')
  await expect(
    page.getByRole('button', { name: 'Add a catalogue item' }),
  ).toBeVisible()
  await page.goto('/library')
  await expect(
    page.getByRole('link', { name: 'New configuration' }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Import profile' }),
  ).toHaveCount(0)
})

test('Owner edits just the lab Operator scope from People and roles and keeps the fleet Auditor', async ({
  page,
}) => {
  const id = '22222222-2222-4222-8222-222222222222'
  const groupId = '11111111-1111-4111-8111-111111111111'
  const auditor = {
    id,
    source: 'local',
    role: 'auditor',
    scope: { kind: 'fleet' },
  }
  const operator = {
    id: '44444444-4444-4444-8444-444444444444',
    source: 'local',
    role: 'operator',
    scope: { kind: 'groups', deviceGroupIds: [groupId] },
  }
  const writes = []
  const version = 'a'.repeat(64)
  const after = {
    assignments: [
      auditor,
      { ...operator, scope: { kind: 'groups', deviceGroupIds: [] } },
    ],
    version: 'b'.repeat(64),
  }
  await page.route('**/api/v1/access/users*', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id,
            displayName: 'Lab reviewer',
            email: null,
            ssoProfile: null,
            signInMethods: ['sso'],
            lastSignInAt: at,
            lastSignInMethod: 'sso',
            protectedOwner: false,
            ownerProtectionReasons: [],
            lifecycle: {
              changeRoleOptions: ['owner', 'admin', 'operator', 'auditor'],
              disable: { allowed: true, reasons: [] },
              remove: { allowed: true, reasons: [] },
              reinstate: { allowed: false, reasons: ['invalid-state'] },
            },
            role: null,
            roleSource: null,
            customRoleId: null,
            customRoleName: null,
            ...(writes.length
              ? after
              : { assignments: [auditor, operator], version }),
            deviceGroupScopeEditable: true,
            directoryManaged: false,
            removedAt: null,
            state: 'active',
            createdAt: at,
            disabledAt: null,
          },
        ],
        nextCursor: null,
        roleCapabilities: ['owner', 'admin', 'operator', 'auditor'].map(
          (role) => ({ role, capabilities: [] }),
        ),
      },
    }),
  )
  await page.route(`**/api/v1/access/users/${id}/assignments`, (route) => {
    expect(route.request().method()).toBe('PUT')
    writes.push(route.request().postDataJSON())
    return route.fulfill({ json: after })
  })
  await page.goto('/settings')
  await page
    .getByRole('navigation', { name: 'Settings navigation' })
    .getByRole('link', { name: 'People and roles', exact: true })
    .click()
  const row = page.getByRole('row').filter({ hasText: 'Lab reviewer' })
  await expect(row).toContainText(`Operator: ${groupId}`)
  await expect(row).toContainText('Auditor: All devices')
  await row.getByRole('button', { name: 'Scope for Operator' }).click()
  const scope = page.getByRole('dialog', {
    name: 'Device-group scope for Lab reviewer',
  })
  await scope.getByRole('radio', { name: /All devices/ }).check()
  await scope.getByRole('radio', { name: 'Selected device groups' }).check()
  await expect(scope).toContainText('No devices')
  expect(writes).toEqual([])
  await scope.getByRole('button', { name: 'Save scope' }).click()
  await expect(row).toContainText('Operator: No devices')
  await expect(row).toContainText('Auditor: All devices')
  expect(writes).toEqual([
    {
      expectedVersion: version,
      assignments: [
        { role: 'auditor', scope: { kind: 'fleet' } },
        { role: 'operator', scope: { kind: 'groups', deviceGroupIds: [] } },
      ],
    },
  ])
})

test('Owner and Admin read both recorded releases in People and roles while Auditor cannot request gains', async ({
  page,
}) => {
  const groupId = '11111111-1111-4111-8111-111111111111'
  const userId = '22222222-2222-4222-8222-222222222222'
  const assignment = {
    id: '44444444-4444-4444-8444-444444444444',
    source: 'scim',
    role: 'auditor',
    scope: { kind: 'groups', deviceGroupIds: [groupId] },
  }
  let gainsRequests = 0
  const writes = []
  page.on('request', (request) => {
    if (
      new URL(request.url()).pathname.startsWith('/api/v1/access/') &&
      request.method() !== 'GET'
    )
      writes.push(request.method())
  })
  await page.route('**/api/v1/access/release-gains', async (route) => {
    gainsRequests++
    expect(route.request().method()).toBe('GET')
    expect(route.request().headers()['x-csrf-token']).toBe('synthetic')
    await route.fulfill({
      json: {
        releases: [
          {
            release: '09',
            recordedAt: at,
            gains: [{ userId, assignments: [assignment] }],
          },
          {
            release: '10',
            recordedAt: '2026-12-26T09:00:00Z',
            gains: [
              {
                userId: '55555555-5555-4555-8555-555555555555',
                assignments: [
                  {
                    id: '66666666-6666-4666-8666-666666666666',
                    source: 'local',
                    role: 'admin',
                    scope: { kind: 'fleet' },
                  },
                ],
                addedCapabilities: [
                  'identity.manage',
                  'approve_device_enrollment',
                ],
                agentCredentialCount: 2,
              },
            ],
          },
        ],
      },
    })
  })
  await page.goto('/settings')
  await page
    .getByRole('navigation', { name: 'Settings navigation' })
    .getByRole('link', { name: 'People and roles', exact: true })
    .click()
  await expect(page.getByRole('tab', { name: 'Release gains' })).toBeVisible()
  await page.getByRole('tab', { name: 'Release gains' }).click()
  await expect(page.getByText(userId, { exact: false })).toBeVisible()
  await expect(
    page.getByText(`auditor: ${groupId}`, { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('heading', { name: 'Release 09: recorded' }),
  ).toBeVisible()
  await expect(
    page.getByRole('heading', { name: 'Release 10: recorded' }),
  ).toBeVisible()
  await expect(page.getByText('identity.manage', { exact: true })).toBeVisible()
  await expect(
    page.getByText('Full-access agent credentials affected: 2', {
      exact: true,
    }),
  ).toBeVisible()
  expect(gainsRequests).toBeGreaterThan(0)
  expect(writes).toEqual([])

  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333338',
        displayName: 'Console Admin',
        role: 'admin',
        ownerAuthority: false,
        scope: 'general',
        capabilities: ['access.read', 'access.mutate', 'fleet.read'],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await expect(page).toHaveURL(/tab=release-gains/)
  await page.reload()
  await expect(
    page.getByRole('heading', { name: 'Release 10: recorded' }),
  ).toBeVisible()
  await expect(
    page.getByText('approve_device_enrollment', { exact: true }),
  ).toBeVisible()
  expect(writes).toEqual([])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333339',
        displayName: 'Console Auditor',
        role: 'auditor',
        ownerAuthority: false,
        scope: 'general',
        capabilities: ['access.read', 'fleet.read'],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.route('**/api/v1/access/release-gains', (route) => {
    gainsRequests++
    return route.fulfill({ status: 403, json: { error: 'forbidden' } })
  })
  const requestsBeforeAuditor = gainsRequests
  await page.goto('/settings/people?tab=release-gains')
  await expect(
    page.getByRole('tab', { name: 'People', exact: true }),
  ).toBeVisible()
  await expect(page.getByRole('tab', { name: 'Release gains' })).toHaveCount(0)
  await expect(page.getByText(groupId, { exact: false })).toHaveCount(0)
  expect(gainsRequests).toBe(requestsBeforeAuditor)
  const directStatus = await page.evaluate(async () => {
    const res = await fetch('/api/v1/access/release-gains', {
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': 'synthetic' },
    })
    return res.status
  })
  expect(directStatus).toBe(403)
})

test('a limited saved check runner needs one complete assignment to launch a pinned check', async ({
  page,
}) => {
  const id = '11111111-1111-4111-8111-111111111111'
  const run = ['commands.run', 'vetted-commands.run']
  let complete = false
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '22222222-2222-4222-8222-222222222222',
        displayName: 'Scoped runner',
        role: 'auditor',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: ['commands.read', ...run],
        assignments: [
          {
            id,
            role: 'auditor',
            limited: false,
            capabilities: ['commands.read'],
          },
          {
            id: '33333333-3333-4333-8333-333333333333',
            customRoleId: '44444444-4444-4444-8444-444444444444',
            limited: true,
            capabilities: complete ? [...run, 'commands.read'] : run,
          },
        ],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.route('**/api/v1/vetted-commands', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id,
            name: 'Scoped diagnosis',
            description: '',
            subcommand: 'doctor',
            createdAt: at,
            groups: [
              { groupId: '55555555-5555-4555-8555-555555555555', revision: 3 },
            ],
            runs: [],
            scheduleIds: [],
          },
        ],
      },
    }),
  )
  const detail = page.getByRole('dialog', { name: 'Scoped diagnosis' })
  const launch = detail.getByRole('button', { name: 'Run now' })
  for (complete of [false, true]) {
    await page.goto('/library/commands')
    await page
      .getByRole('button', { name: 'Scoped diagnosis', exact: true })
      .click()
    await expect(detail).toContainText('revision 3')
    await expect(
      detail.getByRole('button', { name: 'Associate schedule' }),
    ).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'Save a vetted command' }),
    ).toHaveCount(0)
    if (!complete) await expect(launch).toHaveCount(0)
    else {
      await launch.click()
      await expect(
        page.getByRole('dialog', { name: 'Run vetted command' }),
      ).toBeVisible()
    }
  }
})

test('fleet Auditor navigation keeps Operator and diagnostics writes group-limited', async ({
  page,
}) => {
  const assignments = [
    {
      id: '11111111-1111-4111-8111-111111111111',
      role: 'auditor',
      limited: false,
      capabilities: [
        'fleet.read',
        'endpoint.update.read',
        'access.read',
        'operations.read',
      ],
    },
    {
      id: '55555555-5555-4555-8555-555555555555',
      role: 'operator',
      limited: true,
      capabilities: ['fleet.read', 'operations.read', 'operations.create'],
    },
    {
      id: '22222222-2222-4222-8222-222222222222',
      customRoleId: '33333333-3333-4333-8333-333333333333',
      limited: true,
      capabilities: ['fleet.read', 'diagnostics.manage'],
    },
  ]
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '44444444-4444-4444-8444-444444444444',
        displayName: 'Mixed roles',
        role: 'operator',
        deviceGroupScoped: true,
        ownerAuthority: false,
        scope: 'general',
        assignments,
        capabilities: [
          'fleet.read',
          'endpoint.update.read',
          'access.read',
          'diagnostics.manage',
          'operations.read',
          'operations.create',
        ],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.goto('/devices')
  await page
    .getByRole('link', { name: 'Activity', exact: true })
    .first()
    .click()
  await page
    .getByRole('button', { name: 'New operation', exact: true })
    .first()
    .click()
  await expect(
    page.getByRole('dialog', { name: 'New operation' }),
  ).toContainText('only in your assigned groups')
  await page.goto('/devices')
  await page.getByRole('link', { name: 'Settings', exact: true }).click()
  const settings = page.getByRole('navigation', { name: 'Settings navigation' })
  await expect(
    settings.getByRole('link', { name: 'People and roles', exact: true }),
  ).toBeVisible()
  await settings.getByRole('button', { name: 'System pages' }).click()
  await settings.getByRole('link', { name: 'Diagnostics', exact: true }).click()
  await page.getByRole('button', { name: 'Set diagnostics levels' }).click()
  const options = page
    .getByRole('dialog', { name: 'Set diagnostics levels' })
    .getByLabel('Apply to')
  await expect(options.locator('option[value="group"]')).toHaveCount(1)
  await expect(options.locator('option[value="fleet"]')).toHaveCount(0)
})

async function openDeviceDiagnostics(page) {
  await page
    .locator('summary')
    .filter({ hasText: /^More actions$/u })
    .click()
  await page
    .getByRole('link', { name: 'Device diagnostics settings', exact: true })
    .click()
}

test('scoped Auditor opens Diagnostics from inventory and reads one permitted group', async ({
  page,
}) => {
  const groupId = '11111111-1111-4111-8111-111111111111'
  const requests = []
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '44444444-4444-4444-8444-444444444444',
        displayName: 'Fixture scoped Auditor',
        role: 'auditor',
        ownerAuthority: false,
        scope: 'general',
        deviceGroupScoped: true,
        capabilities: roles.auditor,
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.route(
    (url) => /\/diagnostics-levels(?:\/|$)/u.test(url.pathname),
    (route) => {
      const path = new URL(route.request().url()).pathname
      requests.push([route.request().method(), path])
      if (path === '/api/v1/device-groups/' + groupId + '/diagnostics-levels') {
        return route.fulfill({
          json: {
            levels: {
              daemon: 'debug',
              containment: 'info',
              rootHelper: 'info',
            },
            issuedAt: Date.parse(at) / 1000,
            expiresAt: Date.parse(at) / 1000 + 1800,
            source: 'group',
          },
        })
      }
      return route.fulfill({ status: 403, json: { error: 'forbidden' } })
    },
  )
  await page.goto('/devices')
  await openDeviceDiagnostics(page)
  await expect(page).toHaveURL(/\/settings\/diagnostics$/u)
  await expect(
    page.getByRole('heading', { name: 'Check group or device diagnostics' }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Set diagnostics levels' }),
  ).toHaveCount(0)
  const lookup = page.getByRole('group', { name: 'Diagnostics target' })
  await lookup
    .getByRole('checkbox', { name: 'Select Canary endpoints' })
    .check()
  await page.getByRole('button', { name: 'Check diagnostics levels' }).click()
  await expect(page.getByText('Checked group: Canary endpoints')).toBeVisible()
  await expect(page.getByText('debug', { exact: true })).toBeVisible()
  expect(requests).toEqual([
    ['GET', '/api/v1/device-groups/' + groupId + '/diagnostics-levels'],
  ])
  await expect(
    page.getByText(
      'You can inspect overrides for your assigned groups and devices below.',
      { exact: false },
    ),
  ).toBeVisible()
})

test('group-limited diagnostics manager can set group and device overrides without fleet defaults', async ({
  page,
}) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333340',
        displayName: 'Scoped diagnostics manager',
        role: 'custom',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: [
          'fleet.read',
          'endpoint.update.read',
          'diagnostics.manage',
        ],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.goto('/devices')
  await openDeviceDiagnostics(page)
  await expect(page).toHaveURL(/\/settings\/diagnostics$/u)
  await expect(
    page.getByText(
      'Fleet default diagnostics levels require fleet-wide access.',
    ),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Set diagnostics levels' }).click()
  const dialog = page.getByRole('dialog', { name: 'Set diagnostics levels' })
  await expect(dialog).toBeVisible()
  const scopeSelect = dialog.getByLabel('Apply to')
  await expect(scopeSelect.locator('option[value="fleet"]')).toHaveCount(0)
  await expect(scopeSelect.locator('option[value="group"]')).toHaveCount(1)
  await expect(scopeSelect.locator('option[value="device"]')).toHaveCount(1)
})

test('minimal diagnostics.manage custom role without endpoint.update.read reaches Settings > Diagnostics and can set levels', async ({
  page,
}) => {
  let fleetReadAttempts = 0
  let deviceGroupScoped = false
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333341',
        displayName: 'Minimal diagnostics helper',
        role: 'custom',
        ownerAuthority: false,
        ...(deviceGroupScoped ? { deviceGroupScoped: true } : {}),
        scope: 'general',
        capabilities: ['fleet.read', 'diagnostics.manage'],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.route('**/api/v1/diagnostics-levels*', (route) => {
    if (route.request().method() === 'GET') {
      fleetReadAttempts += 1
      return route.fulfill({ status: 403, json: { error: 'forbidden' } })
    }
    return route.fulfill({ status: 204, body: '' })
  })

  // Fleet-wide minimal role reaches Settings > Diagnostics through main nav.
  await page.goto('/devices')
  await page.getByRole('link', { name: 'Settings', exact: true }).click()
  await page.getByRole('button', { name: 'System pages' }).click()
  await page.getByRole('link', { name: 'Diagnostics', exact: true }).click()
  await expect(page).toHaveURL(/\/settings\/diagnostics$/u)
  await expect(
    page.getByRole('button', { name: 'Set diagnostics levels' }),
  ).toBeEnabled()
  await page.getByRole('button', { name: 'Set diagnostics levels' }).click()
  const dialog = page.getByRole('dialog', { name: 'Set diagnostics levels' })
  await expect(dialog).toBeVisible()
  const scopeSelect = dialog.getByLabel('Apply to')
  await expect(scopeSelect.locator('option[value="fleet"]')).toHaveCount(1)
  await expect(scopeSelect.locator('option[value="group"]')).toHaveCount(1)
  await expect(scopeSelect.locator('option[value="device"]')).toHaveCount(1)
  await expect(
    dialog.getByRole('button', { name: 'Review and set' }),
  ).toBeEnabled()

  // Group-scoped minimal role has no Settings nav, and reaches Diagnostics
  // through the Devices action bar shortcut without knowing the URL.
  deviceGroupScoped = true
  await page.goto('/devices')
  await expect(
    page.getByRole('link', { name: 'Settings', exact: true }),
  ).toHaveCount(0)
  await openDeviceDiagnostics(page)
  await expect(page).toHaveURL(/\/settings\/diagnostics$/u)
  await expect(
    page.getByRole('button', { name: 'Set diagnostics levels' }),
  ).toBeEnabled()
  await page.getByRole('button', { name: 'Set diagnostics levels' }).click()
  const scopedDialog = page.getByRole('dialog', {
    name: 'Set diagnostics levels',
  })
  await expect(scopedDialog).toBeVisible()
  const scopedSelect = scopedDialog.getByLabel('Apply to')
  await expect(scopedSelect.locator('option[value="fleet"]')).toHaveCount(0)
  await expect(scopedSelect.locator('option[value="group"]')).toHaveCount(1)
  await expect(scopedSelect.locator('option[value="device"]')).toHaveCount(1)
  expect(fleetReadAttempts).toBe(0)
})

test('API tokens navigation offers optional agent grants to Admin unchecked and refuses Auditor', async ({
  page,
}) => {
  let currentRole = 'admin'
  let tokenListRequests = 0
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333333',
        displayName: 'Fixture caller',
        role: currentRole,
        ownerAuthority: false,
        scope: 'general',
        capabilities: roles[currentRole],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.route('**/api/v1/access/api-tokens', (route) => {
    tokenListRequests += 1
    if (currentRole === 'auditor')
      return route.fulfill({ status: 403, json: { error: 'forbidden' } })
    return route.fulfill({ json: { items: [] } })
  })

  await page.goto('/settings')
  await page.getByRole('button', { name: 'People and roles pages' }).click()
  await page.getByRole('link', { name: 'API tokens', exact: true }).click()
  await expect(page).toHaveURL(/\/settings\/api-tokens$/u)
  await expect(
    page.getByRole('button', { name: 'New agent credential' }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'New agent credential' }).click()
  const drawer = page.getByRole('dialog', { name: 'New agent credential' })
  await expect(drawer).toContainText('agent:operations')
  await expect(drawer).toContainText('agent:device-secrets')
  for (const scope of [
    'agent:enrolment-profiles',
    'agent:enrolment-preauthorizations',
  ]) {
    const choice = drawer
      .locator('label')
      .filter({ hasText: scope })
      .getByRole('checkbox')
    await expect(choice).toBeVisible()
    await expect(choice).not.toBeChecked()
  }

  currentRole = 'auditor'
  const beforeAuditor = tokenListRequests
  await page.goto('/settings')
  await page.getByRole('button', { name: 'People and roles pages' }).click()
  await page.getByRole('link', { name: 'API tokens', exact: true }).click()
  await expect(page).toHaveURL(/\/settings\/api-tokens$/u)
  await expect(page.getByRole('status')).toContainText('access.mutate')
  await expect(
    page.getByRole('button', { name: 'New agent credential' }),
  ).toHaveCount(0)
  expect(tokenListRequests).toBe(beforeAuditor)
  const directStatus = await page.evaluate(async () => {
    const response = await fetch('/api/v1/access/api-tokens')
    return response.status
  })
  expect(directStatus).toBe(403)
})

test('scoped operator sees only permitted groups and devices and refreshes after a move', async ({
  page,
}) => {
  const permittedGroupId = '44444444-4444-4444-8444-444444444441'
  const visibleDeviceId = '44444444-4444-4444-8444-444444444442'
  const hiddenDeviceId = '44444444-4444-4444-8444-444444444443'
  let movedOut = false

  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333333',
        displayName: 'Scoped operator',
        role: 'operator',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: roles.operator,
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.route('**/api/v1/devices?*', (route) => {
    const base = structuredClone(consoleAnswer('/api/v1/devices'))
    const sample = base.items[0]
    return route.fulfill({
      json: {
        ...base,
        items: movedOut
          ? []
          : [
              {
                ...sample,
                id: visibleDeviceId,
                name: 'London Mac',
                deviceName: 'London Mac',
              },
            ],
        nextCursor: null,
      },
    })
  })
  await page.route('**/api/v1/devices', (route) => {
    const base = structuredClone(consoleAnswer('/api/v1/devices'))
    const sample = base.items[0]
    return route.fulfill({
      json: {
        ...base,
        items: movedOut
          ? []
          : [
              {
                ...sample,
                id: visibleDeviceId,
                name: 'London Mac',
                deviceName: 'London Mac',
              },
            ],
        nextCursor: null,
      },
    })
  })
  await page.route('**/api/v1/mdm/enrolments*', (route) =>
    route.fulfill({ json: { enrolments: [], nextCursor: null } }),
  )
  await page.route('**/api/v1/device-groups', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            ownership: null,
            id: permittedGroupId,
            name: 'London team',
            description: 'Permitted group',
            kind: 'static',
            currentRevision: 1,
            memberCount: movedOut ? 0 : 1,
            endpointCount: movedOut ? 0 : 1,
            createdAt: at,
            updatedAt: at,
          },
        ],
        nextCursor: null,
      },
    }),
  )
  await page.route(`**/api/v1/device-groups/${permittedGroupId}`, (route) =>
    route.fulfill({
      json: {
        result: {
          group: {
            ownership: null,
            id: permittedGroupId,
            name: 'London team',
            description: 'Permitted group',
            kind: 'static',
            currentRevision: 1,
            memberCount: movedOut ? 0 : 1,
            endpointCount: movedOut ? 0 : 1,
            createdAt: at,
            updatedAt: at,
          },
          revision: {
            groupId: permittedGroupId,
            revision: 1,
            name: 'London team',
            description: 'Permitted group',
            membershipDigest: 'A'.repeat(43),
            endpointIds: movedOut ? [] : [visibleDeviceId],
            mdmMembers: [],
            createdByUserId: '33333333-3333-4333-8333-333333333333',
            createdAt: at,
          },
          replayed: false,
        },
      },
    }),
  )
  await page.route(`**/api/v1/devices/${hiddenDeviceId}*`, (route) =>
    route.fulfill({
      status: 404,
      json: {
        error: 'not-found',
        cause: 'device was not found',
        retryable: false,
        requestId: 'req-hidden-device',
      },
    }),
  )

  await page.goto('/devices')
  await expect(page.locator('body')).toContainText('London Mac')
  await expect(page.locator('body')).not.toContainText('Hidden Mac')

  movedOut = true
  await page.getByRole('button', { name: 'Refresh' }).click()
  await expect(page.locator('body')).not.toContainText('London Mac')

  await page.goto(`/devices/${hiddenDeviceId}`)
  await expect(page.locator('body')).not.toContainText('Hidden Mac')
  await expect(page.locator('body')).toContainText(/not found|could not/i)
})

test('scoped auditor uses reports, exports, vulnerabilities and conformance while fleet-wide surfaces stay withheld', async ({
  page,
}) => {
  const forbiddenRequests = []
  const reads = []
  page.on('request', (request) => {
    const url = new URL(request.url())
    if (url.pathname.startsWith('/api/')) reads.push(url.pathname)
  })
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333333',
        displayName: 'Scoped auditor',
        role: 'auditor',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: roles.auditor,
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.route('**/api/v1/reports', (route) =>
    route.fulfill({
      json: {
        types: [
          'compliance-posture',
          'software-inventory',
          'policy-violations',
          'operation-outcomes',
          'endpoint-update-variants',
          'title-patch',
          'custom-attributes',
        ],
        limits: {
          maximumWindowSeconds: 86400,
          defaultWindowSeconds: 3600,
          maximumRowsPerReport: 100,
          maximumExportBytes: 65536,
          scheduleCadenceMinimumSeconds: 3600,
          defaultScheduleCadenceSeconds: 3600,
          maximumRecipientsPerSchedule: 10,
        },
      },
    }),
  )
  await page.route('**/api/v1/reports/software-inventory?*', (route) => {
    const parameters = new URL(route.request().url()).searchParams
    return route.fulfill({
      json: {
        type: 'software-inventory',
        window: { start: parameters.get('start'), end: parameters.get('end') },
        generatedAt: at,
        availability: { complete: true, notice: '' },
        rows: [
          {
            kind: 'package-version',
            packageKind: 'formula',
            package: 'homebrew/core/git',
            version: '1.0',
            deviceCount: 2,
            permitted: true,
          },
        ],
      },
    })
  })
  await page.route('**/api/v1/reports/patch-compliance*', (route) => {
    forbiddenRequests.push(route.request().url())
    return route.fulfill({ status: 403, json: { error: 'Forbidden' } })
  })
  for (const fleetOnly of [
    '**/api/v1/report-schedules*',
    '**/api/v1/report-recipients*',
    '**/api/v1/vulnerabilities/trend*',
    '**/api/v1/access/**',
    '**/api/v1/audit-events/**',
    '**/api/v1/oidc/**',
  ]) {
    await page.route(fleetOnly, (route) => {
      forbiddenRequests.push(route.request().url())
      return route.fulfill({ status: 403, json: { error: 'Forbidden' } })
    })
  }
  await page.route('**/api/v1/exports', (route) =>
    route.fulfill({ json: { items: [] } }),
  )

  // Software opens the scoped catalogue. The fleet configuration stays absent.
  await page.goto('/devices')
  const sections = page.getByRole('navigation', {
    name: 'Sections',
    exact: true,
  })
  const software = sections.getByRole('link', { name: 'Software', exact: true })
  await expect(
    sections.locator('a[href="/settings"], a[href="/library"]'),
  ).toHaveCount(0)
  await expect(software).toHaveAttribute('href', '/library/signed-packages')
  await software.click()
  await expect(page).toHaveURL('/library/signed-packages')
  const softwareTabs = page.getByRole('navigation', {
    name: 'Software navigation',
  })
  await expect(
    softwareTabs.locator('a[href="/software"], a[href="/library/apps"]'),
  ).toHaveCount(0)

  // The auditor can read operations, so Activity opens there first.
  await page.route(
    (url) => url.pathname === '/api/v1/operations',
    (route) =>
      route.fulfill({
        json: { schemaVersion: 1, items: [], nextCursor: null },
      }),
  )
  await sections.getByRole('link', { name: 'Activity', exact: true }).click()
  await expect(page).toHaveURL('/activity')
  const activityTabs = page.getByRole('navigation', {
    name: 'Activity navigation',
  })
  await activityTabs.locator('a[href="/activity/reports"]').click()
  await expect(page).toHaveURL('/activity/reports')
  await expect(
    activityTabs.locator('a[href="/activity/audit-export"]'),
  ).toHaveCount(0)

  const reportType = page.getByRole('combobox', { name: 'Report type' })
  await reportType.selectOption('software-inventory')
  await page.getByRole('button', { name: 'View report', exact: true }).click()
  const inventory = page.getByRole('table', {
    name: 'Software inventory report',
  })
  await expect(
    inventory.getByRole('row').filter({ hasText: 'homebrew/core/git' }),
  ).toContainText('1.0')
  await expect(
    page.getByRole('button', { name: 'New digest schedule' }),
  ).toHaveCount(0)
  await expect(page.locator('a[href*="view=schedules"]')).toHaveCount(0)

  // Open Reports via URL with unavailable patch-compliance bookmark: shows unavailable notice clearly and withholds schedules.
  await page.goto('/reports?type=patch-compliance#stored-report')
  await expect(page).toHaveURL(
    '/activity/reports?type=patch-compliance#stored-report',
  )
  await expect(
    page
      .getByRole('status')
      .filter({ hasText: /Patch compliance.*unavailable/u }),
  ).toBeVisible()
  await expect(
    reportType.locator('option[value="patch-compliance"]'),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'New digest schedule' }),
  ).toHaveCount(0)
  await page.goto('/activity/reports?view=schedules')
  await expect(
    page.getByRole('heading', { name: 'Scheduled digests' }),
  ).toBeVisible()
  await expect(page.locator('#console-content')).toContainText(
    'Report schedules, recipients and external delivery require fleet-wide access',
  )
  await expect(
    page.getByRole('button', { name: 'New digest schedule' }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'View report', exact: true }),
  ).toHaveCount(0)

  // The empty assessment has no trend panel. Provide a completed refresh
  // so the scoped reader sees the panel without fetching a fleet-wide trend.
  await page.route('**/api/v1/vulnerabilities', (route) => {
    const url = new URL(route.request().url())
    return route.fulfill({
      json: {
        ...consoleAnswer(url.pathname, url),
        refresh: {
          provider: 'osv',
          providerState: 'available',
          inventoryAsOf: at,
          providerAsOf: at,
          completedAt: at,
        },
      },
    })
  })
  const security = sections.getByRole('link', { name: 'Security', exact: true })
  await expect(security).toHaveAttribute('href', '/software/vulnerabilities')
  await security.click()
  await expect(page).toHaveURL('/software/vulnerabilities')
  await expect(page.locator('#console-content')).toContainText(
    /trend requires fleet-wide access/u,
  )

  // Open Exports through Activity. The create form omits the global models.
  await sections.getByRole('link', { name: 'Activity', exact: true }).click()
  await activityTabs.getByRole('button', { name: 'Reports pages' }).click()
  await activityTabs.locator('a[href="/activity/exports"]').click()
  await expect(page).toHaveURL('/activity/exports')
  await expect(page.locator('body')).toContainText(
    'Licences and Policy revisions require fleet-wide access',
  )
  await page.getByRole('button', { name: 'Create export' }).click()
  const modelSelect = page.getByLabel('Read model')
  await expect(modelSelect).toContainText('Devices')
  await expect(modelSelect).not.toContainText('Licences')
  await expect(modelSelect).not.toContainText('Policy revisions')

  await page.keyboard.press('Escape')
  await security.click()
  const compliance = page
    .getByRole('navigation', { name: 'Security navigation' })
    .getByRole('link', { name: 'Standards', exact: true })
  await expect(compliance).toHaveAttribute('href', '/compliance/conformance')
  await compliance.click()
  await expect(page).toHaveURL('/compliance/conformance')
  await expect(
    page.getByRole('searchbox', { name: 'Search findings' }),
  ).toBeVisible()
  expect(reads).toEqual(
    expect.arrayContaining([
      '/api/v1/reports/software-inventory',
      '/api/v1/exports',
      '/api/v1/vulnerabilities',
      '/api/v1/conformance',
    ]),
  )

  // The old Access bookmark still resolves, but this role has no fleet grant.
  await page.goto(
    '/access?tab=authentication&source=saved#organisation-sign-in',
  )
  await expect(page).toHaveURL(
    '/settings/authentication?source=saved#organisation-sign-in',
  )
  await expect(
    page
      .locator('#console-content')
      .getByRole('status')
      .filter({ hasText: 'access.read' }),
  ).toBeVisible()
  expect(forbiddenRequests).toEqual([])
})

test('an operations-only role signs in to a saved search and cannot open Reports', async ({
  page,
}) => {
  let signedIn = false
  const protectedReads = []
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: signedIn
        ? {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          }
        : {},
      json: {
        authenticated: signedIn,
        userId: signedIn ? '44444444-4444-4444-8444-444444444444' : null,
        displayName: signedIn ? 'Fixture operations reader' : null,
        role: signedIn ? 'custom' : null,
        ownerAuthority: false,
        scope: signedIn ? 'general' : null,
        capabilities: signedIn ? ['operations.read'] : [],
        idleExpiresAt: signedIn ? '2099-12-10T12:00:00Z' : null,
        absoluteExpiresAt: signedIn ? '2099-12-10T13:00:00Z' : null,
      },
    }),
  )
  await page.route('**/api/v1/auth/oidc/start', (route) => {
    expect(route.request().isNavigationRequest()).toBe(true)
    signedIn = true
    return route.fulfill({
      status: 303,
      headers: {
        Location: '/',
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
    })
  })
  await page.route('**/api/v1/reports*', (route) => {
    protectedReads.push(route.request().url())
    return route.fulfill({ status: 403 })
  })
  await page.route(
    (url) => url.pathname === '/api/v1/operations',
    (route) =>
      route.fulfill({
        json: { schemaVersion: 1, items: [], nextCursor: null },
      }),
  )

  await gotoWithoutShell(page, '/operations?search=fixture-package#saved-list')
  const signIn = page.getByRole('button', {
    name: /Sign in with organisation account/u,
  })
  await expect(signIn).toBeVisible()
  await expect(
    page.getByRole('navigation', { name: 'Sections', exact: true }),
  ).toHaveCount(0)
  await signIn.click()
  await expect(page).toHaveURL('/activity?search=fixture-package')
  await expect(
    page.getByLabel('Package identity', { exact: true }),
  ).toHaveValue('fixture-package')
  const requested = page.waitForRequest((request) => {
    const url = new URL(request.url())
    return (
      url.pathname === '/api/v1/operations' &&
      url.searchParams.get('search') !== 'fixture-package'
    )
  })
  const term = 'C++ & R&D'
  await page.getByLabel('Package identity', { exact: true }).fill(term)
  expect(new URL((await requested).url()).searchParams.get('search')).toBe(term)
  expect(new URL(page.url()).searchParams.get('search')).toBe(term)

  const sections = page.getByRole('navigation', {
    name: 'Sections',
    exact: true,
  })
  await expect(
    sections.getByRole('link', { name: 'Activity', exact: true }),
  ).toHaveAttribute('href', '/activity')
  await expect(
    sections.locator('a[href="/devices"], a[href="/software"]'),
  ).toHaveCount(0)
  await expect(page.locator('a[href="/activity/reports"]')).toHaveCount(0)

  await page
    .getByRole('button', { name: /^Search/u })
    .first()
    .click()
  const search = page.getByRole('dialog', { name: 'Search BrewMDM' })
  await search.getByRole('combobox').fill('Reports')
  await expect(search.getByText('No results match this search.')).toBeVisible()
  await search.getByRole('combobox').fill('Operations')
  await search
    .getByRole('option')
    .getByText('Operations', { exact: true })
    .click()
  await expect(page).toHaveURL('/activity')
  await expect(
    page.getByLabel('Package identity', { exact: true }),
  ).toHaveValue('')

  await page.goto('/reports?type=policy-violations#saved-report')
  await expect(page).toHaveURL(
    '/activity/reports?type=policy-violations#saved-report',
  )
  await expect(
    page
      .locator('#console-content')
      .getByRole('status')
      .filter({ hasText: 'reports.read' }),
  ).toBeVisible()
  expect(protectedReads).toEqual([])
})

test('limited operator opens static editor forms and builder types with zero visible devices and sees Save as a new item for my groups (#93 AC1/AC5/AC6/AC7)', async ({
  page,
}) => {
  const profileId = '55555555-5555-4555-8555-555555555551'
  const staticSchemaRequests = []
  let builderTypesFetched = false
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333344',
        displayName: 'Scoped Operator',
        role: 'operator',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: [
          'fleet.read',
          'operations.read',
          'operations.create',
          'device-groups.read',
        ],
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  await page.route('**/api/v1/mdm/enrolments*', (route) =>
    route.fulfill({ json: { enrolments: [], nextCursor: null } }),
  )
  await page.route('**/api/v1/device-groups*', (route) =>
    route.fulfill({ json: { items: [], nextCursor: null } }),
  )
  await page.route('**/api/v1/mdm/layer-assignments*', (route) =>
    route.fulfill({ json: { assignments: [], nextCursor: null } }),
  )
  await page.route('**/api/v1/mdm/profile-editors/*/schema*', (route) => {
    const url = new URL(route.request().url())
    staticSchemaRequests.push(`${url.pathname}${url.search}`)
    if (url.pathname.endsWith('/pppc/schema')) {
      return route.fulfill({
        json: {
          appleRevision: 'a'.repeat(40),
          payloadType: 'com.apple.TCC.configuration-profile-policy',
          fields: [],
        },
      })
    }
    if (url.pathname.endsWith('/sysext/schema')) {
      return route.fulfill({
        json: {
          appleRevision: 'a'.repeat(40),
          payloadType: 'com.apple.system-extension-policy',
          fields: [],
        },
      })
    }
    return route.fulfill({
      json: {
        appleRevision: 'a'.repeat(40),
        payloadTypes: [
          'com.apple.MCX.FileVault2',
          'com.apple.security.FDERecoveryKeyEscrow',
          'com.apple.security.pkcs1',
        ],
        mode: ['enforce', 'escrow_only', 'exclude'],
        fields: [
          {
            inputKey: 'location',
            payloadType: 'com.apple.security.FDERecoveryKeyEscrow',
            path: 'Location',
            wireKey: 'Location',
            title: 'Location',
            help: 'Escrow location',
            valueType: 'string',
            required: true,
            support: [
              {
                OS: 'macOS',
                Introduced: '10.13',
                Deprecated: '',
                Removed: '',
                DeviceChannel: true,
                UserChannel: false,
                UserEnrollmentMode: 'forbidden',
                AllowedEnrollments: null,
                AllowedScopes: null,
                AccessRight: '',
                Supervised: null,
                RequiresADE: false,
                SharedIPadMode: '',
                SharedIPadDeviceChannel: null,
                SharedIPadUserChannel: null,
                SharedIPadAllowedScopes: null,
              },
            ],
            available: true,
          },
          {
            inputKey: 'deferForceAtUserLoginMaxBypassAttempts',
            payloadType: 'com.apple.MCX.FileVault2',
            path: 'DeferForceAtUserLoginMaxBypassAttempts',
            wireKey: 'DeferForceAtUserLoginMaxBypassAttempts',
            title: 'Maximum bypass attempts',
            help: 'Bypass attempts',
            valueType: 'integer',
            required: false,
            default: '0',
            minimum: '-1',
            maximum: '9999',
            support: [
              {
                OS: 'macOS',
                Introduced: '10.13',
                Deprecated: '',
                Removed: '',
                DeviceChannel: true,
                UserChannel: false,
                UserEnrollmentMode: 'forbidden',
                AllowedEnrollments: null,
                AllowedScopes: null,
                AccessRight: '',
                Supervised: null,
                RequiresADE: false,
                SharedIPadMode: '',
                SharedIPadDeviceChannel: null,
                SharedIPadUserChannel: null,
                SharedIPadAllowedScopes: null,
              },
            ],
            available: true,
          },
          {
            inputKey: 'deferDontAskAtUserLogout',
            payloadType: 'com.apple.MCX.FileVault2',
            path: 'DeferDontAskAtUserLogout',
            wireKey: 'DeferDontAskAtUserLogout',
            title: 'Defer at logout',
            help: 'Defer at logout',
            valueType: 'boolean',
            required: false,
            default: 'false',
            support: [
              {
                OS: 'macOS',
                Introduced: '10.13',
                Deprecated: '',
                Removed: '',
                DeviceChannel: true,
                UserChannel: false,
                UserEnrollmentMode: 'forbidden',
                AllowedEnrollments: null,
                AllowedScopes: null,
                AccessRight: '',
                Supervised: null,
                RequiresADE: false,
                SharedIPadMode: '',
                SharedIPadDeviceChannel: null,
                SharedIPadUserChannel: null,
                SharedIPadAllowedScopes: null,
              },
            ],
            available: true,
          },
          {
            inputKey: 'showRecoveryKey',
            payloadType: 'com.apple.MCX.FileVault2',
            path: 'ShowRecoveryKey',
            wireKey: 'ShowRecoveryKey',
            title: 'Show recovery key',
            help: 'Show key',
            valueType: 'boolean',
            required: false,
            default: 'false',
            support: [
              {
                OS: 'macOS',
                Introduced: '10.13',
                Deprecated: '',
                Removed: '',
                DeviceChannel: true,
                UserChannel: false,
                UserEnrollmentMode: 'forbidden',
                AllowedEnrollments: null,
                AllowedScopes: null,
                AccessRight: '',
                Supervised: null,
                RequiresADE: false,
                SharedIPadMode: '',
                SharedIPadDeviceChannel: null,
                SharedIPadUserChannel: null,
                SharedIPadAllowedScopes: null,
              },
            ],
            available: true,
          },
        ],
      },
    })
  })
  await page.route('**/api/v1/mdm/builder/types', (route) => {
    builderTypesFetched = true
    return route.fulfill({ json: consoleAnswer('/api/v1/mdm/builder/types') })
  })
  await page.route('**/api/v1/mdm/builder/library*', (route) =>
    route.fulfill({
      json: {
        status: 'complete',
        readAt: '2026-10-18T21:42:55Z',
        items: [
          {
            kind: 'profile',
            id: profileId,
            identifier: 'com.example.firewall.shared',
            name: 'Shared Firewall',
            class: 'profile',
            type: null,
            payloadTypes: ['com.apple.security.firewall'],
            revisionId: profileId,
            revisionCount: 1,
            libraryRevision: 1,
            updatedAt: '2026-10-18T21:42:55Z',
            targets: {
              total: 1,
              ok: 1,
              warn: 0,
              fail: 0,
              withdrawing: 0,
              unactivated: 0,
            },
            layerAssignments: {
              groups: 1,
              devices: 0,
              groupNames: ['London team'],
            },
            worst: 'OK',
          },
        ],
      },
    }),
  )

  await page.goto('/library')
  await page
    .getByRole('link', { name: 'Profile history and policy tools' })
    .click()
  await expect(
    page.getByRole('button', { name: 'Import profile' }),
  ).toHaveCount(0)
  await page.getByRole('button', { name: 'New policy' }).click()
  await page.getByRole('button', { name: 'Load editor' }).click()
  await page.getByRole('button', { name: 'New FileVault policy' }).click()
  await page
    .getByRole('button', { name: 'New system extensions policy' })
    .click()
  await page
    .getByRole('button', { name: 'Load system extensions editor' })
    .click()
  await expect
    .poll(() => staticSchemaRequests)
    .toEqual(
      expect.arrayContaining([
        '/api/v1/mdm/profile-editors/pppc/schema',
        '/api/v1/mdm/profile-editors/filevault/schema',
        '/api/v1/mdm/profile-editors/sysext/schema',
      ]),
    )

  await page.goto('/library')
  await page.getByRole('link', { name: 'New configuration' }).first().click()
  await expect(page.getByLabel('Search types')).toBeVisible()
  expect(builderTypesFetched).toBe(true)
  await page.getByLabel('Search types').fill('Screen Sharing Host Settings')
  const descriptor = page.waitForResponse(
    '**/api/v1/mdm/builder/types/declaration/screensharing.host.settings',
  )
  await page
    .getByRole('button', { name: /Screen Sharing Host Settings/i })
    .click()
  expect((await descriptor).status()).toBe(200)

  await page.goto('/library')
  await page.getByRole('link', { name: 'Shared Firewall', exact: true }).click()
  await expect(page).toHaveURL(`/library/configuration/profile/${profileId}`)
  await expect(
    page.getByRole('button', { name: 'Save as a new item for my groups' }),
  ).toBeVisible()
})

test('scoped operator sees only permitted operation results and hidden targets stay absent', async ({
  page,
}) => {
  const visibleOperationId = '55555555-5555-4555-8555-555555555551'
  const hiddenOperationId = '55555555-5555-4555-8555-555555555552'
  const visibleEndpointId = '55555555-5555-4555-8555-555555555553'

  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333333',
        displayName: 'Scoped operator',
        role: 'operator',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: roles.operator,
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  const visibleOp = {
    schemaVersion: 1,
    operationId: visibleOperationId,
    operation: {
      kind: 'homebrew-install',
      target: { kind: 'formula', identity: 'homebrew/core/tree' },
    },
    createdAt: 1786183200,
    creator: {
      kind: 'console-user',
      userId: '33333333-3333-4333-8333-333333333333',
    },
    targetSnapshotDigest: 'a'.repeat(43),
    state: 'active',
    targetCounts: {
      queued: 1,
      offered: 0,
      acknowledged: 0,
      running: 0,
      succeeded: 0,
      failed: 0,
      cancelled: 0,
      expired: 0,
      targetAuthorityRevoked: 0,
    },
  }
  await page.route(
    (url) => url.pathname === '/api/v1/operations',
    (route) =>
      route.fulfill({
        json: { schemaVersion: 1, items: [visibleOp], nextCursor: null },
      }),
  )
  await page.route(`**/api/v1/operations/${visibleOperationId}*`, (route) =>
    route.fulfill({
      json: {
        operation: {
          ...visibleOp,
          targets: [
            {
              endpointId: visibleEndpointId,
              state: 'queued',
              attemptCount: 0,
              terminalDisposition: null,
              outputManifest: null,
              outputSummary: null,
            },
          ],
          nextCursor: null,
        },
      },
    }),
  )
  await page.route(`**/api/v1/operations/${hiddenOperationId}*`, (route) =>
    route.fulfill({
      status: 404,
      json: {
        error: 'not-found',
        cause: 'operation was not found',
        retryable: false,
        requestId: 'req-hidden-operation',
      },
    }),
  )
  await page.route('**/api/v1/operation-campaigns*', (route) =>
    route.fulfill({ json: { items: [], nextCursor: null } }),
  )
  await page.route('**/api/v1/operation-schedules*', (route) =>
    route.fulfill({ json: { items: [], nextCursor: null } }),
  )

  await page.goto('/devices')
  await page
    .getByRole('link', { name: 'Activity', exact: true })
    .first()
    .click()
  const operation = page.locator(
    `a[href="/activity/operations/${visibleOperationId}"]`,
  )
  await expect(operation).toContainText('homebrew/core/tree')
  await expect(page.locator(`a[href*="${hiddenOperationId}"]`)).toHaveCount(0)
  await operation.click()
  await expect(
    page.locator(`a[href*="${visibleEndpointId}"]`).first(),
  ).toBeVisible()

  await page.goto(`/activity/operations/${hiddenOperationId}`)
  await expect(
    page.getByText('Operation not found', { exact: true }),
  ).toBeVisible()
  await expect(page.locator(`a[href*="${visibleEndpointId}"]`)).toHaveCount(0)
})

test('scoped operator reaches signed packages and sees assigned Macs without fleet controls', async ({
  page,
}) => {
  const visibleItemId = '66666666-6666-4666-8666-666666666661'
  const fleetReads = []
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (
      path.startsWith(
        `/api/v1/mdm/package-catalogue/items/${visibleItemId}/`,
      ) &&
      /\/(assignments|self-service-offers)$/u.test(path)
    )
      fleetReads.push(path)
  })
  const revisionId = '66666666-6666-4666-8666-666666666663'
  const visibleMacId = '66666666-6666-4666-8666-666666666664'

  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333333',
        displayName: 'Scoped operator',
        role: 'operator',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: roles.operator,
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  const visibleItem = {
    id: visibleItemId,
    displayName: 'Offered Studio',
    installerIdentifier: 'com.example.offered.pkg',
    publisherTeamId: 'EXAMPLE001',
    targetBundleIdentifier: 'com.example.offered',
    targetVersionField: 'CFBundleShortVersionString',
    activeRevision: {
      id: revisionId,
      number: 1,
      targetVersion: '1.2.3',
      packageSha256: 'a'.repeat(64),
      minimumMacOS: null,
      minimumMacOSSource: null,
    },
    createdAt: at,
    retiredAt: null,
    deliveryRoute: 'command',
    patcherLabel: null,
  }
  await page.route('**/api/v1/mdm/package-catalogue', (route) =>
    route.fulfill({
      json: {
        admission: {
          state: 'available',
          publisherTeams: ['EXAMPLE001'],
          maxPackageBytes: 1048576,
        },
        items: [visibleItem],
        truncated: false,
        curatedTitles: [],
      },
    }),
  )
  await page.route(
    `**/api/v1/mdm/package-catalogue/items/${visibleItemId}`,
    (route) =>
      route.fulfill({
        json: {
          item: visibleItem,
          revisions: [
            {
              id: revisionId,
              itemId: visibleItemId,
              number: 1,
              packageSha256: 'a'.repeat(64),
              packageSize: 1024,
              installerVersion: '1.2.3',
              minimumMacOS: null,
              minimumMacOSSource: null,
              targetVersion: '1.2.3',
              signer: {
                teamId: 'EXAMPLE001',
                commonName: 'Developer ID Installer: Example',
                leafSha256: 'b'.repeat(64),
              },
              verification: {
                tocChecksum: 'sha256',
                policyVersion: '1',
                verifierVersion: '1',
                verifiedAt: at,
                revocation: 'not-checked',
                signingTime: 'not-asserted',
              },
              admittedAt: at,
              admittedByUserId: '33333333-3333-4333-8333-333333333331',
              approval: {
                at,
                byUserId: '33333333-3333-4333-8333-333333333331',
              },
              active: true,
              retiredAt: null,
              sourceUrl: null,
            },
          ],
          nextRevisionsBefore: null,
          promotions: [],
          promotionsTruncated: false,
        },
      }),
  )
  await page.route(
    `**/api/v1/mdm/package-catalogue/items/${visibleItemId}/assignment-status`,
    (route) =>
      route.fulfill({
        json: {
          itemId: visibleItemId,
          delivery: 'available',
          targets: [
            {
              enrolmentId: visibleMacId,
              assignmentIds: ['66666666-6666-4666-8666-666666666662'],
              desired: {
                revisionId,
                revisionNumber: 1,
                targetVersion: '1.2.3',
              },
              state: 'verified',
              verifiedBy: 'inventory',
              ineligibleReason: null,
              observation: {
                state: 'reported',
                version: '1.2.3',
                observedAt: at,
              },
              latestAttempt: null,
              desiredAttempts: 0,
              retryable: false,
            },
          ],
          nextAfter: null,
        },
      }),
  )

  await page.goto('/devices')
  await page.getByRole('link', { name: 'Software', exact: true }).click()
  await expect(page).toHaveURL(/\/library\/signed-packages$/u)
  await expect(page.getByRole('link', { name: 'Offered Studio' })).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Add a catalogue item' }),
  ).toHaveCount(0)
  await expect(page.locator('body')).not.toContainText('Hidden Package')

  await page.getByRole('link', { name: 'Offered Studio' }).click()
  const recordViews = page.getByRole('navigation', {
    name: 'Signed package record',
  })
  await expect(recordViews).toBeVisible()
  await expect(
    recordViews.getByRole('link', { name: 'Assignments', exact: true }),
  ).toHaveCount(0)
  await expect(
    recordViews.getByRole('link', { name: 'Self-service', exact: true }),
  ).toHaveCount(0)
  await recordViews
    .getByRole('link', { name: 'Revisions', exact: true })
    .click()
  await expect(page).toHaveURL(/#signed-package-revisions$/u)
  await expect(
    page.getByRole('heading', { name: 'Package revisions', exact: true }),
  ).toBeInViewport()
  await recordViews
    .getByRole('link', { name: 'Delivery results', exact: true })
    .click()
  await expect(page).toHaveURL(/#signed-package-results$/u)
  await expect(
    page.getByRole('heading', { name: 'Delivery results on assigned Macs' }),
  ).toBeInViewport()
  await page.reload()
  await expect(page).toHaveURL(/#signed-package-results$/u)
  await expect(
    page.getByRole('table', {
      name: 'Status of Offered Studio on assigned Macs',
    }),
  ).toContainText(visibleMacId)
  await expect(page.getByRole('button', { name: 'Rename item' })).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Refresh assignments' }),
  ).toBeVisible()
  await expect(
    page.getByRole('form', { name: 'Assign Offered Studio' }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Assign', exact: true }),
  ).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Reconcile now' })).toHaveCount(
    0,
  )

  expect(fleetReads).toEqual([])
})

test('scoped office operator opens Library > Scripts, sees approved revision without body or lab group, and runs on office Mac', async ({
  page,
}) => {
  const approvedScriptId = '66666666-6666-4666-8666-666666666661'
  const draftScriptId = '66666666-6666-4666-8666-666666666662'
  const officeMacId = '66666666-6666-4666-8666-666666666663'

  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      headers: {
        'Set-Cookie':
          '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
      },
      json: {
        authenticated: true,
        userId: '33333333-3333-4333-8333-333333333333',
        displayName: 'Office operator',
        role: 'operator',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: roles.operator,
        idleExpiresAt: '2099-12-10T12:00:00Z',
        absoluteExpiresAt: '2099-12-10T12:00:00Z',
      },
    }),
  )
  const approvedSummary = {
    id: approvedScriptId,
    name: 'Check Disk Space',
    description: 'Approved in lab, runnable on office Macs',
    latestRevision: 1,
    interpreter: 'zsh',
    executionContext: 'root',
    createdAt: at,
    archivedAt: null,
    assignments: 0,
    runs: 1,
    failedRuns: 0,
    latestRevisionApproved: true,
  }
  await page.route('**/api/v1/scripts', (route) => {
    if (route.request().method() === 'POST') {
      return route.fulfill({
        status: 403,
        json: {
          error: 'forbidden',
          cause: 'fleet-wide scripts.manage is required',
          retryable: false,
          requestId: 'req-script-create-denied',
        },
      })
    }
    return route.fulfill({ json: { items: [approvedSummary] } })
  })
  await page.route(`**/api/v1/scripts/${approvedScriptId}`, (route) =>
    route.fulfill({
      json: {
        ...approvedSummary,
        revisions: [
          {
            revision: 1,
            createdAt: at,
            interpreter: 'zsh',
            executionContext: 'root',
            parameters: [{ name: 'PARAM_MODE', value: 'check' }],
            timeoutMilliseconds: 30000,
            outputBytesPerStream: 4096,
          },
        ],
        assignmentList: [],
        previousAssignments: [],
        agentUpdateNeeded: 0,
        waitingForRoom: 0,
      },
    }),
  )
  await page.route(`**/api/v1/scripts/${draftScriptId}`, (route) =>
    route.fulfill({
      status: 404,
      json: {
        error: 'not-found',
        cause: 'managed script is unavailable',
        retryable: false,
        requestId: 'req-draft-hidden',
      },
    }),
  )
  await page.route(`**/api/v1/scripts/${approvedScriptId}/runs*`, (route) => {
    if (route.request().method() === 'POST') {
      return route.fulfill({
        status: 201,
        json: {
          requests: [
            {
              id: '66666666-6666-4666-8666-666666666669',
              deviceId: officeMacId,
              scriptRevision: 1,
              expiresAt: '2099-12-10T12:00:00Z',
              agentUpdateNeeded: false,
            },
          ],
        },
      })
    }
    return route.fulfill({
      json: { items: [], waitingForUser: [], closedRequests: [] },
    })
  })
  await page.route(
    `**/api/v1/scripts/${approvedScriptId}/scheduled-runs*`,
    (route) => route.fulfill({ json: { items: [] } }),
  )
  await page.route('**/api/v1/devices?*', (route) => {
    const base = structuredClone(consoleAnswer('/api/v1/devices'))
    const sample = base.items[0]
    return route.fulfill({
      json: {
        ...base,
        items: [
          {
            ...sample,
            id: officeMacId,
            name: 'Office Mac',
            deviceName: 'Office Mac',
            platform: 'macos',
            authorityStatus: 'active',
          },
        ],
        nextCursor: null,
      },
    })
  })
  await page.route('**/api/v1/device-groups*', (route) =>
    route.fulfill({ json: { items: [], nextCursor: null } }),
  )

  await page.goto('/devices')
  await page.getByRole('link', { name: 'Software', exact: true }).click()
  await expect(page).toHaveURL(/\/library\/signed-packages$/u)
  await page.getByRole('link', { name: 'Configuration', exact: true }).click()
  await expect(page).toHaveURL(/\/library\/scripts$/u)
  await page
    .getByRole('navigation', { name: 'Configuration navigation' })
    .getByRole('link', { name: 'Scripts and checks', exact: true })
    .click()
  await expect(page).toHaveURL(/\/library\/scripts$/u)
  await expect(page.locator('body')).toContainText('Check Disk Space')
  await expect(page.locator('body')).not.toContainText('Secret Lab Group')
  await expect(page.getByRole('button', { name: 'Upload script' })).toHaveCount(
    0,
  )

  await page.getByRole('link', { name: /Check Disk Space/u }).click()
  await expect(
    page.getByRole('heading', { name: 'Check Disk Space' }),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: 'Run now' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'New revision' })).toHaveCount(
    0,
  )
  await expect(page.getByRole('button', { name: 'Archive' })).toHaveCount(0)
  await expect(page.locator('body')).not.toContainText('Secret Lab Group')
  await expect(page.locator('body')).not.toContainText('SECRET-LAB-SCRIPT-BODY')

  await page.getByRole('button', { name: 'Run now' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Office Mac')
  await expect(dialog).not.toContainText('Lab Mac')

  const office = dialog.getByRole('checkbox', {
    name: 'Select Office Mac',
    exact: true,
  })
  await office.check()
  await expect(office).toBeChecked()
  const sent = page.waitForRequest(
    (request) =>
      request.method() === 'POST' &&
      request.url().endsWith(`/scripts/${approvedScriptId}/runs`),
  )
  await dialog.getByRole('button', { name: 'Run now (1)' }).click()
  expect((await sent).postDataJSON()).toEqual({
    deviceIds: [officeMacId],
    approvedRevision: 1,
  })
  await expect(dialog).toHaveCount(0)
  await expect(
    page.getByRole('heading', { name: 'Run now receipts' }),
  ).toBeVisible()

  const [draftStatus, createStatus] = await page.evaluate(
    async ({ draftId }) => {
      const headers = {
        'Sec-Fetch-Site': 'same-origin',
        'Sec-Fetch-Mode': 'cors',
      }
      const draftRes = await fetch(`/api/v1/scripts/${draftId}`, { headers })
      const createRes = await fetch('/api/v1/scripts', {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: '{}',
      })
      return [draftRes.status, createRes.status]
    },
    { draftId: draftScriptId },
  )
  expect(draftStatus).toBe(404)
  expect(createStatus).toBe(403)
})

for (const [href, name] of [
  ['/software', 'Fleet packages'],
  ['/compliance/os-updates', 'Enforce-latest cohorts'],
]) {
  for (const [width, height, theme] of [
    [1280, 800, 'dark'],
    [1440, 900, 'light'],
  ]) {
    test(`populated ${name} fits the laptop at ${width}`, async ({ page }) => {
      await page.setViewportSize({ width, height })
      await page.emulateMedia({ colorScheme: theme })
      await page.goto(href)
      const table = page.getByRole('table', { name, exact: true })
      const row = table
        .locator('tbody tr')
        .filter({ has: page.locator('td:nth-child(2)') })
        .first()
      await expect(row).toBeVisible()
      await page.evaluate(() => document.fonts.ready)
      const layout = await row.evaluate((element) => {
        const bounds = element.getBoundingClientRect()
        const viewport = element.closest('[data-slot="table-container"]')
        return {
          first: bounds.top,
          clipped: viewport.scrollWidth - viewport.clientWidth,
        }
      })
      expect.soft(layout.first).toBeLessThanOrEqual(width === 1440 ? 200 : 220)
      expect(layout.clipped).toBe(0)
    })
  }
}

for (const [href, caption] of [
  ['/devices', 'All devices'],
  ['/devices/enrolment/automated', 'ADE device records'],
  ['/devices/enrolment/migration', 'Open migration waves'],
  ['/library/apps', 'Recorded assets for Unnamed Apps and Books location'],
  [
    '/compliance/macos-baseline',
    'Baseline drift: devices passing, failing and unknown per rule',
  ],
  ['/activity', 'Recorded operations'],
]) {
  test(`Comfortable keeps ${caption} above the fold without shrinking rows`, async ({
    page,
  }) => {
    await page.addInitScript(
      (id) =>
        localStorage.setItem(`brewmdm.console.density.v1:${id}`, 'comfortable'),
      userId,
    )
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(href)
    const row = page
      .getByRole('table', { name: caption, exact: true })
      .locator('tbody tr')
      .filter({ has: page.locator('td:nth-child(2)') })
      .first()
    await expect(row).toBeVisible()
    await expect(page.locator('html')).toHaveAttribute(
      'data-density',
      'comfortable',
    )
    await page.evaluate(() => document.fonts.ready)
    for (const [width, height, limit] of [
      [1440, 900, 200],
      [1280, 800, 220],
    ]) {
      await page.setViewportSize({ width, height })
      const bounds = await row.boundingBox()
      expect.soft(bounds.y, caption + ' at ' + width).toBeLessThanOrEqual(limit)
      expect.soft(bounds.height).toBeGreaterThanOrEqual(44)
      await expect(page.getByRole('heading', { level: 1 })).toBeInViewport({
        ratio: 0.99,
      })
    }
  })
}
