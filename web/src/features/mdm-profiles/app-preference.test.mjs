import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const endpoint = '/api/v1/mdm/profile-editors/custom-preferences'
const fixture = '/src/features/mdm-profiles/app-preference.fixture.html'

async function withEditor(exercise) {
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
      timeout: 15_000,
    })
    const page = await browser.newPage({ serviceWorkers: 'block' })
    let submitted
    let submittedBody
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (url.pathname === endpoint && request.method() === 'POST') {
        submitted = request.postDataJSON()
        submittedBody = request.postData()
        return route.fulfill({
          status: 202,
          json: {
            domain: submitted.domain,
            assignment: {
              id: '22222222-2222-4222-8222-222222222222',
              profileId: '33333333-3333-4333-8333-333333333333',
              profileIdentifier: submitted.profileIdentifier,
              profileUuid: '44444444-4444-4444-8444-444444444444',
              displayName: submitted.displayName,
              commandUuid: '55555555-5555-4555-8555-555555555555',
              payloadTypes: [submitted.domain],
              source: 'raw_upload',
              requestedAt: '2030-01-02T03:04:05Z',
            },
          },
        })
      }
      if (!/^\/api(?:\/|$)/u.test(url.pathname) && request.method() === 'GET')
        return route.continue()
      return route.abort()
    })
    await page.goto(`${origin}${fixture}`)
    await page.evaluate(() => {
      document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
    })
    await expect(page.getByLabel('Preference values (JSON)')).toBeVisible()
    await exercise(
      page,
      () => submitted,
      () => submittedBody,
    )
  } finally {
    try {
      await browser?.close()
    } finally {
      await server.close()
    }
  }
}

const saveButton = (page) =>
  page.getByRole('button', { name: 'Save and assign custom preference domain' })

test(
  'manifest controls send only configured homepage values to the existing writer',
  { timeout: 60_000 },
  () =>
    withEditor(async (page, submitted) => {
      await page
        .getByLabel('Preference source')
        .selectOption({ label: 'Firefox homepage' })
      await expect(page.getByLabel('Preference domain')).toHaveValue(
        'org.mozilla.firefox',
      )
      await expect(page.getByLabel('Preference domain')).not.toBeEditable()
      const identifier = page.getByLabel('Custom preference profile identifier')
      const confirmEnabled = page.getByRole('checkbox', {
        name: /Firefox enterprise policies are already enabled/u,
      })
      await expect(identifier).toBeDisabled()
      await expect(page.getByLabel('URL', { exact: true })).toBeDisabled()
      await expect(confirmEnabled).not.toBeChecked()
      await confirmEnabled.check()
      await identifier.fill('com.example.homepage')
      await page
        .getByLabel('Custom preference display name')
        .fill('Example homepage')
      const save = saveButton(page)
      await expect(save).toBeDisabled()
      const startPage = page.getByLabel('Start Page')
      await expect(
        startPage.locator('option').filter({ hasText: 'Previous Session' }),
      ).toHaveCount(1)
      await expect(startPage).toHaveValue('')
      await page
        .getByLabel('URL', { exact: true })
        .fill('https://home.example.test')
      await page.getByRole('button', { name: 'Add additional page' }).click()
      await expect(save).toBeDisabled()
      await page
        .getByLabel('Additional page 1')
        .fill('https://additional.example.test')
      await page.getByLabel('Locked', { exact: true }).selectOption('false')
      await expect(save).toBeEnabled()
      await confirmEnabled.uncheck()
      await expect(save).toBeDisabled()
      await confirmEnabled.check()
      const changeTarget = page.getByRole('button', {
        name: 'Change fixture target',
      })
      await changeTarget.click()
      await expect(identifier).toHaveValue('com.example.homepage')
      await expect(confirmEnabled).not.toBeChecked()
      await expect(save).toBeDisabled()
      assert.equal(submitted(), undefined)
      await confirmEnabled.check()
      await expect(save).toBeEnabled()
      await changeTarget.click()
      await expect(confirmEnabled).not.toBeChecked()
      await expect(save).toBeDisabled()
      await confirmEnabled.check()
      await save.click()
      await expect(page.getByRole('status')).toContainText(
        'Device effect remains pending',
      )
      assert.deepEqual(submitted(), {
        enrolmentId: '11111111-1111-4111-8111-111111111111',
        displayName: 'Example homepage',
        profileIdentifier: 'com.example.homepage',
        domain: 'org.mozilla.firefox',
        values: {
          Homepage: {
            URL: 'https://home.example.test',
            Additional: ['https://additional.example.test'],
            Locked: false,
          },
        },
      })
      await expect(confirmEnabled).not.toBeChecked()
      await page
        .getByLabel('Preference source')
        .selectOption({ label: 'Manual JSON' })
      await expect(page.getByLabel('Preference values (JSON)')).toBeEditable()
    }),
)

test(
  'the OneDrive form sends explicit typed settings through the existing writer',
  { timeout: 60_000 },
  () =>
    withEditor(async (page, submitted) => {
      const source = page.getByLabel('Preference source')
      await expect(
        source.locator('option[value="SupportCompanion"]'),
      ).toHaveCount(0)
      await source.selectOption('com.microsoft.OneDrive')
      await expect(page.getByLabel('Preference domain')).toHaveValue(
        'com.microsoft.OneDrive',
      )
      await expect(page.getByLabel('Preference domain')).not.toBeEditable()
      await page
        .getByLabel('Custom preference profile identifier')
        .fill('com.example.onedrive-settings')
      await page
        .getByLabel('Custom preference display name')
        .fill('Example OneDrive settings')
      const save = saveButton(page)
      await expect(save).toBeDisabled()
      const add = page.getByLabel('Add setting', { exact: true })
      await expect(add.locator('option[value="PayloadType"]')).toHaveCount(0)
      await add.selectOption('DisablePersonalSync')
      await expect(
        page.getByText(
          'Prevents users from adding or syncing personal accounts.',
          { exact: false },
        ),
      ).toBeVisible()
      await expect(
        page.getByText('Default: true', { exact: false }),
      ).toBeVisible()
      await expect(save).toBeDisabled()
      await page
        .getByLabel('Disable Personal Accounts', { exact: true })
        .selectOption('false')
      await add.selectOption('KFMBlockOptIn')
      await page
        .getByLabel('Block Folder Backup', { exact: true })
        .selectOption({ label: 'Block Folder Backup' })
      await add.selectOption('EnableODIgnore')
      await page
        .getByRole('group', { name: 'Excluded File Names' })
        .getByRole('button', { name: 'Add item' })
        .click()
      await expect(save).toBeDisabled()
      await page.getByLabel('Keyword', { exact: true }).fill('*.example')
      await add.selectOption('AllowTenantList')
      await page
        .getByRole('group', { name: 'Allowed Tenants' })
        .getByRole('button', { name: 'Add entry' })
        .click()
      await page
        .getByLabel('Tenant ID', { exact: true })
        .fill('00000000-0000-4000-8000-000000000001')
      await page.getByLabel('Allow', { exact: true }).selectOption('true')
      await save.click()
      await expect(page.getByRole('status')).toContainText(
        'Device effect remains pending',
      )
      assert.deepEqual(submitted(), {
        enrolmentId: '11111111-1111-4111-8111-111111111111',
        displayName: 'Example OneDrive settings',
        profileIdentifier: 'com.example.onedrive-settings',
        domain: 'com.microsoft.OneDrive',
        values: {
          DisablePersonalSync: false,
          KFMBlockOptIn: 1,
          EnableODIgnore: ['*.example'],
          AllowTenantList: { '00000000-0000-4000-8000-000000000001': true },
        },
      })
    }),
)

test(
  'the Mac App Store OneDrive form uses its own domain and preserves typed values',
  { timeout: 60_000 },
  () =>
    withEditor(async (page, submitted) => {
      await page
        .getByLabel('Preference source')
        .selectOption('com.microsoft.OneDrive-mac')
      await expect(page.getByLabel('Preference domain')).toHaveValue(
        'com.microsoft.OneDrive-mac',
      )
      await page
        .getByLabel('Custom preference profile identifier')
        .fill('com.example.onedrive-store')
      await page
        .getByLabel('Custom preference display name')
        .fill('Example OneDrive for Mac App Store')
      const choices = page.getByLabel('Add setting', { exact: true })
      await expect(
        choices.locator('option[value="KFMBlockOptIn"]'),
      ).toHaveCount(0)
      await choices.selectOption('DisableFirstDeleteDialog')
      const reminder = page.getByLabel('Disable First Delete Dialog', {
        exact: true,
      })
      await expect(reminder).toHaveValue('')
      await expect(reminder).toHaveAccessibleDescription(
        /Minimum: 0\. Maximum: 1\./u,
      )
      const save = saveButton(page)
      await reminder.fill('2')
      await expect(save).toBeDisabled()
      await reminder.fill('1')

      await choices.selectOption('DefaultFolder')
      const folder = page.getByRole('group', {
        name: 'Default Folder Location',
      })
      const folderFields = folder.getByLabel('Add setting', { exact: true })
      await folderFields.selectOption('Path')
      await folder.getByLabel('Path', { exact: true }).fill('~/Example')
      await folderFields.selectOption('TenantId')
      await folder
        .getByLabel('Tenant ID', { exact: true })
        .fill('00000000-0000-4000-8000-000000000001')
      assert.equal(submitted(), undefined)
      await save.click()
      await expect(page.getByRole('status')).toContainText(
        'Device effect remains pending',
      )
      assert.equal(submitted()?.domain, 'com.microsoft.OneDrive-mac')
      assert.deepEqual(submitted()?.values, {
        DisableFirstDeleteDialog: 1,
        DefaultFolder: {
          Path: '~/Example',
          TenantId: '00000000-0000-4000-8000-000000000001',
        },
      })
    }),
)

test(
  'a catalogue real setting honours integer-encoded bounds and submits a real',
  { timeout: 60_000 },
  () =>
    withEditor(async (page, submitted, submittedBody) => {
      await page
        .getByLabel('Preference source')
        .selectOption('com.twocanoes.xcreds')
      await expect(page.getByLabel('Preference domain')).toHaveValue(
        'com.twocanoes.xcreds',
      )
      await page
        .getByLabel('Custom preference profile identifier')
        .fill('com.example.login-appearance')
      await page
        .getByLabel('Custom preference display name')
        .fill('Example login appearance')
      await page
        .getByLabel('Add setting', { exact: true })
        .selectOption('loginWindowBackgroundImageAlpha')
      const alpha = page.getByLabel('Login Window Background Image Alpha', {
        exact: true,
      })
      const save = saveButton(page)
      await alpha.fill('0')
      await expect(save).toBeEnabled()
      await alpha.fill('-1')
      await expect(save, 'alpha below the manifest minimum').toBeDisabled()
      await alpha.fill('2')
      await expect(save, 'alpha above the manifest maximum').toBeDisabled()
      assert.equal(submitted(), undefined)
      await expect(alpha).toHaveAccessibleDescription(
        /Minimum: 0\. Maximum: 1\./u,
      )

      await alpha.fill('1')
      await expect(save).toBeEnabled()
      await save.click()
      await expect(page.getByRole('status')).toContainText(
        'Device effect remains pending',
      )
      assert.deepEqual(submitted()?.values, {
        loginWindowBackgroundImageAlpha: 1,
      })
      // JSON parsing loses the real marker the writer uses to choose plist type.
      assert.match(
        submittedBody(),
        /"loginWindowBackgroundImageAlpha"\s*:\s*1\.0\s*\}/u,
      )
    }),
)

test(
  'an inverted catalogue boolean saves the labelled choice and keeps its default',
  { timeout: 60_000 },
  () =>
    withEditor(async (page, submitted) => {
      await page
        .getByLabel('Preference source')
        .selectOption('com.agilebits.onepassword7')
      await expect(page.getByLabel('Preference domain')).toHaveValue(
        'com.agilebits.onepassword7',
      )
      await page
        .getByLabel('Custom preference profile identifier')
        .fill('com.example.prompt-settings')
      await page
        .getByLabel('Custom preference display name')
        .fill('Example prompt settings')
      await page
        .getByLabel('Add setting', { exact: true })
        .selectOption('OPPreferencesWhatsNewDialogDisabled')
      const prompt = page.getByLabel("What's New Prompt", { exact: true })
      const save = saveButton(page)
      await expect(prompt.locator('option:checked')).toHaveText(
        'Choose a value',
      )
      await expect(save).toBeDisabled()
      assert.equal(submitted(), undefined)

      await prompt.selectOption({ label: 'Yes' })
      await save.click()
      await expect(page.getByRole('status')).toContainText(
        'Device effect remains pending',
      )
      assert.deepEqual(
        submitted()?.values,
        { OPPreferencesWhatsNewDialogDisabled: false },
        'Yes enables the prompt by writing Disabled=false',
      )

      await prompt.selectOption({ label: 'No' })
      await save.click()
      await expect(page.getByRole('status')).toContainText(
        'Device effect remains pending',
      )
      assert.deepEqual(submitted()?.values, {
        OPPreferencesWhatsNewDialogDisabled: true,
      })

      await expect(prompt).toHaveAccessibleDescription(/Default: No\./u)
      await prompt.selectOption({ label: 'Yes' })
      await page
        .getByRole('button', { name: 'Use default', exact: true })
        .click()
      await expect(prompt.locator('option:checked')).toHaveText('No')
    }),
)

test(
  'a direct catalogue boolean saves Yes as true and No as false',
  { timeout: 60_000 },
  () =>
    withEditor(async (page, submitted) => {
      await page
        .getByLabel('Preference source')
        .selectOption('corp.sap.privileges')
      await expect(page.getByLabel('Preference domain')).toHaveValue(
        'corp.sap.privileges',
      )
      await page
        .getByLabel('Custom preference profile identifier')
        .fill('com.example.window-settings')
      await page
        .getByLabel('Custom preference display name')
        .fill('Example window settings')
      await page
        .getByLabel('Add setting', { exact: true })
        .selectOption('HideOtherWindows')
      const hide = page.getByLabel('Hide Other Windows', { exact: true })
      const save = saveButton(page)
      await expect(save).toBeDisabled()
      assert.equal(submitted(), undefined)

      for (const [label, value] of [
        ['Yes', true],
        ['No', false],
      ]) {
        await hide.selectOption({ label })
        await save.click()
        await expect(page.getByRole('status')).toContainText(
          'Device effect remains pending',
        )
        assert.deepEqual(
          submitted()?.values,
          { HideOtherWindows: value },
          `${label} writes HideOtherWindows=${value}`,
        )
      }

      await expect(hide).toHaveAccessibleDescription(/Default: false\./u)
      await hide.selectOption({ label: 'Yes' })
      await page
        .getByRole('button', { name: 'Use default', exact: true })
        .click()
      await expect(hide.locator('option:checked')).toHaveText('No')
    }),
)
