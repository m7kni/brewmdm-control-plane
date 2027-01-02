import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import mdmEnrolmentDetail from '../../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json' with { type: 'json' }

const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
const profileDetail =
  '/library/configuration/profile/55555555-5555-4555-8555-555555555555'
const declarationDetail =
  '/library/configuration/declaration/11111111-1111-4111-8111-111111111111'

async function withEvidence(state, run, theme, contextOptions = {}) {
  const server = await createServer({
    server: { host: '127.0.0.1', port: 0, hmr: false },
  })
  try {
    await server.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    try {
      const page = await browser.newPage({
        ...contextOptions,
        serviceWorkers: 'block',
      })
      await page.addInitScript((detail) => {
        window.mdmEnrolmentDetail = detail
      }, mdmEnrolmentDetail)
      await page.goto(
        `${server.resolvedUrls.local[0]}src/features/mdm-configuration/delivery-evidence.fixture.html?state=${state}`,
      )
      if (theme) {
        await page.addStyleTag({ url: '/src/style.css?direct' })
        await page.evaluate(
          (value) => (document.documentElement.dataset.theme = value),
          theme,
        )
      }
      if (state.startsWith('effective-')) {
        await run({ page })
        return
      }
      const name =
        state === 'profile-download'
          ? 'Screen capture'
          : state.startsWith('profile')
            ? 'Legacy VPN'
            : state.startsWith('declaration-tv-')
              ? 'com.example.act.eng'
              : 'com.example.screenshare.host'
      await page
        .getByRole('link', { name: `Delivery evidence for ${name}` })
        .click()
      await run({
        page,
        filter: page.getByLabel('Device report state'),
        table: page.getByRole('table', {
          name: 'Per-enrolment delivery evidence',
        }),
      })
    } finally {
      await browser.close()
    }
  } finally {
    await server.close()
  }
}

for (const state of ['populated', 'profile']) {
  test(
    `the Library delivery evidence action goes straight to the ${state === 'profile' ? 'profile' : 'declaration'} results`,
    { timeout: 60_000 },
    () =>
      withEvidence(state, async ({ page }) => {
        const evidence = page.getByRole('region', {
          name: 'Per-device delivery evidence',
        })
        await expect(evidence).toBeFocused()
        await expect(evidence).toBeInViewport()
      }),
  )
}

for (const theme of ['light', 'dark'])
  test(
    'the library evidence link lets operators isolate an invalid report without losing its sources in ' +
      theme,
    { timeout: 60_000 },
    () =>
      withEvidence(
        'populated',
        async ({ filter, page, table }) => {
          await filter.selectOption('invalid', { timeout: 5_000 })
          const refused = table.getByRole('row').filter({ hasText: id(1) })
          await expect(refused).toContainText(
            'fixture-refusal: Setting refused [key: Setting]',
          )
          await expect(
            refused.getByRole('link', { name: 'Fixture test device' }),
          ).toHaveAttribute(
            'href',
            `/devices/enrolments/${id(1)}?${new URLSearchParams({
              tab: 'configuration',
              section: 'declarations',
              returnTo: `${declarationDetail}?reportState=invalid#delivery-evidence`,
            })}`,
          )
          await expect(
            refused
              .getByRole('cell', { name: /Assigned directly/u })
              .locator('time'),
          ).toHaveAttribute('datetime', '2026-10-13T07:00:00.000Z')
          await expect(
            refused
              .getByRole('cell', { name: /Intended revision sent/u })
              .locator('time'),
          ).toHaveAttribute('datetime', '2026-10-13T09:00:00.000Z')
          await expect(
            refused
              .getByRole('cell', { name: /Setting refused/u })
              .locator('time'),
          ).toHaveAttribute('datetime', '2026-10-14T07:00:00.000Z')
          await expect(
            refused
              .getByText('Last full report', { exact: true })
              .locator('..')
              .locator('time'),
          ).toHaveAttribute('datetime', '2026-10-14T06:00:00.000Z')
          await expect(
            table.getByRole('row').filter({ hasText: id(2) }),
          ).toHaveCount(0)
          await refused
            .getByRole('link', { name: 'Fixture test device' })
            .click()
          await expect(
            page.getByText('Fixture device tab: configuration'),
          ).toBeVisible()
          await page
            .getByRole('link', { name: 'Activity', exact: true })
            .click()
          await expect(
            page.getByText('Fixture device tab: activity'),
          ).toBeVisible()
          await page.getByRole('link', { name: 'Back to results' }).click()
          await expect(
            page.getByRole('region', { name: 'Per-device delivery evidence' }),
          ).toBeFocused()
          await expect(filter).toHaveValue('invalid')
          await expect(refused).toBeVisible()
          await expect(
            table.getByRole('row').filter({ hasText: id(3) }),
          ).toHaveCount(0)
          await filter.selectOption('unreported')
          const unreported = table.getByRole('row').filter({ hasText: id(3) })
          await expect(unreported).toContainText(
            'Not reported for this declaration',
          )
          await expect(
            unreported.getByRole('cell', { name: /Different revision sent/u }),
          ).toContainText(id(9))
          await expect(
            table.getByRole('row').filter({ hasText: id(1) }),
          ).toHaveCount(0)
          await filter.selectOption('')
          await expect(
            table.getByRole('row').filter({ hasText: id(2) }),
          ).toContainText(`revision ${id(9)}`)
        },
        theme,
      ),
  )

test(
  'a report matching the evidence read is not presented as matching a different library revision',
  { timeout: 60_000 },
  () =>
    withEvidence('different-revision', async ({ filter, table }) => {
      await filter.selectOption('matched')
      await expect(filter.locator('option:checked')).toHaveText(
        'Matches evidence revision',
      )
      const row = table.getByRole('row').filter({ hasText: id(1) })
      const report = row.getByRole('cell', { name: /active, valid/u })
      await expect(report).toContainText(`revision ${id(9)}`)
      await expect(report).toContainText('Not the library revision')
      await expect(report.locator('time')).toHaveAttribute(
        'datetime',
        '2026-10-14T07:00:00.000Z',
      )
      await expect(
        row
          .getByRole('cell', { name: /No payload send recorded/u })
          .locator('time'),
      ).toHaveCount(0)
    }),
)

test(
  'a successful empty declaration read reports zero returned targets',
  { timeout: 60_000 },
  () =>
    withEvidence('empty', async ({ page, filter }) => {
      await expect(
        page.getByText('Showing 0 of 0 returned targets.'),
      ).toBeVisible()
      await expect(
        page.getByText('No declaration assignments were returned.'),
      ).toBeVisible()
      await expect(filter).toBeDisabled()
      await expect(page.getByRole('alert')).toHaveCount(0)
    }),
)

test(
  'a refused refresh clears previous rows without saying the declaration has no targets',
  { timeout: 60_000 },
  () =>
    withEvidence('refused', async ({ page, table }) => {
      await expect(
        table.getByRole('row').filter({ hasText: id(1) }),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Refresh evidence' }).click()
      await expect(page.getByRole('alert')).toContainText(
        'This session is not permitted to read declaration delivery evidence.',
      )
      await expect(table).toHaveCount(0)
      await expect(
        page.getByText('No declaration assignments were returned.'),
      ).toHaveCount(0)
      await page.getByRole('button', { name: 'Retry evidence read' }).click()
      await expect(
        table.getByRole('row').filter({ hasText: id(1) }),
      ).toBeVisible()
    }),
)

test(
  'zero matches in a partial read do not imply that other targets have no errors',
  { timeout: 60_000 },
  () =>
    withEvidence('partial', async ({ page, filter, table }) => {
      await filter.selectOption('invalid', { timeout: 5_000 })
      await expect(page.getByText(/Only the first 100 targets/u)).toBeVisible()
      await expect(
        page.getByText('Showing 0 of 1 returned targets.'),
      ).toBeVisible()
      await expect(
        page.getByText('No returned targets match this filter.'),
      ).toBeVisible()
      await filter.selectOption('stale-token')
      const stale = table.getByRole('row').filter({ hasText: id(2) })
      await expect(stale).toContainText(
        'the report does not match the current revision',
      )
      await expect(stale.getByRole('link')).toHaveCount(0)
    }),
)

async function openStandingEditor(page) {
  await page.getByText('Edit assignments', { exact: true }).click()
  const all = page.getByRole('checkbox', { name: 'All devices', exact: true })
  await expect(all).not.toBeChecked()
  await all.click()
  return {
    all,
    dialog: page.getByRole('dialog', { name: 'Assign to all devices' }),
  }
}

test(
  'a Library item can save a Mac-wide standing assignment and read its group overlap',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-assign', async ({ page }) => {
      const { all, dialog } = await openStandingEditor(page)
      const save = dialog.getByRole('button', {
        name: 'Save standing assignment',
      })
      await expect(save).toBeDisabled()
      const platforms = dialog.getByLabel('Eligible platforms')
      assert.deepEqual(
        await platforms
          .locator('option')
          .evaluateAll((options) => options.map((option) => option.value)),
        ['', 'supported', 'macos', 'ios'],
      )
      await platforms.selectOption('macos')
      await save.click()
      await expect(dialog).toBeHidden()
      await expect(all).toBeChecked()
      const overlaps = page.getByRole('status', {
        name: 'Overlapping settings',
      })
      await expect(overlaps).toContainText(
        `group assignment ${id(22)}, revision 2`,
      )
      await expect(overlaps).toContainText('This assignment: suppressed.')
      await expect(overlaps.getByRole('link', { name: id(1) })).toHaveAttribute(
        'href',
        `/devices/enrolments/${id(1)}?tab=configuration#effective-configuration`,
      )
    }),
)

test(
  'a declaration can be assigned to all devices with an excluded group and its overlap refreshed after evaluation',
  { timeout: 60_000 },
  () =>
    withEvidence('declaration-assign', async ({ page }) => {
      const { dialog } = await openStandingEditor(page)
      const save = dialog.getByRole('button', {
        name: 'Save standing assignment',
      })
      await expect(save).toBeDisabled()
      await dialog.getByLabel('Eligible platforms').selectOption('supported')
      await expect(
        dialog.getByRole('button', { name: 'Preview targets' }),
      ).toHaveCount(0)
      await dialog.getByRole('checkbox', { name: 'Fixture exceptions' }).check()
      await save.click()
      await expect(dialog).toBeHidden()
      await expect(page.getByText(/Standing assignment.*saved/u)).toBeVisible()
      const overlaps = page.getByRole('status', {
        name: 'Overlapping settings',
      })
      await expect(overlaps).toContainText('0 evaluated devices')
      await page
        .getByRole('button', { name: 'Refresh overlap evidence' })
        .click()
      await expect(overlaps).toContainText('1 evaluated device.')
      await expect(overlaps).toContainText('Group screen sharing')
      await expect(overlaps).toContainText('MaximumVirtualDisplays')
      await expect(overlaps.getByRole('link', { name: id(1) })).toHaveAttribute(
        'href',
        `/devices/enrolments/${id(1)}?tab=configuration#effective-configuration`,
      )
    }),
)

test(
  'the Library can save an Apple TV declaration scope without reporting delivery',
  { timeout: 60_000 },
  () =>
    withEvidence('declaration-tv-assign', async ({ page }) => {
      const { all, dialog } = await openStandingEditor(page)
      const platforms = dialog.getByLabel('Eligible platforms')
      await expect(platforms).toBeVisible()
      await expect(
        platforms.locator('option[value="tvos"]'),
        'the mounted declaration editor offers the explicit Apple TV scope',
      ).toHaveCount(1)
      await platforms.selectOption('tvos', { timeout: 5_000 })
      await expect(platforms.locator('option[value="watchos"]')).toHaveCount(1)
      await expect(platforms.locator('option[value="visionos"]')).toHaveCount(1)
      await dialog.getByRole('checkbox', { name: 'Fixture exceptions' }).check()
      await dialog
        .getByRole('button', { name: 'Save standing assignment' })
        .click()
      await expect(dialog).toBeHidden()
      await expect(all).toBeChecked()
      await page.getByRole('link', { name: '‹ Configuration' }).click()
      const row = page
        .getByRole('row')
        .filter({ hasText: 'com.example.act.eng' })
      await expect(row).toContainText('All devices (standing)')
      await expect(row).toContainText('0 assigned targets')
      await expect(row).toContainText('0 deployed, 0 pending, 0 failed')
      await row
        .getByRole('link', { name: 'com.example.act.eng', exact: true })
        .click()
      await page.getByText('Edit assignments', { exact: true }).click()
      await expect(all).toBeChecked()
      await expect(page.getByText(/Standing scope: Apple TV/u)).toBeVisible()
      await all.click()
      await expect(platforms.locator('option[value="watchos"]')).toBeAttached()
      await expect(platforms.locator('option[value="tvos"]')).toHaveCount(0)
    }),
)

for (const refused of [false, true]) {
  test(
    refused
      ? 'an ineligible declaration with a Mac cohort keeps the standing refusal'
      : 'the Library can save an Apple TV scope alongside an existing Mac cohort without reporting delivery',
    { timeout: 60_000 },
    () =>
      withEvidence(
        refused ? 'declaration-tv-cohort-refused' : 'declaration-tv-cohort',
        async ({ page }) => {
          await page.getByText('Edit assignments', { exact: true }).click()
          const macCohort = page.getByRole('checkbox', {
            name: 'All devices (macOS)',
            exact: true,
          })
          await expect(macCohort).toBeChecked()
          await expect(macCohort).toBeEnabled()
          const otherPlatforms = page.getByRole('checkbox', {
            name: 'Other platforms',
            exact: true,
          })
          await expect(
            otherPlatforms,
            'the Library offers a standing platform selector alongside the Mac cohort',
          ).toBeVisible()
          await expect(otherPlatforms).not.toBeChecked()
          await otherPlatforms.click()
          const dialog = page.getByRole('dialog', {
            name: 'Assign to all devices',
          })
          const platforms = dialog.getByLabel('Eligible platforms')
          await platforms.selectOption('tvos')
          await expect(platforms.locator('option[value="macos"]')).toHaveCount(
            0,
          )
          await expect(
            platforms.locator('option[value="supported"]'),
          ).toHaveCount(0)
          await dialog
            .getByRole('checkbox', { name: 'Fixture exceptions' })
            .check()
          await dialog
            .getByRole('button', { name: 'Save standing assignment' })
            .click()
          if (refused) {
            await expect(dialog.getByRole('alert')).toContainText(
              'This declaration refers to profile route configuration',
            )
            await expect(
              page.getByText(/Standing assignment.*saved/u),
            ).toHaveCount(0)
          } else {
            await expect(dialog).toBeHidden()
            await expect(
              page.getByText(/Standing scope: Apple TV/u),
            ).toBeVisible()
            await expect(
              page.getByText(/Devices are evaluated separately/u),
            ).toBeVisible()
            await page.getByRole('link', { name: '‹ Configuration' }).click()
            const row = page
              .getByRole('row')
              .filter({ hasText: 'com.example.act.eng' })
            await expect(row).toContainText('All devices (standing)')
            await page.getByRole('button', { name: 'Detail columns' }).click()
            await expect(row).toContainText('All devices (macOS)')
            await expect(row).toContainText('0 assigned targets')
            await expect(row).toContainText('0 deployed, 0 pending, 0 failed')
            await row
              .getByRole('link', { name: 'com.example.act.eng', exact: true })
              .click()
            await page.getByText('Edit assignments', { exact: true }).click()
            await expect(
              page.getByText(/Standing scope: Apple TV/u),
            ).toBeVisible()
            await expect(
              macCohort,
              'the existing Mac cohort stays editable after standing scope readback',
            ).toBeChecked()
            await expect(macCohort).toBeEnabled()
            await expect(otherPlatforms).toBeChecked()
            await otherPlatforms.click()
            await expect(
              platforms.locator('option[value="watchos"]'),
            ).toBeAttached()
            await expect(platforms.locator('option[value="tvos"]')).toHaveCount(
              0,
            )
            await expect(
              platforms.locator('option[value="macos"]'),
            ).toHaveCount(0)
            await expect(
              platforms.locator('option[value="supported"]'),
            ).toHaveCount(0)
          }
          assert.equal(
            await page.locator('html').getAttribute('data-cohort-write'),
            null,
          )
        },
      ),
  )
}

for (const read of ['delayed', 'failed']) {
  test(
    `a ${read} cohort read defers extending a recorded standing scope`,
    { timeout: 60_000 },
    () =>
      withEvidence(`declaration-tv-cohort-${read}`, async ({ page }) => {
        await page.getByText('Edit assignments', { exact: true }).click()
        const cohortStatus = page.getByText(
          read === 'failed'
            ? 'Group assignments could not be read.'
            : 'Loading group assignments.',
          { exact: true },
        )
        await expect(cohortStatus).toBeVisible()
        await expect(page.getByText(/Standing scope: Apple TV/u)).toBeVisible()
        const recordedScope = page.getByRole('checkbox', {
          name: 'All devices',
          exact: true,
        })
        await expect(recordedScope).toBeChecked()
        await expect(
          recordedScope,
          'a recorded standing scope cannot be expanded until the Mac cohort is known',
        ).toBeDisabled()

        await page.evaluate(() =>
          document.dispatchEvent(new Event('fixture:cohort-read-ready')),
        )
        if (read === 'failed')
          await page
            .getByRole('button', { name: 'Retry group assignments' })
            .click()
        await expect(cohortStatus).toBeHidden()
        const macCohort = page.getByRole('checkbox', {
          name: 'All devices (macOS)',
          exact: true,
        })
        await expect(macCohort).toBeChecked()
        await expect(macCohort).toBeEnabled()
        const otherPlatforms = page.getByRole('checkbox', {
          name: 'Other platforms',
          exact: true,
        })
        await expect(otherPlatforms).toBeChecked()
        await otherPlatforms.click()
        const platforms = page
          .getByRole('dialog', { name: 'Assign to all devices' })
          .getByLabel('Eligible platforms')
        await expect(
          platforms.locator('option[value="watchos"]'),
        ).toBeAttached()
        for (const excluded of ['tvos', 'macos', 'supported'])
          await expect(
            platforms.locator(`option[value="${excluded}"]`),
          ).toHaveCount(0)
      }),
  )
}

test(
  'an incomplete cohort read defers extending a recorded standing scope',
  { timeout: 60_000 },
  () =>
    withEvidence('declaration-tv-cohort-partial', async ({ page }) => {
      const edit = page.getByText('Edit assignments', { exact: true })
      await edit.click()
      await expect(
        page.getByText(/The list of assignments is incomplete/u),
      ).toBeVisible()
      const recordedScope = page.getByRole('checkbox', {
        name: 'All devices',
        exact: true,
      })
      await expect(page.getByText(/Standing scope: Apple TV/u)).toBeVisible()
      await expect(recordedScope).toBeChecked()
      await expect(
        recordedScope,
        'a partial read must not enable the standing platform chooser',
      ).toBeDisabled()
      const withdrawal = page.getByRole('button', {
        name: 'Withdraw from all targets',
      })
      await expect(withdrawal).toBeVisible()
      await expect(withdrawal).toBeEnabled()

      await page.evaluate(() =>
        document.dispatchEvent(new Event('fixture:cohort-read-ready')),
      )
      await page.getByRole('link', { name: '‹ Configuration' }).click()
      await page
        .getByRole('link', {
          name: 'Delivery evidence for com.example.act.eng',
        })
        .click()
      await edit.click()
      const macCohort = page.getByRole('checkbox', {
        name: 'All devices (macOS)',
        exact: true,
      })
      await expect(macCohort).toBeChecked()
      await expect(macCohort).toBeEnabled()
      const otherPlatforms = page.getByRole('checkbox', {
        name: 'Other platforms',
        exact: true,
      })
      await expect(otherPlatforms).toBeChecked()
      await otherPlatforms.click()
      const platforms = page
        .getByRole('dialog', { name: 'Assign to all devices' })
        .getByLabel('Eligible platforms')
      await expect(platforms.locator('option[value="watchos"]')).toBeAttached()
      for (const excluded of ['tvos', 'macos', 'supported'])
        await expect(
          platforms.locator(`option[value="${excluded}"]`),
        ).toHaveCount(0)
    }),
)

test(
  'withheld profile group assignments retain the locked Mac cohort control',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-cohort-withheld', async ({ page }) => {
      await page.getByText('Edit assignments', { exact: true }).click()
      const macCohort = page.getByRole('checkbox', {
        name: 'All devices (macOS)',
        exact: true,
      })
      await expect(macCohort).toBeChecked()
      await expect(macCohort).toBeDisabled()
      await expect(
        page.getByText(/Standing group assignments are withheld/u),
      ).toBeVisible()
      await expect(
        page.getByRole('checkbox', { name: 'Other platforms' }),
      ).toHaveCount(0)
      await expect(
        page.getByRole('checkbox', { name: 'All devices', exact: true }),
      ).toHaveCount(0)
    }),
)

test(
  'an iPad overlap warning opens the device evidence after a fresh standing target preview',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-mobile-assign', async ({ page }) => {
      const { dialog } = await openStandingEditor(page)
      const save = dialog.getByRole('button', {
        name: 'Save standing assignment',
      })
      const preview = dialog.getByRole('button', { name: 'Preview targets' })
      await dialog.getByLabel('Eligible platforms').selectOption('ios')
      await expect(save).toBeDisabled()
      await preview.click()
      await expect(
        dialog.getByText(/3 eligible now, 0 in excluded groups/u),
      ).toBeVisible()
      await expect(save).toBeEnabled()
      await dialog.getByRole('checkbox', { name: 'Fixture exceptions' }).check()
      await expect(save).toBeDisabled()
      await preview.click()
      await expect(
        dialog.getByText(/2 eligible now, 1 in excluded groups/u),
      ).toBeVisible()
      await save.click()
      await expect(dialog).toBeHidden()
      await expect(page.getByText(/Standing assignment.*saved/u)).toBeVisible()
      const warning = page.getByRole('status', { name: 'Overlapping settings' })
      await expect(warning).toContainText(
        'each carry the Notifications payload',
      )
      const visibleDevice = warning.getByRole('link', { name: 'Fixture iPad' })
      const evidenceHref = (n) =>
        `/devices/enrolments/${id(n)}?tab=configuration#effective-configuration`
      await expect(visibleDevice).toHaveAttribute('href', evidenceHref(1))
      await expect(warning.getByRole('link', { name: id(2) })).toHaveAttribute(
        'href',
        evidenceHref(2),
      )
      await visibleDevice.click()
      const effective = page.getByRole('region', {
        name: 'Effective configuration',
        exact: true,
      })
      await expect(
        effective.getByRole('heading', { name: 'Effective configuration' }),
      ).toBeInViewport()
      await expect(
        effective.getByText(
          /Device notifications each carry the Notifications payload/u,
        ),
      ).toBeVisible()
    }),
)

test(
  'profile versions show audited values to an editor and only changed names to a reader',
  { timeout: 60000 },
  async () => {
    for (const mode of ['profile-values', 'profile-assign']) {
      await withEvidence(
        mode,
        async ({ page }) => {
          await page.getByRole('tab', { name: /Revisions/u }).click()
          const choices = page.getByRole('checkbox', {
            name: /Compare revision/u,
          })
          await choices.first().check()
          await choices.last().check()
          await page
            .getByRole('button', { name: 'Compare two revisions' })
            .click()
          const changes = page.getByRole('region', { name: 'Setting changes' })
          await expect(changes).toContainText('SSID_STR')
          await expect(changes).not.toContainText('Old network')
          const values = page.getByRole('button', {
            name: 'Compare setting values',
          })
          if (mode === 'profile-values') {
            await values.click()
            await expect(changes).toContainText('Old network')
            await expect(changes).toContainText('New network')
            await expect(changes).toContainText(
              'Password · changed · Value hidden',
            )
            await choices.first().uncheck()
            await expect(changes).toHaveCount(0)
          } else {
            await expect(values).toHaveCount(0)
            await expect(
              page.getByText(/Only Owners and Admins can see setting values/u),
            ).toBeVisible()
            await expect(page.locator('html')).not.toHaveAttribute(
              'data-value-read',
              'true',
            )
          }
        },
        mode === 'profile-values' ? 'dark' : 'light',
      )
    }
  },
)

test(
  'declaration comparison reads values only on demand',
  { timeout: 60000 },
  async () => {
    await withEvidence(
      'declaration-values',
      async ({ page }) => {
        await page.getByRole('tab', { name: /Revisions/u }).click()
        const boxes = page
          .getByRole('navigation', { name: 'Revisions' })
          .getByRole('checkbox')
        await boxes.first().check()
        await boxes.last().check()
        await page
          .getByRole('button', { name: 'Compare two revisions' })
          .click()
        await expect(page.getByText(/AllowConnections/u)).toBeVisible()
        await expect(page.locator('html')).not.toHaveAttribute(
          'data-value-read',
          'true',
        )
        await page
          .getByRole('button', { name: 'Compare setting values' })
          .click()
        await expect(
          page.getByRole('region', { name: 'Setting changes' }),
        ).toContainText('false → true')
      },
      'dark',
    )
  },
)

test(
  'restore reviews exact targets and submits only revision references after confirmation',
  { timeout: 60000 },
  async () => {
    for (const mode of ['profile-restore', 'declaration-values']) {
      await withEvidence(mode, async ({ page }) => {
        await page.getByRole('tab', { name: /Revisions/u }).click()
        const boxes =
          mode === 'profile-restore'
            ? page.getByRole('checkbox', { name: /Compare revision/u })
            : page
                .getByRole('navigation', { name: 'Revisions' })
                .getByRole('checkbox')
        await boxes.first().check()
        await boxes.last().check()
        await page
          .getByRole('button', { name: 'Compare two revisions' })
          .click()
        await page.getByRole('button', { name: 'Review restore' }).click()
        const impact = page.getByRole('region', { name: 'Restore impact' })
        if (mode === 'profile-restore')
          await expect(impact).toContainText(
            'No existing devices will reinstall',
          )
        else await expect(impact.getByRole('listitem')).toHaveCount(3)
        await expect(page.locator('html')).not.toHaveAttribute(
          'data-restore',
          /./u,
        )
        await impact
          .getByRole('button', { name: 'Restore as new version' })
          .click()
        await expect(page.locator('html')).toHaveAttribute(
          'data-restore',
          /restore/u,
        )
        const body = JSON.parse(
          await page.locator('html').getAttribute('data-restore'),
        )
        if (mode === 'profile-restore')
          assert.deepEqual(body, {
            expectedRevision: 2,
            restoreProfileId: id(10),
            reinstall: false,
          })
        else {
          assert.deepEqual(body.expectedEnrolmentIds, [id(1), id(2), id(3)])
          assert.equal(body.restoreRevisionId, id(10))
          assert.equal('payload' in body, false)
          await expect(
            page.getByRole('tab', { name: 'Revisions 4' }),
          ).toBeVisible()
          await expect(page.getByText('Saved as a new revision.')).toBeVisible()
          await expect(
            page.getByRole('link', { name: 'Edit', exact: true }),
          ).toHaveAttribute('href', declarationDetail + '/edit')
        }
      })
    }
  },
)

test(
  'effective settings compare sources and only show audited values on demand',
  { timeout: 60000 },
  async () => {
    for (const mode of ['effective-owner', 'effective-reader']) {
      await withEvidence(
        mode,
        async ({ page }) => {
          const table = page.getByRole('table', {
            name: 'Required settings and sources',
          })
          const row = table
            .getByRole('row')
            .filter({ hasText: 'MinimumLength' })
          await expect(row).toContainText('Corporate policy · Pilot ring')
          await expect(row).toContainText('Standard policy · All devices')
          await expect(row).toContainText('strictest passcode requirement')
          await expect(row).toContainText('Not confirmed')
          await expect(page.locator('html')).not.toHaveAttribute(
            'data-settings-values',
            'true',
          )
          const button = page.getByRole('button', {
            name: 'View setting values',
          })
          if (mode === 'effective-owner') {
            await button.click()
            await expect(
              row.getByRole('cell', { name: '12', exact: true }),
            ).toBeVisible()
            await expect(row).toContainText('All devices · 8')
            await expect(
              table.getByRole('row').filter({ hasText: 'Password' }),
            ).toContainText('Hidden')
            await page
              .getByRole('button', { name: 'Hide setting values' })
              .click()
            await expect(row).not.toContainText('All devices · 8')
          } else {
            await expect(button).toHaveCount(0)
            await expect(row).toContainText('Hidden')
          }
        },
        mode === 'effective-owner' ? 'dark' : 'light',
      )
    }
  },
)

test(
  'older history pages keep the selected current revision and allow a save-only restore',
  { timeout: 60_000 },
  async () => {
    for (const mode of ['profile-paged', 'declaration-unassigned-restore']) {
      await withEvidence(mode, async ({ page }) => {
        await page.getByRole('tab', { name: /Revisions/u }).click()
        const choices = () =>
          mode === 'profile-paged'
            ? page
                .getByRole('table', { name: 'Recorded profile files' })
                .getByRole('checkbox')
            : page
                .getByRole('navigation', { name: 'Revisions' })
                .getByRole('checkbox')
        await expect(choices()).toHaveCount(1)
        await choices().first().check()
        await page.getByRole('button', { name: 'Older revisions' }).click()
        await expect(page.getByText('Page 2 · 1 selected')).toBeVisible()
        await expect(choices()).toHaveCount(1)
        await choices().first().check()
        await page
          .getByRole('button', { name: 'Compare two revisions' })
          .click()
        const values = page.getByRole('button', {
          name: 'Compare setting values',
        })
        await values.click()
        const changes = page.getByRole('region', { name: 'Setting changes' })
        await expect(changes).toContainText(
          mode === 'profile-paged' ? 'Old network' : 'false → true',
        )
        await page.getByRole('button', { name: 'Newer revisions' }).click()
        await expect(page.getByText('Page 1 · 2 selected')).toBeVisible()
        if (mode === 'declaration-unassigned-restore') {
          await page.getByRole('button', { name: 'Review restore' }).click()
          const impact = page.getByRole('region', { name: 'Restore impact' })
          await expect(impact).toContainText('saved without deployment')
          await expect(page.locator('html')).not.toHaveAttribute(
            'data-restore',
            /.+/u,
          )
          await impact
            .getByRole('button', { name: 'Restore as new version' })
            .click()
          await expect(page.locator('html')).toHaveAttribute(
            'data-restore',
            /restore/u,
          )
          const body = JSON.parse(
            await page.locator('html').getAttribute('data-restore'),
          )
          assert.deepEqual(body.expectedEnrolmentIds, [])
          assert.equal(body.restoreRevisionId, id(10))
          await expect(
            page.getByRole('tab', { name: 'Revisions 4' }),
          ).toBeVisible()
          await expect(page.getByText('Saved as a new revision.')).toBeVisible()
        }
      })
    }
  },
)

test(
  'the profile Revisions tab opens an exact recorded file without assignment controls',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-assign', async ({ page }) => {
      const editor = page.getByText('Edit assignments', { exact: true })
      await expect(editor).toBeVisible()
      await page.getByRole('tab', { name: /Revisions/u }).click()
      const table = page.getByRole('table', { name: 'Recorded profile files' })
      const earlier = table.getByRole('link', { name: id(10) })
      await expect(earlier).toHaveAttribute(
        'href',
        `/library/configuration/profile/${id(10)}`,
      )
      await earlier.click()
      await expect(
        page.getByRole('button', { name: 'Retry revisions read' }),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Retry revisions read' }).click()
      await expect(
        page.getByRole('heading', { name: 'com.example.vpn.legacy' }),
      ).toBeVisible()
      const exact = table.getByRole('row').filter({ hasText: id(10) })
      await expect(exact.locator('time')).toHaveAttribute(
        'datetime',
        '2026-10-01T06:00:00.000Z',
      )
      await expect(exact.getByRole('link')).toHaveCount(0)
      await expect(
        exact.getByRole('cell', { name: 'Unavailable' }),
      ).toBeVisible()
      await expect(
        table.getByRole('cell', { name: 'Fixture profile author' }),
      ).toBeVisible()
      await expect(editor).toHaveCount(0)
      await expect(page.getByRole('status')).toContainText('Only part')
    }),
)

test(
  'library profile detail distinguishes a saved file from the exact dispatched revision',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-download', async ({ page }) => {
      const saved = page.getByRole('button', {
        name: 'Download saved .mobileconfig',
      })
      const savedDownload = page.waitForEvent('download')
      await saved.click()
      const savedFile = await savedDownload
      assert.equal(
        savedFile.suggestedFilename(),
        'profile-Saved-Screen-capture.mobileconfig',
      )
      assert.equal(
        await readFile(await savedFile.path(), 'utf8'),
        '<plist><dict>\n</dict></plist>\n',
      )
      const refusedFiles = []
      const recordDownload = (file) =>
        refusedFiles.push(file.suggestedFilename())
      page.on('download', recordDownload)
      await saved.click()
      await expect(
        page.getByText('This saved revision is not available to download.'),
      ).toBeVisible()
      page.off('download', recordDownload)
      assert.deepEqual(refusedFiles, [])

      const target = page.getByLabel('MDM enrolment ID')
      const read = page.getByRole('button', { name: 'Read evidence' })
      await target.fill(id(1))
      await read.click()
      const table = page.getByRole('table', {
        name: 'Profile delivery receipts',
      })
      const action = table.getByRole('button', {
        name: 'Download .mobileconfig',
      })
      const revision = table.getByRole('row').filter({ hasText: id(10) })
      await expect(action).toHaveCount(1)
      const downloaded = page.waitForEvent('download')
      await revision
        .getByRole('button', { name: 'Download .mobileconfig' })
        .click()
      const file = await downloaded
      assert.equal(
        file.suggestedFilename(),
        'profile-Screen-capture.mobileconfig',
      )
      assert.equal(
        await readFile(await file.path(), 'utf8'),
        '<plist><dict/></plist>\n\n',
      )
      await action.click()
      await expect(page.locator('html')).toHaveAttribute(
        'data-profile-download',
        'pending',
      )
      await target.fill(id(2))
      await read.click()
      await expect(
        table.getByText('No receipts for this profile on this enrolment.'),
      ).toBeVisible()
      await expect(action).toHaveCount(0)
      await expect(page.locator('html')).toHaveAttribute(
        'data-profile-download',
        'aborted',
      )
    }),
)

test(
  'enrolment suggestions say when there are more and search the server',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-sweep', async ({ page }) => {
      const more = page.getByText('The first 2 enrolments are suggested.')
      const suggested = page.locator('datalist option')
      await expect(more).toBeVisible()
      await expect(suggested).toHaveCount(2)
      await page.getByLabel('MDM enrolment ID').fill('000000000002')
      await expect(suggested).toHaveCount(1)
      await expect(suggested).toHaveAttribute('value', id(2))
      await expect(more).toHaveCount(0)
    }),
)

test(
  'current profile targets are independent of receipts and can be narrowed without losing history',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-current', async ({ page }) => {
      const current = page.getByRole('region', {
        name: 'Current profile targets',
      })
      const history = page.getByRole('table', {
        name: 'Devices this profile was delivered to',
      })
      const pilot = current.getByRole('row').filter({ hasText: 'Pilot Mac' })
      await expect(pilot).toContainText('Pending')
      await expect(pilot.getByRole('link')).toHaveAttribute(
        'href',
        new RegExp(
          '/devices/enrolments/' + id(1) + '[?]tab=configuration',
          'u',
        ),
      )
      await expect(
        history.getByRole('row').filter({ hasText: 'Acknowledged' }),
      ).toHaveCount(6)
      await current.getByRole('button', { name: 'Load more targets' }).click()
      await expect(
        current.getByRole('row').filter({ hasText: 'Office Mac' }),
      ).toContainText('Deployed')
      const filter = current.getByLabel('Target state')
      await filter.selectOption('pending')
      await expect(current).not.toContainText('Office Mac')
      await pilot.getByRole('button', { name: 'View receipts' }).click()
      await expect(page.getByLabel('MDM enrolment ID')).toHaveValue(id(1))
      await expect(
        page.getByRole('table', { name: 'Profile delivery receipts' }),
      ).toContainText(id(10))
      await filter.selectOption('failed')
      await expect(current.getByRole('alert')).toContainText('access')
      await expect(pilot).toHaveCount(0)
      await expect(
        history.getByRole('row').filter({ hasText: 'Acknowledged' }),
      ).toHaveCount(6)
    }),
)

test(
  'current profile with one recorded revision has a reinstall policy and no comparison controls',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-current', async ({ page }) => {
      await page.getByRole('tab', { name: /Revisions/u }).click()
      const files = page.getByRole('table', { name: 'Recorded profile files' })
      await expect(files).toContainText('Fixture profile author')
      await expect(files.getByRole('checkbox')).toHaveCount(0)
      await expect(
        files.getByRole('columnheader', { name: 'Reinstall policy' }),
      ).toBeVisible()
      await expect(page.getByText(/Select two revisions/u)).toHaveCount(0)
    }),
)

test(
  'a profile lists every device it was delivered to from the server, page by page',
  { timeout: 60_000 },
  () =>
    withEvidence('profile', async ({ page }) => {
      const table = page.getByRole('table', {
        name: 'Devices this profile was delivered to',
      })
      const first = table.getByRole('row').filter({
        has: page.locator(`a[href^="/devices/enrolments/${id(1)}"]`),
      })
      await expect(
        first.getByRole('link', { name: 'Fixture named Mac' }),
      ).toHaveAttribute(
        'href',
        /\/devices\/enrolments\/00000000-0000-4000-8000-000000000001/u,
      )
      await expect(first).not.toContainText(id(1))
      await first.getByRole('button', { name: 'Enrolment actions' }).click()
      await expect(
        page.getByRole('menuitem', { name: 'Copy enrolment ID' }),
      ).toBeVisible()
      await page.keyboard.press('Escape')
      await expect(first).toContainText('Acknowledged')
      await expect(
        first.getByRole('cell', { name: /Acknowledged/u }).locator('time'),
      ).toHaveAttribute('datetime', '2026-10-12T08:00:00.000Z')
      await expect(
        table.getByRole('row').filter({
          has: page.locator(`a[href^="/devices/enrolments/${id(2)}"]`),
        }),
      ).toHaveCount(0)
      await page.getByRole('button', { name: 'Load more devices' }).click()
      const second = table.getByRole('row').filter({
        has: page.locator(`a[href^="/devices/enrolments/${id(2)}"]`),
      })
      await expect(
        second.getByRole('link', { name: 'Fixture Mac 2' }),
      ).toBeVisible()
      await expect(second).toContainText('No command result recorded')
      await expect(second).toContainText('queued')
      await first.getByRole('button', { name: 'View receipts' }).click()
      const origin = `${profileDetail}?enrolment=${id(1)}`
      await expect(first.getByRole('link')).toHaveAttribute(
        'href',
        `/devices/enrolments/${id(1)}?${new URLSearchParams({ tab: 'configuration', returnTo: origin })}`,
      )
      await expect(page.getByLabel('MDM enrolment ID')).toHaveValue(id(1))
      await expect(
        page.getByRole('table', { name: 'Profile delivery receipts' }),
      ).toContainText(id(10))
      await expect(second).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Load more devices' }),
      ).toHaveCount(0)
    }),
)

test(
  'an unreadable profile target list is not a confirmed empty list',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-target-retry', async ({ page }) => {
      const section = page.getByRole('region', {
        name: 'Devices this profile was delivered to',
      })
      const empty = section.getByText(
        'This profile has not been delivered to any device.',
      )
      await expect(section.getByRole('alert')).toContainText(
        'The device list could not be read.',
      )
      await expect(empty).toHaveCount(0)
      await section.getByRole('button', { name: 'Retry device list' }).click()
      await expect(empty).toBeVisible()
      await expect(section.getByRole('alert')).toHaveCount(0)
    }),
)

test(
  'legacy profile receipts link exact commands and keep dispatch and result times on their own revision',
  { timeout: 60_000 },
  () =>
    withEvidence('profile', async ({ page }) => {
      await page.getByLabel('MDM enrolment ID').fill(id(1))
      await page.getByRole('button', { name: 'Read evidence' }).click()
      const table = page.getByRole('table', {
        name: 'Profile delivery receipts',
      })
      const earlier = table.getByRole('row').filter({ hasText: id(10) })
      await expect(
        earlier.getByRole('cell', { name: /Last dispatch/u }).locator('time'),
      ).toHaveAttribute('datetime', '2026-10-12T07:00:00.000Z')
      await expect(
        earlier
          .getByRole('cell', { name: /Error.*Received by server/u })
          .locator('time'),
      ).toHaveAttribute('datetime', '2026-10-12T08:00:00.000Z')
      const queued = table
        .getByRole('row')
        .filter({ hasText: 'Current library revision' })
      await expect(queued).toContainText('Send time unavailable')
      await expect(queued).toContainText('No command result recorded')
      await expect(queued.locator('time')).toHaveCount(1)
      await expect(
        earlier.getByRole('link', { name: 'View command evidence' }),
      ).toHaveAttribute(
        'href',
        new RegExp(
          `^/devices/enrolments/${id(1)}\\?tab=activity&returnTo=%2Flibrary%2Fconfiguration%2F.*&command=${id(14)}$`,
          'u',
        ),
      )
      await expect(
        queued.getByRole('link', { name: 'View command evidence' }),
      ).toHaveAttribute(
        'href',
        new RegExp(
          `^/devices/enrolments/${id(1)}\\?tab=activity&returnTo=%2Flibrary%2Fconfiguration%2F.*&command=${id(11)}$`,
          'u',
        ),
      )
      const declarative = table.getByRole('row').filter({ hasText: id(16) })
      await expect(declarative).toContainText('No command queue state recorded')
      await expect(declarative.getByRole('link')).toHaveCount(0)
    }),
)

test(
  'a profile lists the devices with receipts without a pasted enrolment ID and says what it could not read',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-sweep', async ({ page }) => {
      await page
        .getByRole('button', { name: 'List devices with receipts' })
        .click()
      const table = page.getByRole('table', {
        name: 'Devices with profile delivery receipts',
        exact: true,
      })
      const row = table.getByRole('row').filter({
        has: page.locator(`a[href^="/devices/enrolments/${id(1)}"]`),
      })
      await expect(row).toContainText('Current library revision')
      await expect(row).toContainText('Send time unavailable')
      await expect(
        row
          .getByRole('cell', { name: /Current library revision/u })
          .locator('time'),
      ).toHaveAttribute('datetime', '2026-10-13T07:00:00.000Z')
      await expect(row.getByRole('link', { name: 'Mac' })).toHaveAttribute(
        'href',
        `/devices/enrolments/${id(1)}?${new URLSearchParams({ tab: 'configuration', returnTo: `${profileDetail}?profileReceipts=1` })}`,
      )
      await expect(page.getByText('1 could not be read.')).toBeVisible()
      await row.getByRole('button', { name: 'Read full history' }).click()
      await expect(
        page.getByRole('table', {
          name: 'Profile delivery receipts',
          exact: true,
        }),
      ).toBeVisible()
    }),
)

test(
  'discard resets the standing assignment platform',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-assign', async ({ page }) => {
      const { all, dialog } = await openStandingEditor(page)
      const platforms = dialog.getByLabel('Eligible platforms')
      await platforms.selectOption('macos')
      await page.keyboard.press('Escape')
      await page.getByRole('button', { name: 'Discard', exact: true }).click()
      await all.click()
      await expect(platforms).toHaveValue('')
    }),
)

test(
  'a static group receives the reviewed profile revision without uploading a file',
  { timeout: 60000 },
  () =>
    withEvidence('profile-group-pin', async ({ page }) => {
      const action = page.getByRole('button', {
        name: 'Assign to a group',
        exact: true,
      })
      await expect(action).toBeVisible()
      await action.click()
      const dialog = page.getByRole('dialog', { name: 'Assign to a group' })
      await dialog.getByLabel('Static group').selectOption(id(30))
      await expect(dialog).toContainText('iPhone: 1')
      await expect(dialog).toContainText('iPad: 2')
      await expect(dialog).toContainText('Mac: 0')
      await expect(dialog).toContainText('Not eligible: 1')
      const assignment = () =>
        page.locator('html').getAttribute('data-assignment')
      assert.equal(await assignment(), null)
      await dialog.getByRole('button', { name: 'Assign profile' }).click()
      await expect(
        page.getByText(/Assigned to Fixture exceptions/u),
      ).toBeVisible()
      const sent = JSON.parse(await assignment())
      assert.deepEqual(sent.selector, { kind: 'group', groupId: id(30) })
      assert.deepEqual(sent.claim, {
        libraryProfileId: profileDetail.split('/').at(-1),
      })
    }),
)
test(
  'profile group assignment is hidden when the session is group scoped',
  { timeout: 60000 },
  () =>
    withEvidence('profile-group-scoped', async ({ page }) => {
      await expect(
        page.getByRole('tab', { name: 'Delivery evidence' }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Assign to a group' }),
      ).toHaveCount(0)
    }),
)

test(
  'a group-scoped profile copy reopens with saved settings and submits them unchanged',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-group-scoped', async ({ page }) => {
      const action = 'Save as a new item for my groups'
      const open = page.getByRole('button', { name: action, exact: true })
      const dialog = page.getByRole('dialog', { name: action })
      const settings = dialog.getByLabel('Settings payload (JSON)')
      const original = {
        VPNType: 'IKEv2',
        IKEv2: { RemoteAddress: 'vpn.example.test' },
        OnDemandRules: [{ Action: 'Connect' }],
      }
      await open.click()
      await expect(settings).toBeEnabled()
      assert.deepEqual(JSON.parse(await settings.inputValue()), original)
      await settings.fill('{}')
      await page.keyboard.press('Escape')
      await page.getByRole('button', { name: 'Discard', exact: true }).click()
      await expect(dialog).toBeHidden()
      await open.click()
      await dialog.getByRole('checkbox', { name: 'Fixture exceptions' }).check()
      await dialog.getByRole('button', { name: action, exact: true }).click()
      await expect(page.locator('html')).toHaveAttribute(
        'data-profile-copy',
        /.+/u,
      )
      const sent = JSON.parse(
        await page.locator('html').getAttribute('data-profile-copy'),
      )
      assert.deepEqual(sent.settings.payload, original)
      assert.equal(sent.settings.payloadScope, 'User')
    }),
)

test(
  'a group-scoped profile copy refuses withheld, sensitive or masked settings',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-group-scoped', async ({ page }) => {
      const action = 'Save as a new item for my groups'
      for (const source of ['withheld', 'sensitive', 'masked']) {
        await page.evaluate((value) => {
          document.documentElement.dataset.copySource = value
        }, source)
        await page.getByRole('button', { name: action, exact: true }).click()
        const dialog = page.getByRole('dialog', { name: action })
        await expect(dialog.getByRole('alert')).toBeVisible()
        await expect(dialog.getByLabel('Settings payload (JSON)')).toHaveValue(
          '',
        )
        await dialog
          .getByRole('checkbox', { name: 'Fixture exceptions' })
          .check()
        await expect(
          dialog.getByRole('button', { name: action, exact: true }),
        ).toBeDisabled()
        await page.keyboard.press('Escape')
        await page.getByRole('button', { name: 'Discard', exact: true }).click()
        await expect(dialog).toBeHidden()
      }
    }),
)

test(
  'a group-scoped profile copy saves to the selected group without a reinstall choice',
  { timeout: 60_000 },
  () =>
    withEvidence('profile-group-scoped', async ({ page }) => {
      const action = 'Save as a new item for my groups'
      await page.getByRole('button', { name: action, exact: true }).click()
      const dialog = page.getByRole('dialog', { name: action })
      const group = dialog.getByRole('checkbox', { name: 'Fixture exceptions' })
      await expect(group).toBeVisible()
      assert.equal(
        await dialog.getByRole('checkbox').count(),
        1,
        'The copy dialog must only offer group checkboxes',
      )
      const save = dialog.getByRole('button', { name: action, exact: true })
      await expect(save).toBeDisabled()
      await group.check()
      const name = 'Fixture VPN copy'
      const payload = { VPNType: 'IKEv2' }
      await dialog.getByLabel('Display name').fill(name)
      await dialog
        .getByLabel('Settings payload (JSON)')
        .fill(JSON.stringify(payload))
      await save.click()
      await expect(
        page.getByRole('heading', { name, exact: true }),
      ).toBeVisible()
      const sent = await page.locator('html').getAttribute('data-profile-copy')
      assert.deepEqual(JSON.parse(sent), {
        expectedRevision: 2,
        settings: {
          displayName: name,
          payloadType: 'com.apple.vpn.managed',
          payloadScope: 'User',
          payload,
        },
        reinstall: false,
        groupIds: [id(30)],
        copy: true,
      })
    }),
)

test(
  'a static group without a priority explains zero and links to its own settings',
  { timeout: 60000 },
  () =>
    withEvidence('profile-group-unset', async ({ page }) => {
      await page
        .getByRole('button', { name: 'Assign to a group', exact: true })
        .click()
      const dialog = page.getByRole('dialog', { name: 'Assign to a group' })
      await dialog.getByLabel('Static group').selectOption(id(30))
      await expect(dialog).toContainText('No members currently qualify.')
      await expect(dialog).toContainText('Not eligible: 1')
      await expect(
        dialog.getByRole('link', {
          name: 'Set configuration priority for Fixture exceptions',
        }),
      ).toHaveAttribute('href', `/devices/groups/${id(30)}`)
      await expect(
        dialog.getByRole('button', { name: 'Assign profile' }),
      ).toBeDisabled()
      assert.equal(
        await page.locator('html').getAttribute('data-assignment'),
        null,
      )
    }),
)

test(
  'table times are relative and details show the local minute with UTC on hover',
  { timeout: 60000 },
  async () => {
    await withEvidence(
      'profile',
      async ({ page }) => {
        const updated = page
          .locator('time[datetime="2026-10-02T09:00:00.000Z"]')
          .first()
        await expect(updated).toHaveText('2 Oct 2026, 05:00')
        await expect(updated).toHaveAttribute(
          'title',
          '2 Oct 2026, 09:00:00 UTC',
        )
        const table = page.getByRole('table', {
          name: 'Devices this profile was delivered to',
        })
        const sent = table
          .locator('time[datetime="2026-10-12T08:00:00.000Z"]')
          .first()
        await expect(sent).toHaveText(/ago|just now|in [0-9]+/u)
        await expect(sent).toHaveAttribute('title', '12 Oct 2026, 08:00:00 UTC')
        assert.doesNotMatch(
          await page.locator('body').innerText(),
          /\d{4}-\d\d-\d\dT\d\d:\d\d/u,
        )
      },
      'light',
      { timezoneId: 'America/New_York', locale: 'en-US' },
    )
  },
)
