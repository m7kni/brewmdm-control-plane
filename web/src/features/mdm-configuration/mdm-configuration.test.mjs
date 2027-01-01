import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { chromium, expect } from '@playwright/test'

const server = await createServer({
  server: { host: '127.0.0.1', port: 0, hmr: false },
})
test.after(() => server.close())
const fixture = JSON.parse(
  await readFile(
    new URL('./configuration.fixture.json', import.meta.url),
    'utf8',
  ),
)

test('strict seam parser preserves historical sources and refuses malformed or expanded evidence', async () => {
  const { parseMDMConfiguration: parse } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/index.tsx',
  )
  assert.deepEqual(parse(fixture), fixture)
  for (const mutate of [
    (v) => {
      delete v.pending
    },
    (v) => {
      v.entries[0].source.revision = -1
    },
    (v) => {
      v.entries[0].source.selectorRevision = 1.5
    },
    (v) => {
      v.acceptedGeneration = Number.MAX_SAFE_INTEGER + 1
    },
    (v) => {
      v.entries[0].observation.status = 'acknowledged'
    },
    (v) => {
      v.entries[0].payload = 'forbidden'
    },
    (v) => {
      v.entries[0].suppressedSources[0].secret = 'forbidden'
    },
    (v) => {
      delete v.intents
    },
    (v) => {
      v.intents[0].payload = 'forbidden'
    },
    (v) => {
      v.intents[1].state = 'MATCHED'
    },
    (v) => {
      v.intents[1].sourceKind = 'layer'
    },
    (v) => {
      delete v.intents[0].revisionId
    },
    (v) => {
      v.intents[0].revisionId = 'not-a-uuid'
    },
    (v) => {
      delete v.intents[0].type
    },
    (v) => {
      v.intents[0].payloadTypes = 'com.apple.loginwindow'
    },
    (v) => {
      delete v.intents[0].payloadTypes
    },
    (v) => {
      v.intents[0].serverToken = 'forbidden'
    },
    (v) => {
      v.entries[0].sourceKind = 'direct'
    },
    (v) => {
      v.evaluation.evaluatedAt = 'yesterday'
    },
    (v) => {
      v.withheld[0].kind = 'success'
    },
  ]) {
    const malformed = structuredClone(fixture)
    mutate(malformed)
    assert.throws(() => parse(malformed), /Invalid MDM configuration/)
  }
  const future = structuredClone(fixture)
  future.evaluation.status = 'future-status'
  future.entries[0].delivery.transitionState = 'acknowledged'
  assert.equal(parse(future).evaluation.status, 'future-status')
})

test('click-reachable isolated fixture separates accepted history, pending conflict and unavailable device observation', async () => {
  await server.listen()
  const browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
  try {
    const page = await browser.newPage()
    await page.goto(
      `${server.resolvedUrls.local[0]}src/features/mdm-configuration/fixture.html`,
    )
    await page.getByRole('button', { name: 'View configuration' }).click()
    await page.getByRole('heading', { name: 'MDM configuration' }).waitFor()
    const text = await page.locator('main').innerText()
    for (const expected of [
      'Accepted generation: 7',
      'historical-assignment',
      'Revision: 3',
      'Selector revision: 4',
      'Group priority: 20',
      'Priority revision: 2',
      'Suppressed sources',
      'suppressed-assignment',
      'Withheld changes',
      'Conflicts',
      'Pending',
      'Observed on device: unavailable',
      'not proof of device application',
      'Workflow code: effective',
    ])
      assert.ok(text.includes(expected), expected)
    assert.ok(!text.includes('Installed'))
    await page.getByRole('button', { name: 'Show unavailable' }).click()
    await page.getByText('Configuration sources are unavailable.').waitFor()
    await page.getByRole('button', { name: 'Show pending' }).click()
    await page
      .getByText('No accepted entries are available in this response.')
      .waitFor()
    await page.getByRole('button', { name: 'Show load error' }).click()
    await page.getByRole('alert').waitFor()
    assert.ok(
      !(await page.locator('main').innerText()).includes(
        'historical-assignment',
      ),
    )
  } finally {
    await browser.close()
  }
})

test(
  'the picker finds a declaration by task, not just Apple title or identifier',
  { timeout: 60_000 },
  async () => {
    if (!server.resolvedUrls) await server.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    try {
      const page = await browser.newPage({ serviceWorkers: 'block' })
      await page.goto(
        `${server.resolvedUrls.local[0]}test/fixtures/relay-builder.fixture.html`,
      )
      await page
        .getByRole('link', { name: 'New configuration' })
        .first()
        .click()
      const search = page.getByLabel('Search types')
      await search.fill('com.apple.configuration.network.relay')
      const result = page.getByRole('button', { name: /Network Relay/ })
      await expect(result).toBeVisible()
      await search.fill('route traffic')
      await expect(result).toBeVisible()
    } finally {
      await browser.close()
    }
  },
)

async function withTargetBuilder(query, run) {
  if (!server.resolvedUrls) await server.listen()
  const browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
  try {
    const page = await browser.newPage({ serviceWorkers: 'block' })
    await page.goto(
      `${server.resolvedUrls.local[0]}src/features/mdm-configuration/targets.fixture.html${query}`,
    )
    await run(page)
  } finally {
    await browser.close()
  }
}

test(
  'Library detail previews changes to an existing Mac-wide cohort and saves only after confirmation',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?all-devices', async (page) => {
      await page
        .getByRole('link', { name: 'Delivery evidence for Fixture profile' })
        .click()
      await page.getByText('Edit assignments', { exact: true }).click()
      const editor = page.getByRole('group', { name: 'Assigned groups' })
      const include = editor.getByRole('checkbox', {
        name: 'All devices (macOS)',
      })
      const save = editor.getByRole('button', { name: 'Review assignment' })
      await expect(include).toBeChecked()
      await expect(save).toBeDisabled()
      await editor.getByText('Excluded groups', { exact: true }).click()
      await editor.getByRole('checkbox', { name: 'Exclude Pilot ring' }).check()
      await save.click()
      const confirmation = page.getByRole('dialog', {
        name: 'Confirm All devices assignment',
      })
      await expect(confirmation).toContainText('1 included, 1 new')
      await expect(confirmation).toContainText('Excluded groups · Pilot ring')
      await confirmation.getByRole('button', { name: 'Cancel' }).click()
      await expect(confirmation).toHaveCount(0)
      await expect(save).toBeEnabled()
      await save.click()
      await confirmation
        .getByRole('button', { name: 'Publish assignment' })
        .click()
      await expect(confirmation).toHaveCount(0)
      await expect(include).toBeChecked()
      await expect(save).toBeDisabled()
    })
  },
)

test(
  'Library detail reviews a named group before sending the publication',
  { timeout: 60000 },
  async () => {
    await withTargetBuilder('?named-assignment', async (page) => {
      const evidence = page.locator('html')
      await page
        .getByRole('link', { name: 'Delivery evidence for Fixture profile' })
        .click()
      await page.getByText('Edit assignments', { exact: true }).click()
      const editor = page.getByRole('group', { name: 'Assigned groups' })
      await editor
        .getByRole('checkbox', { name: 'All devices (macOS)' })
        .uncheck()
      await editor
        .getByRole('checkbox', { name: 'Pilot ring', exact: true })
        .check()
      await editor.getByRole('button', { name: 'Review assignment' }).click()
      const confirmation = page.getByRole('dialog', {
        name: 'Confirm group assignment',
      })
      await expect(confirmation).toContainText('Pilot ring')
      await expect(confirmation).toContainText(
        '1 excluded · 0 unknown · 0 conflicting',
      )
      await expect(evidence).toHaveAttribute('data-publication-attempts', '0')
      await confirmation
        .getByRole('button', { name: 'Publish assignment' })
        .click()
      await expect(evidence).toHaveAttribute('data-publication-attempts', '1')
      await expect(confirmation).toHaveCount(0)
    })
  },
)

test('a declaration copy drops credentials rather than copying a value or mask', async () => {
  const { duplicateDeclarationPayload } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/schema-facts.ts',
  )
  assert.deepEqual(
    duplicateDeclarationPayload(
      {
        MaximumVirtualDisplays: 2,
        Password: 'fixture-not-a-credential',
        Nested: [
          {
            CredentialAssetReference: 'com.example.fixture-asset',
            Enabled: true,
          },
        ],
      },
      'com.apple.configuration.screensharing.host.settings',
    ),
    { MaximumVirtualDisplays: 2, Nested: [{ Enabled: true }] },
  )
})

test('effective configuration names the fleet source without renaming other cohorts', async () => {
  const { parseMDMConfiguration } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/index.tsx',
  )
  const { effectiveRows } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/effective-configuration.ts',
  )
  const view = structuredClone(fixture)
  view.entries[0].sourceKind = 'standing-all-devices'
  view.entries[0].source.selectorKind = 'all-devices'
  view.intents[1].sourceKind = 'all-devices'
  const rows = effectiveRows(parseMDMConfiguration(view))
  assert.equal(
    rows.find(({ origin }) => origin === 'entry').source,
    'All devices',
  )
  assert.equal(
    rows.find(({ id }) => id.endsWith(view.intents[1].id)).source,
    'All devices',
  )
  assert.equal(
    rows.find(({ id }) => id.endsWith(view.intents[0].id)).source,
    'Direct',
  )
  assert.equal(
    effectiveRows(parseMDMConfiguration(fixture)).find(({ id }) =>
      id.endsWith(view.intents[1].id),
    ).source,
    'Cohort',
  )
})

const targetID = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`

test(
  'configuration withdrawal confirms the exact preview and reports each accepted target',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?withdraw-stale', async (page) => {
      await page
        .getByRole('link', { name: 'Delivery evidence for Fixture profile' })
        .click()
      const preview = page.getByRole('button', {
        name: 'Withdraw from all targets',
        exact: true,
      })
      const confirm = page.getByRole('button', { name: 'Confirm withdrawal' })
      const dialog = page.getByRole('dialog', {
        name: 'Withdraw from all targets',
      })
      const posts = page.locator('html')
      await expect(preview).toBeEnabled()
      await preview.click()
      await expect(dialog).toContainText(
        '3 assignment targets across 2 devices',
      )
      await expect(posts).not.toHaveAttribute('data-withdrawal-posts', /.+/u)
      await dialog.getByRole('button', { name: 'Cancel' }).click()
      await expect(confirm).toHaveCount(0)
      await expect(posts).not.toHaveAttribute('data-withdrawal-posts', /.+/u)

      await preview.click()
      await confirm.click()
      await expect(dialog.getByRole('alert')).toContainText('Preview again')
      await expect(confirm).toHaveCount(0)
      await expect(posts).toHaveAttribute('data-withdrawal-posts', '1')
      await dialog.getByRole('button', { name: 'Preview again' }).click()
      await expect(dialog).toContainText(
        '3 assignment targets across 2 devices',
      )
      await confirm.click()
      await expect(posts).toHaveAttribute('data-withdrawal-posts', '2')
      const outcomes = page.getByRole('table', { name: 'Withdrawal outcomes' })
      for (const [id, outcome] of [
        [1, 'Assignment withdrawn'],
        [34, 'Layer claim retracted'],
        [2, 'Withdrawal queued for reconciliation'],
      ]) {
        await expect(
          outcomes.getByRole('row').filter({ hasText: targetID(id) }),
        ).toContainText(outcome)
      }
      await expect(
        page.getByRole('heading', { name: 'Fixture profile' }),
      ).toBeVisible()
    })
  },
)

test(
  'a large withdrawal keeps the full receipt searchable without another write',
  { timeout: 60000 },
  async () => {
    await withTargetBuilder('?withdraw-many', async (page) => {
      await page
        .getByRole('link', { name: 'Delivery evidence for Fixture profile' })
        .click()
      const preview = page.getByRole('button', {
        name: 'Withdraw from all targets',
        exact: true,
      })
      await preview.click()
      await page
        .getByRole('dialog', { name: 'Withdraw from all targets' })
        .getByRole('button', { name: 'Cancel' })
        .click()
      await preview.click()
      await page.getByRole('button', { name: 'Confirm withdrawal' }).click()
      const table = page.getByRole('table', { name: 'Withdrawal outcomes' })
      await expect(table.locator('tbody tr')).toHaveCount(25)
      const controls = page.getByRole('region', {
        name: 'Withdrawal outcomes controls',
      })
      const previous = controls.getByRole('button', { name: 'Previous page' })
      const next = controls.getByRole('button', { name: 'Next page' })
      await expect(previous).toBeDisabled()
      await next.click()
      await expect(table.getByText(targetID(26))).toBeVisible()
      await previous.click()
      await expect(table.getByText(targetID(1))).toBeVisible()
      await next.click()
      const search = controls.getByRole('searchbox')
      await search.fill(targetID(5000))
      await expect(table.getByText(targetID(5000))).toBeVisible()
      await expect(next).toBeDisabled()
      await search.fill('not a target')
      await expect(
        table.getByText('No results match your search.'),
      ).toBeVisible()
      await search.clear()
      await expect(previous).toBeDisabled()
      await expect(page.locator('html')).toHaveAttribute(
        'data-withdrawal-posts',
        '1',
      )
    })
  },
)

test(
  'withdrawal requires a separate reason for each previewed deadline extension',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?withdraw-deadline', async (page) => {
      await page
        .getByRole('link', {
          name: 'Delivery evidence for Fixture update policy',
        })
        .click()
      const withdraw = page.getByRole('button', {
        name: 'Withdraw from all targets',
        exact: true,
      })
      const dialog = page.getByRole('dialog', {
        name: 'Withdraw from all targets',
      })
      const confirm = dialog.getByRole('button', { name: 'Confirm withdrawal' })
      const first = dialog.getByRole('textbox', {
        name: 'Deadline extension reason 1',
      })
      const second = dialog.getByRole('textbox', {
        name: 'Deadline extension reason 2',
      })
      const evidence = page.locator('html')

      await withdraw.click()
      await expect(dialog).toContainText(
        '2 assignment targets across 2 devices',
      )
      await expect(dialog).toContainText(targetID(1))
      await expect(dialog).toContainText(targetID(2))
      await expect(dialog).toContainText('1 Dec 2026, 18:00')
      await expect(dialog).toContainText('20 Dec 2026, 18:00')
      await expect(confirm).toBeDisabled()
      await first.fill('Cancelled reason')
      await expect(confirm).toBeDisabled()
      await dialog.getByRole('button', { name: 'Cancel' }).click()
      await expect(evidence).not.toHaveAttribute('data-withdrawal-posts', /.+/u)

      await withdraw.click()
      await expect(first).toHaveValue('')
      await first.fill(' Pilot maintenance ')
      await second.fill('   ')
      await expect(confirm).toBeDisabled()
      await second.fill('Second maintenance')
      await confirm.click()
      const outcomes = page.getByRole('table', { name: 'Withdrawal outcomes' })
      for (const device of [1, 2]) {
        await expect(
          outcomes.getByRole('row').filter({ hasText: targetID(device) }),
        ).toContainText('Assignment withdrawn')
      }
      await expect(evidence).toHaveAttribute('data-withdrawal-posts', '1')
      await expect(evidence).not.toHaveAttribute('data-archive-deletes', /.+/u)
      await expect(
        page.getByRole('button', { name: 'Archive configuration' }),
      ).toBeEnabled()
    })
  },
)

test(
  'a configuration requires withdrawal then separate archive confirmation',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?withdraw-archive', async (page) => {
      const evidence = page.locator('html')
      const link = page.getByRole('link', {
        name: 'Delivery evidence for Fixture profile',
      })
      await link.click()
      await expect(
        page.getByText(
          'Withdraw from all targets, then archive this configuration.',
        ),
      ).toBeVisible()
      const archive = page.getByRole('button', {
        name: 'Archive configuration',
        exact: true,
      })
      await expect(archive).toHaveCount(0)
      const withdraw = page.getByRole('button', {
        name: 'Withdraw from all targets',
        exact: true,
      })
      await withdraw.click()
      const withdrawal = page.getByRole('dialog', {
        name: 'Withdraw from all targets',
      })
      await withdrawal.getByRole('button', { name: 'Cancel' }).click()
      await expect(evidence).not.toHaveAttribute('data-withdrawal-posts', /.+/u)
      await withdraw.click()
      await withdrawal
        .getByRole('button', { name: 'Confirm withdrawal' })
        .click()
      await expect(evidence).toHaveAttribute('data-withdrawal-posts', '1')
      await expect(
        page.getByRole('table', { name: 'Withdrawal outcomes' }),
      ).toBeVisible()
      await archive.click()
      const dialog = page.getByRole('dialog', { name: 'Archive configuration' })
      await expect(dialog).toContainText('Fixture profile')
      await dialog.getByRole('button', { name: 'Cancel' }).click()
      await expect(archive).toBeEnabled()
      await expect(evidence).toHaveAttribute(
        'data-router-url',
        `/library/configuration/profile/${targetID(5)}`,
      )
      await archive.click()
      await expect(evidence).not.toHaveAttribute('data-archive-deletes', /.+/u)
      await dialog.getByRole('button', { name: 'Confirm archive' }).click()
      await expect(evidence).toHaveAttribute('data-archive-deletes', '1')
      await expect(evidence).toHaveAttribute('data-router-url', '/library')
      await expect(page.getByRole('region', { name: 'Empty' })).toBeVisible()
      await expect(link).toHaveCount(0)
    })
  },
)

test(
  'duplicate opens a copy from the library without a selected device',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?withdraw-copy', async (page) => {
      await page
        .getByRole('link', { name: 'Delivery evidence for Fixture profile' })
        .click()
      await page.getByRole('link', { name: 'Duplicate', exact: true }).click()
      await expect(
        page.getByRole('heading', { name: 'Copy of Fixture profile' }),
      ).toBeVisible()
      const target = page.getByRole('combobox', { name: 'Individual device' })
      await expect(target).toHaveValue('')
      await expect(
        target.getByRole('option', {
          name: /Fixture workbench.*FIXTURE-MAC-SERIAL/u,
        }),
      ).toHaveAttribute('value', targetID(1))
      await page.getByText('Copied settings', { exact: true }).click()
      await expect(page.getByText(/app\.example\.extension/u)).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Save', exact: true }),
      ).toHaveCount(0)
    })
  },
)

test(
  'a read-only configuration role cannot start withdrawal',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?withdraw-reader', async (page) => {
      await page
        .getByRole('link', { name: 'Delivery evidence for Fixture profile' })
        .click()
      await expect(
        page.getByRole('heading', { name: 'Fixture profile' }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', {
          name: 'Withdraw from all targets',
          exact: true,
        }),
      ).toHaveCount(0)
    })
  },
)

for (const [fixtureMode, message] of [
  ['withdraw-empty', 'There are no assignments to withdraw.'],
  ['withdraw-failed', 'The withdrawal preview could not be loaded.'],
]) {
  test(
    `configuration withdrawal cannot be confirmed with ${fixtureMode} preview`,
    { timeout: 60_000 },
    async () => {
      await withTargetBuilder(`?${fixtureMode}`, async (page) => {
        await page
          .getByRole('link', { name: 'Delivery evidence for Fixture profile' })
          .click()
        await page
          .getByRole('button', {
            name: 'Withdraw from all targets',
            exact: true,
          })
          .click()
        await expect(page.getByRole('dialog')).toContainText(message)
        await expect(
          page.getByRole('button', { name: 'Confirm withdrawal' }),
        ).toHaveCount(0)
        await expect(page.locator('html')).not.toHaveAttribute(
          'data-withdrawal-posts',
          /.+/u,
        )
      })
    },
  )
}

test(
  'installed app opens a block draft and publishes only eligible group members',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?block-app', async (page) => {
      const row = page.getByRole('row', { name: /com.example.synthetic/u })
      await row.getByRole('link', { name: 'Block app' }).click()
      await expect(
        page.getByRole('heading', { name: 'Block app' }),
      ).toBeVisible()
      await expect(
        page.getByText('com.example.synthetic', { exact: true }),
      ).toBeVisible()
      await expect(
        page.getByText(/supervised iPhone or iPad.*27\.0/u),
      ).toBeVisible()
      const publish = page.getByRole('button', { name: 'Publish block' })
      await expect(publish).toBeDisabled()
      const target = page.getByRole('combobox', { name: 'Target', exact: true })
      await target.selectOption(targetID(7))
      const preview = page.getByRole('table', { name: 'App block targets' })
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(2), 'u') }),
      ).toContainText('Eligible')
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(1), 'u') }),
      ).toContainText('Not an iPhone or iPad')
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(3), 'u') }),
      ).toContainText('Supervision not confirmed')
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(4), 'u') }),
      ).toContainText('Needs iOS or iPadOS 27.0 or later')
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(9), 'u') }),
      ).toContainText('No active enrolment evidence')
      await expect(publish).toBeEnabled()
      await publish.click()
      await expect(page.getByRole('alert')).toContainText(
        'activation was not confirmed',
      )
      await expect(target).toBeDisabled()
      await page.getByRole('button', { name: 'Retry publish' }).click()
      // The synthetic fetch accepts only one exact deny and its exact
      // activation, both scoped to the one eligible device.
      await expect(
        page.getByRole('link', { name: 'View configuration' }),
      ).toBeVisible()
    })
  },
)

test(
  'fleet software block draft requires a target group and lists ineligible devices',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?block-app-fleet', async (page) => {
      await expect(
        page.getByRole('heading', { name: 'Block app' }),
      ).toBeVisible()
      await expect(
        page.getByText('com.example.synthetic', { exact: true }),
      ).toBeVisible()
      await expect(
        page.getByText(/supervised iPhone or iPad.*27\.0/u),
      ).toBeVisible()
      const target = page.getByRole('combobox', { name: 'Target', exact: true })
      await expect(
        target.locator('option', { hasText: 'This device' }),
      ).toHaveCount(0)
      const publish = page.getByRole('button', { name: 'Publish block' })
      await expect(publish).toBeDisabled()
      await target.selectOption(targetID(7))
      const preview = page.getByRole('table', { name: 'App block targets' })
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(2), 'u') }),
      ).toContainText('Eligible')
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(1), 'u') }),
      ).toContainText('Not an iPhone or iPad')
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(3), 'u') }),
      ).toContainText('Supervision not confirmed')
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(4), 'u') }),
      ).toContainText('Needs iOS or iPadOS 27.0 or later')
      await expect(
        preview.getByRole('row', { name: new RegExp(targetID(9), 'u') }),
      ).toContainText('No active enrolment evidence')
      await expect(publish).toBeEnabled()
    })
  },
)

test(
  'installed app authoring is not offered without the write capability',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?block-viewer', async (page) => {
      const row = page.getByRole('row', { name: /com.example.synthetic/u })
      await expect(row).toBeVisible()
      await expect(row.getByRole('link', { name: 'Block app' })).toHaveCount(0)
    })
  },
)

for (const mode of ['block-session-replaced', 'block-cookie-replaced']) {
  test(
    `app block does not activate after ${mode}`,
    { timeout: 60_000 },
    async () => {
      await withTargetBuilder(`?${mode}`, async (page) => {
        await page.getByRole('link', { name: 'Block app' }).click()
        const target = page.getByRole('combobox', {
          name: 'Target',
          exact: true,
        })
        await target.selectOption('direct-device')
        await page.getByRole('button', { name: 'Publish block' }).click()
        const evidence = page.locator('html')
        await expect(evidence).toHaveAttribute('data-block-receipt', 'pending')
        if (mode === 'block-session-replaced') {
          await page.evaluate(() =>
            window.dispatchEvent(new Event('fixture-replace-block-session')),
          )
          await expect(target).toHaveValue('')
        } else {
          // Simulate a replacement in another tab before this view refreshes.
          await page.evaluate(() => {
            document.cookie =
              '__Host-brewmdm-csrf=fixture-replacement; Path=/; Secure'
          })
        }
        await page.evaluate(() =>
          window.dispatchEvent(new Event('fixture-release-block-save')),
        )
        await expect(evidence).toHaveAttribute('data-block-receipt', 'consumed')
        await expect(evidence).not.toHaveAttribute(
          'data-block-activation',
          'sent',
        )
        await expect(
          page.getByRole('button', { name: 'Retry publish' }),
        ).toHaveCount(0)
      })
    },
  )
}

async function targetDevice(page, modelFamily) {
  const checkbox = page.getByRole('checkbox', {
    name: new RegExp(`include\\s*${modelFamily}$`, 'u'),
  })
  await expect(checkbox).toBeVisible()
  return checkbox
}

test(
  'a changed profile previews only checked enrolments, separately from prior accepted delivery requests',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?two-macs', async (page) => {
      await page
        .getByRole('button', { name: 'Profile payloads', exact: true })
        .click()
      await page.getByRole('button', { name: /Login Window/ }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      const mac = await targetDevice(page, 'Mac')
      const secondMac = page.getByRole('checkbox', {
        name: /Second Mac.*include\s*Mac, 15.0$/u,
      })
      await mac.check()
      await secondMac.check()
      await page.getByRole('button', { name: 'Publish to 2 devices' }).click()
      await expect(
        page.getByText(/saved and assigned to 2 devices/u),
      ).toBeVisible()
      await page.getByRole('button', { name: /Configure/u }).click()
      await page
        .getByLabel('Name', { exact: true })
        .fill('Changed fixture profile')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await expect(secondMac).toBeChecked()
      await secondMac.uncheck()
      const preview = page.getByRole('region', {
        name: 'Preview before publish',
      })
      await expect(preview).toContainText(targetID(1))
      await expect(preview).not.toContainText('Second Mac')
      await expect(preview).not.toContainText(targetID(2))
      await expect(preview).toContainText('macOS')
      await expect(preview).not.toContainText('iPadOS')
      const previous = page.getByRole('region', {
        name: 'Prior profile delivery requests',
      })
      await expect(previous).toContainText(targetID(2))
      await expect(previous).toContainText('not proof')
      await expect(
        page.getByRole('button', { name: 'Publish to 1 device', exact: true }),
      ).toBeEnabled()
    })
  },
)

test(
  'a failed group preview can be retried without losing direct targets or exclusions',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?preview-retry', async (page) => {
      await page.getByLabel('Search types').fill('com.apple.loginwindow')
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      const direct = page.getByRole('checkbox', {
        name: /^Fixture workbench · FIXTURE-MAC-SERIAL\s*include\s*Mac$/u,
      })
      await direct.check()
      const include = page.getByRole('checkbox', {
        name: 'All devices (macOS)',
        exact: true,
      })
      const exclude = page.getByRole('checkbox', {
        name: 'Exclude: Pilot ring',
        exact: true,
      })
      await include.check()
      await exclude.check()
      await expect(
        page.getByText(/These changes persist if the preview fails/u),
      ).toBeVisible()
      await page
        .getByRole('button', {
          name: 'Apply direct changes and preview group',
          exact: true,
        })
        .click()
      const preview = page.getByRole('region', {
        name: 'Preview before publish',
      })
      const evidence = page.locator('html')
      await expect(evidence).toHaveAttribute('data-preview-attempts', '1')
      await expect(evidence).toHaveAttribute('data-publication-attempts', '0')
      await preview.getByRole('button', { name: 'Retry group preview' }).click()
      const targets = preview.getByRole('table', { name: 'Preview targets' })
      await expect(targets.getByRole('row')).toHaveCount(3)
      await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', {
          value: {
            writeText: async (value) => {
              document.documentElement.dataset.copiedTarget = value
            },
          },
        })
      })
      for (const [name, id, channel] of [
        [
          'Fixture group workbench · FIXTURE-GROUP-SERIAL',
          targetID(20),
          'Device',
        ],
        ['Fixture workbench · FIXTURE-MAC-SERIAL', targetID(1), 'Not included'],
      ]) {
        const row = targets.getByRole('row').filter({ hasText: name })
        await expect(
          row.getByRole('cell', { name: channel, exact: true }),
        ).toBeVisible()
        await expect(row).not.toContainText(id)
        await row
          .getByRole('button', { name: 'Device actions', exact: true })
          .click()
        await page
          .getByRole('menuitem', { name: 'Copy device ID', exact: true })
          .click()
        await expect(evidence).toHaveAttribute('data-copied-target', id)
      }
      await expect(preview).toContainText('macOS')
      await expect(preview).not.toContainText('iPadOS')
      await expect(direct).toBeChecked()
      await expect(include).toBeChecked()
      await expect(exclude).toBeChecked()
      await expect(
        page.getByRole('button', { name: 'Publish to 2 devices' }),
      ).toBeEnabled()
      await expect(evidence).toHaveAttribute('data-preview-attempts', '2')
      await expect(evidence).toHaveAttribute('data-publication-attempts', '0')
      await expect(evidence).toHaveAttribute(
        'data-direct-targets',
        JSON.stringify([targetID(1)]),
      )
      await expect(preview).toContainText('Fixture group workbench')
      await preview
        .getByRole('button', { name: 'Refresh group preview' })
        .click()
      await expect(preview).toContainText('0 new · 0 changed · 1 withdrawn')
      await expect(
        page.getByRole('button', { name: 'Publish to 1 device', exact: true }),
      ).toBeEnabled()
      await expect(evidence).toHaveAttribute('data-preview-attempts', '3')
      await expect(evidence).toHaveAttribute('data-publication-attempts', '0')
      await expect(evidence).toHaveAttribute(
        'data-direct-targets',
        JSON.stringify([targetID(1)]),
      )
    })
  },
)

test(
  'retained direct declaration channels come from exact assignment evidence or stay unknown',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?edit', async (page) => {
      await page.getByRole('button', { name: 'Next: targets' }).click()
      const mac = await targetDevice(page, 'Mac')
      const preview = page.getByRole('region', {
        name: 'Preview before publish',
      })
      await expect(preview).toContainText(`${targetID(3)}: User`)
      await expect(preview).toContainText(`${targetID(4)}: Unknown`)
      await expect(preview).not.toContainText('New direct assignment channel')
      await mac.check()
      await expect(preview).toContainText('New direct assignment channel')
      await expect(preview).toContainText(`${targetID(3)}: User`)
      await expect(preview).toContainText(`${targetID(4)}: Unknown`)
    })
  },
)

test(
  'a published profile opens the exact enrolment receipt without borrowing an acknowledgement from another revision',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('', async (page) => {
      await page
        .getByRole('button', { name: 'Profile payloads', exact: true })
        .click()
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await (await targetDevice(page, 'Mac')).check()
      await page
        .getByRole('button', { name: 'Publish to 1 device', exact: true })
        .click()
      const publishedRevision = targetID(5)
      const link = page.getByRole('link', { name: 'View delivery evidence' })
      await expect(link).toHaveAttribute(
        'href',
        `/library/configuration/profile/${publishedRevision}?enrolment=${targetID(1)}`,
      )
      await link.click()
      await expect(
        page.getByRole('heading', { name: 'Fixture profile' }),
      ).toBeVisible()
      const table = page.getByRole('table', {
        name: 'Profile delivery receipts',
      })
      await expect(table.getByRole('row')).toHaveCount(3)
      const current = table.getByRole('row').filter({
        has: page.getByText('queued', { exact: true }),
      })
      await expect(current).toContainText('Delivery requested')
      await expect(current.getByText('queued', { exact: true })).toBeVisible()
      await expect(
        current
          .getByRole('cell', { name: /Current library revision/u })
          .getByText(publishedRevision, { exact: true }),
      ).toBeVisible()
      await expect(current).toContainText('No command result recorded')
      await expect(current.locator('time')).toHaveAttribute(
        'datetime',
        '2026-01-01T00:00:00.000Z',
      )
      const earlier = table.getByRole('row').filter({ hasText: targetID(11) })
      await expect(earlier).toContainText('Different revision')
      await expect(
        earlier.getByText('Acknowledged', { exact: true }),
      ).toBeVisible()
      await expect(earlier).toContainText('Result time unavailable')
    })
  },
)

test(
  'profile detail distinguishes an empty enrolment history from a failed evidence read',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?profile', async (page) => {
      await page
        .getByRole('link', { name: 'Delivery evidence for Fixture profile' })
        .click()
      const enrolment = page.getByLabel('MDM enrolment ID', { exact: true })
      const read = page.getByRole('button', {
        name: 'Read evidence',
        exact: true,
      })
      await enrolment.fill(targetID(2))
      await read.click()
      const empty = page.getByText(
        'No receipts for this profile on this enrolment.',
      )
      await expect(empty).toBeVisible()
      await enrolment.fill(targetID(3))
      await read.click()
      await expect(page.getByRole('alert')).toContainText(
        'Profile delivery evidence could not be loaded',
      )
      await expect(empty).toHaveCount(0)
      await expect(
        page.getByRole('button', { name: 'Retry evidence read' }),
      ).toBeVisible()
      await expect(
        page.getByRole('link', { name: '‹ Configuration' }),
      ).toHaveAttribute('href', '/library?search=Fixture+profile')
    })
  },
)

async function withRelayBuilder(run) {
  if (!server.resolvedUrls) await server.listen()
  const browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
  try {
    const page = await browser.newPage({ serviceWorkers: 'block' })
    await page.goto(
      `${server.resolvedUrls.local[0]}test/fixtures/relay-builder.fixture.html`,
    )
    await page.getByRole('link', { name: 'New configuration' }).first().click()
    const button = (name) => page.getByRole('button', { name, exact: true })
    await page.getByRole('button', { name: /Network Relay/ }).click()
    await button('Add item').click()
    const endpoint = page.getByLabel('HTTP/2 relay URL')
    const identifier = page.getByLabel('Identifier', { exact: true })
    await endpoint.fill('https://relay.invalid/')
    await identifier.fill('example.test.relay')
    await run({ page, button, endpoint, identifier })
  } finally {
    await browser.close()
  }
}

test(
  'returning through Choose type keeps the same configuration draft and targets',
  { timeout: 60_000 },
  () =>
    withRelayBuilder(async ({ page, button, endpoint, identifier }) => {
      const device = page.getByRole('checkbox', {
        name: /^Mac\s*include\s*Mac$/u,
      })
      await button('Next: targets').click()
      await device.check()
      await expect(
        page.getByRole('region', { name: 'Preview before publish' }),
      ).toContainText(targetID(1))
      await button('‹ Configure').click()
      await expect(endpoint).toHaveValue('https://relay.invalid/')

      await button('‹ Choose type').click()
      await page.getByLabel('Search types').fill('Network Relay')
      await page.getByRole('button', { name: /Network Relay/ }).click()
      await expect(
        page.getByRole('heading', { name: 'New Network Relay', exact: true }),
      ).toBeVisible()
      await button('‹ Choose type').click()
      await expect(page.getByLabel('Search types')).toHaveValue('Network Relay')
      await button('Resume draft').click()
      await expect(endpoint).toHaveValue('https://relay.invalid/')
      await expect(identifier).toHaveValue('example.test.relay')
      await button('Next: targets').click()
      await expect(device).toBeChecked()
    }),
)

const credentialCases = [
  {
    title: 'SCEP credential',
    kind: 'scep',
    fields: [
      ['SCEP server URL (required)', 'https://scep.invalid/'],
      ['Challenge (secret)', 'fixture-scep-marker'],
    ],
  },
  {
    title: 'PKCS#12 credential',
    kind: 'identity',
    fields: [
      ['PKCS#12 password (secret) (required)', 'fixture-identity-marker'],
    ],
    file: true,
  },
  {
    title: 'User name and password credential',
    kind: 'userpassword',
    fields: [
      ['User name (required)', 'fixture-user-marker'],
      ['Password (secret)', 'fixture-password-marker'],
    ],
  },
]

for (const { title, kind, fields, file } of credentialCases) {
  test(
    `mounted builder resets ${title} draft and save on published identity change`,
    { timeout: 60_000 },
    async () => {
      if (!server.resolvedUrls) await server.listen()
      const browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      try {
        const page = await browser.newPage({ serviceWorkers: 'block' })
        await page.goto(
          `${server.resolvedUrls.local[0]}test/fixtures/relay-builder.fixture.html`,
        )
        const button = (name) => page.getByRole('button', { name, exact: true })
        const root = page.locator('#root')
        const pick = async () => {
          await page.getByLabel('Search types').fill(title)
          await page.getByRole('button', { name: new RegExp(title) }).click()
        }
        const label = (name) => page.getByLabel(name, { exact: true })
        const identifier = label('Identifier')
        const fileName = page.getByText('fixture-bytes.txt', { exact: true })
        const next = button('Next: targets')
        const publish = button('Publish to 1 device')
        const macDevice = () =>
          page.getByRole('checkbox', {
            name: /^Mac\s*include\s*Mac$/u,
          })
        const toTargets = async () => {
          await next.click()
          await macDevice().check()
          await expect(
            page.getByRole('region', { name: 'Preview before publish' }),
          ).toContainText(targetID(1))
        }
        await page
          .getByRole('link', { name: 'New configuration' })
          .first()
          .click()
        await pick()
        await identifier.fill('example.test.credential-before')
        for (const [name, marker] of fields) await label(name).fill(marker)
        if (file) {
          await label('PKCS#12 file (secret) (required)').setInputFiles({
            name: 'fixture-bytes.txt',
            mimeType: 'text/plain',
            buffer: Buffer.from('fixture file, not an identity'),
          })
          await expect(fileName).toBeVisible()
        }

        // Ordinary step navigation unmounts the form, not its owned draft.
        await toTargets()
        await button('‹ Configure').click()
        await expect(identifier).toHaveValue('example.test.credential-before')
        for (const [name, marker] of fields)
          assert.ok(
            (await label(name).inputValue()) === marker,
            'same-session navigation must preserve the credential field',
          )
        if (file) await expect(fileName).toBeVisible()

        // The fake receiver independently sees the built asset, not just input
        // values. It refuses every credential write, leaving the draft unsaved.
        await next.click()
        await expect(macDevice()).toBeChecked()
        await publish.click()
        await expect(root).toHaveAttribute(
          'data-fixture-credential-save',
          'staged',
        )
        await expect(publish).toBeEnabled()

        // The route and cookie stay put. Publish the replacement session view
        // while the old asset would otherwise still be ready to save.
        await button('Publish replacement fixture session').click()
        await expect(root).toHaveAttribute(
          'data-fixture-replacement',
          '00000000-0000-4000-8000-000000000004',
        )
        await expect(
          page.getByLabel('Search types'),
          'published identity must return the credential workspace to its picker',
        ).toBeVisible()
        await expect(publish).toHaveCount(0)

        // Prove the fresh request reached the receiver with the new identity,
        // a clean declaration payload and no separate upload.
        await pick()
        await expect(identifier).toHaveValue('')
        for (const [name] of fields)
          assert.ok(
            (await label(name).inputValue()) === '',
            'the fresh credential field must be blank',
          )
        if (file) await expect(fileName).toHaveCount(0)
        await identifier.fill('example.test.credential-after')
        await toTargets()
        await publish.click()
        await expect(root).toHaveAttribute(
          'data-fixture-fresh-credential-type',
          `com.apple.asset.credential.${kind}`,
        )
        await expect(root).toHaveAttribute(
          'data-fixture-fresh-credential-payload',
          'clean',
        )
        await expect(root).toHaveAttribute(
          'data-fixture-fresh-credential-asset',
          'absent',
        )
      } finally {
        await browser.close()
      }
    },
  )
}

test(
  'relay tab resume hides the draft during a same-cookie role recheck and clears it after demotion',
  { timeout: 60_000 },
  () =>
    withRelayBuilder(async ({ page, button, endpoint, identifier }) => {
      const add = button('Add protected header')
      const value = page.getByLabel('Header value')
      const cleared = page.getByText(/protected headers were cleared/i)
      const resume = () =>
        page.evaluate(() => window.dispatchEvent(new Event('pageshow')))
      await add.click()
      await value.fill('fixture-value')
      await button('Hold next session read').click()
      await resume()
      await expect(value).toHaveCount(0)
      await expect(add).toHaveCount(0)
      await expect(cleared).toHaveCount(0)

      // A newer response revokes eligibility without touching the cookie or
      // replacing the fixture's mounted CapabilityProvider session view.
      await button('Toggle fixture server role').click()
      await resume()
      await expect(cleared).toBeVisible()
      await button('Finish held session read').click()
      await expect(page.locator('#root')).toHaveAttribute(
        'data-fixture-session',
        'held-response-read',
      )
      await page.evaluate(() => new Promise(requestAnimationFrame))
      await expect(value).toHaveCount(0)
      await expect(add).toHaveCount(0)
      await expect(cleared).toBeVisible()
      await expect(endpoint).toHaveValue('https://relay.invalid/')
      await expect(identifier).toHaveValue('example.test.relay')
    }),
)

test(
  'ordinary relay save completion preserves a protected draft staged while the save was pending',
  { timeout: 60_000 },
  () =>
    withRelayBuilder(async ({ page, button }) => {
      await button('Hold next ordinary save').click()
      const next = button('Next: targets')
      await next.click()
      await page
        .getByRole('checkbox', { name: /^Mac\s*include\s*Mac$/u })
        .check()
      await expect(
        page.getByRole('region', { name: 'Preview before publish' }),
      ).toContainText(targetID(1))
      await button('Publish to 1 device').click()
      await expect(page.locator('#root')).toHaveAttribute(
        'data-fixture-save',
        'ordinary-pending',
      )
      await button('‹ Configure').click()
      const value = page.getByLabel('Header value')
      await button('Add protected header').click()
      await value.fill('fixture-value')
      await expect(next).toBeEnabled()
      await button('Finish ordinary save').click()
      // Completion must not let the unsent draft become an update to the
      // newly saved declaration, nor silently drop it to enable publishing.
      await expect(next).toBeDisabled()
      await expect(value).toHaveValue('fixture-value')
      await button('Remove header').click()
      await expect(next).toBeEnabled()
    }),
)

test(
  'a mounted relay builder requires HTTPS only for protected header drafts',
  { timeout: 60_000 },
  async () => {
    if (!server.resolvedUrls) await server.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    try {
      const page = await browser.newPage({ serviceWorkers: 'block' })
      await page.goto(
        `${server.resolvedUrls.local[0]}test/fixtures/relay-builder.fixture.html`,
      )
      await page
        .getByRole('link', { name: 'New configuration' })
        .first()
        .click()
      await page.getByRole('button', { name: /Network Relay/ }).click()
      await page.getByRole('button', { name: 'Add item' }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.relay')
      const http2 = page.getByLabel('HTTP/2 relay URL')
      const http3 = page.getByLabel('HTTP/3 relay URL')
      const add = page.getByRole('button', { name: 'Add protected header' })
      const next = page.getByRole('button', { name: 'Next: targets' })

      await http2.fill('http://relay.invalid/')
      await expect(add).toBeDisabled()
      await expect(next).toBeEnabled()
      await http3.fill('https://relay.invalid/{target_host}/{target_port}')
      await expect(add).toBeDisabled()
      await http2.fill('')
      await expect(add).toBeEnabled()
      await add.click()
      const header = page.getByLabel('Header value')
      await expect(header).toBeEnabled()

      await http2.fill('http://relay.invalid/')
      await expect(header).toBeDisabled()
      await expect(next).toBeDisabled()
      await page.getByRole('button', { name: 'Remove header' }).click()
      await http3.fill('')
      await next.click()
      await expect(
        page.getByRole('button', { name: 'Publish to 0 devices' }),
      ).toBeVisible()
      await expect(page.locator('#root')).not.toHaveAttribute(
        'data-fixture-save',
      )
    } finally {
      await browser.close()
    }
  },
)

test(
  'a mounted relay builder drops stale protected drafts and posts only with the matching session proof',
  { timeout: 60_000 },
  async () => {
    if (!server.resolvedUrls) await server.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    try {
      const page = await browser.newPage({ serviceWorkers: 'block' })
      await page.goto(
        `${server.resolvedUrls.local[0]}test/fixtures/relay-builder.fixture.html`,
      )
      await page
        .getByRole('link', { name: 'New configuration' })
        .first()
        .click()
      const pickRelay = () =>
        page.getByRole('button', { name: /Network Relay/ }).click()
      const addHeader = page.getByRole('button', {
        name: 'Add protected header',
      })
      const headerValue = page.getByLabel('Header value')
      const endpoint = page.getByLabel('HTTP/2 relay URL')
      const identifier = page.getByLabel('Identifier', { exact: true })
      const next = page.getByRole('button', { name: 'Next: targets' })
      const click = (name) =>
        page.getByRole('button', { name, exact: true }).click()
      const root = page.locator('#root')
      const stageHeader = async () => {
        await addHeader.click()
        await headerValue.fill('fixture-value')
      }
      const checkDevice = () =>
        page
          .getByRole('checkbox', {
            name: /^Mac\s*include\s*Mac$/u,
          })
          .check()
      const publish = () => click('Publish to 1 device')
      const toTargets = async () => {
        await next.click()
        await expect(
          page.getByText('Fleet groups', { exact: true }),
        ).toHaveCount(0)
        await checkDevice()
      }
      const backToIntactForm = async () => {
        await click('‹ Configure')
        await expect(headerValue).toHaveCount(0)
        await expect(endpoint).toHaveValue('https://relay.invalid/')
        await expect(identifier).toHaveValue('example.test.relay')
      }
      await pickRelay()
      await click('Add item')
      await endpoint.fill('https://relay.invalid/')
      await identifier.fill('example.test.relay')

      // A positive view alone cannot stage against a different cookie.
      await click('Replace proof only')
      await addHeader.click()
      await expect(headerValue).toHaveCount(0)
      await click('Restore fixture proof')
      const cleared = page.getByText(/protected headers were cleared/i)
      await stageHeader()
      await toTargets()
      await click('Replace with eligible session')
      await expect(cleared).toBeVisible()
      await publish()
      await expect(root).not.toHaveAttribute('data-fixture-save')
      await backToIntactForm()
      await click('Replace with omitted eligibility')
      await expect(addHeader).toHaveCount(0)
      await click('Replace with false eligibility')
      await expect(addHeader).toHaveCount(0)
      await click('Restore fixture proof')
      await click('Read eligible session')

      // Resume the mounted form without replacing the session view or using a
      // builder control. The fixture's API adapter never sends network traffic.
      for (const event of ['visibilitychange', 'focus', 'pageshow']) {
        const resume = () =>
          page.evaluate((event) => {
            const target = event === 'visibilitychange' ? document : window
            target.dispatchEvent(new Event(event))
          }, event)
        await stageHeader()
        await resume()
        await expect(headerValue).toHaveAttribute('type', 'password')
        await expect(headerValue).toHaveValue('fixture-value')
        await expect(cleared).toHaveCount(0)

        await click('Replace proof only')
        await resume()
        await expect(headerValue).toHaveCount(0)
        await expect(cleared).toBeVisible()
        await expect(endpoint).toHaveValue('https://relay.invalid/')
        await expect(identifier).toHaveValue('example.test.relay')
        await expect(root).not.toHaveAttribute('data-fixture-save')
        await click('Restore fixture proof')
      }
      await stageHeader()

      // The provider can still show the old view after a cookie change.
      await toTargets()
      await click('Replace proof only')
      await publish()
      await expect(cleared).toBeVisible()
      await expect(root).not.toHaveAttribute('data-fixture-save')
      await click('Restore fixture proof')
      await publish()
      await expect(cleared).toBeVisible()
      await expect(root).not.toHaveAttribute('data-fixture-save')
      await backToIntactForm()
      await stageHeader()

      // If the cookie changes after the check, the in-memory adapter must
      // receive the captured proof, never the replacement. It refuses the write.
      await toTargets()
      await click('Replace proof after next read')
      await publish()
      await expect(root).toHaveAttribute(
        'data-fixture-save',
        'stale-proof-refused',
      )
      await expect(cleared).toBeVisible()
      await click('Restore fixture proof')
      await backToIntactForm()
      await stageHeader()

      // Refusal also clears a draft whose proof has not changed.
      await toTargets()
      await click('Toggle fixture write refusal')
      await publish()
      await expect(root).toHaveAttribute('data-fixture-save', 'writer-refused')
      await expect(cleared).toBeVisible()
      await click('Toggle fixture write refusal')
      await backToIntactForm()
      await stageHeader()
      await expect(
        page.getByRole('complementary', { name: 'Preview and validation' }),
      ).not.toContainText('fixture-value')
      await toTargets()
      await publish()
      await expect(page.locator('#root')).toHaveAttribute(
        'data-fixture-save',
        'protected',
      )
      await expect(
        page.getByText(/saved and assigned to 1 device$/u),
      ).toBeVisible()
    } finally {
      await browser.close()
    }
  },
)

for (const theme of ['light', 'dark']) {
  test(
    `Library authoring and unsigned profile import in ${theme}`,
    { timeout: 60_000 },
    async () => {
      await withTargetBuilder('?walk', async (page) => {
        const applyTheme = async () => {
          await page.addStyleTag({ url: '/src/style.css?direct' })
          await page.evaluate(
            (value) => (document.documentElement.dataset.theme = value),
            theme,
          )
        }
        await applyTheme()
        const click = async (name) =>
          page
            .getByRole('button', { name, exact: true })
            .click({ timeout: 5000 })
        await page
          .getByRole('link', { name: 'New configuration' })
          .first()
          .click()
        const search = page.getByLabel('Search types')
        await click('All types')
        await search.fill('com.apple.loginwindow')
        const row = page
          .getByRole('row')
          .filter({ hasText: 'com.apple.loginwindow' })
        await expect(row).toContainText('Profile payload')
        await expect(row).toContainText('macOS 10.7+')
        await search.fill('customise sign-in')
        await expect(row).toBeVisible()
        await search.fill('login screen')
        await expect(row).toBeVisible()
        await row.getByRole('button').click()
        const identifier = page.getByLabel('Identifier', { exact: true })
        const name = page.getByLabel('Name', { exact: true })
        await name.fill('Sign-in options')
        await identifier.fill('com.example.pppc.screen-capture')
        await click('Next: targets')
        await expect(identifier).toHaveAttribute('aria-invalid', 'true')
        await identifier.fill('example.test.targets')
        await expect(name).toHaveValue('Sign-in options')
        await click('Next: targets')
        const mac = await targetDevice(page, 'Mac')
        await mac.check()
        const preview = page.getByRole('region', {
          name: 'Preview before publish',
        })
        await expect(preview).toContainText(targetID(1))
        await expect(preview).toContainText('Profile draft channel')
        await expect(preview).toContainText('Excluded groups')
        await click('‹ Configure')
        await click('‹ Choose type')
        await expect(search).toHaveValue('login screen')
        await search.fill('')
        await expect(
          page.getByRole('button', { name: 'All types', pressed: true }),
        ).toBeVisible()
        await click('Resume draft')
        await expect(name).toHaveValue('Sign-in options')
        await expect(identifier).toHaveValue('example.test.targets')
        await click('Next: targets')
        await expect(mac).toBeChecked()
        await click('Publish to 1 device')
        await page.getByRole('link', { name: 'View delivery evidence' }).click()
        await expect(
          page
            .getByRole('table', { name: 'Profile delivery receipts' })
            .getByRole('row')
            .filter({ hasText: targetID(5) }),
        ).toContainText('queued')

        await page.reload()
        await applyTheme()
        const beforeImport = page.url()
        await page.getByRole('button', { name: 'Import a profile' }).click()
        await expect(
          page.getByRole('dialog', { name: 'Import profile' }),
        ).toBeVisible()
        assert.equal(page.url(), beforeImport)
        await page.getByLabel('Unsigned mobileconfig file').setInputFiles({
          name: 'legacy.mobileconfig',
          mimeType: 'application/x-apple-aspen-config',
          buffer: Buffer.from(`<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>example.test.targets</string>
<key>PayloadUUID</key><string>${targetID(71)}</string>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.loginwindow</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>example.test.targets.login</string>
<key>PayloadUUID</key><string>${targetID(72)}</string>
<key>SHOWFULLNAME</key><true/>
</dict></array></dict></plist>`),
        })
        await click('Save to library')
        await page
          .getByRole('link', { name: 'Open profile to assign groups' })
          .click()
        await expect(
          page.getByRole('tab', { name: 'Delivery evidence' }),
        ).toBeVisible()
      })
    },
  )
}

test('group previews only suggest assignment to someone who can read groups', async () => {
  await withTargetBuilder('?no-group-read', async (page) => {
    await page.getByLabel('Search types').fill('com.apple.loginwindow')
    await page.getByRole('button', { name: /Login Window/u }).click()
    await page
      .getByLabel('Identifier', { exact: true })
      .fill('example.test.targets')
    await page.getByRole('button', { name: 'Next: targets' }).click()
    await page
      .getByRole('checkbox', { name: 'Pilot ring', exact: true })
      .check()
    await expect(
      page.getByText(/Group previews here cover Macs/u),
    ).toBeVisible()
    await expect(page.getByText(/Assign to a group/u)).toHaveCount(0)
  })
})

test(
  'draft group impact is available before saving or sending',
  { timeout: 60000 },
  async () => {
    await withTargetBuilder('?group-only', async (page) => {
      await page.getByLabel('Search types').fill('com.apple.loginwindow')
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      const group = page.getByRole('checkbox', {
        name: 'Pilot ring',
        exact: true,
      })
      await expect(group).toHaveAccessibleDescription('1 member')
      await group.check()
      const impact = page.getByRole('region', { name: 'Group impact' })
      await expect(impact).toContainText('1 eligible device')
      await expect(impact).toContainText('Sign-in baseline')
      for (const title of [
        'Updated (0)',
        'Added (1)',
        'Removed (0)',
        'Unchanged (0)',
      ]) {
        await impact.getByText(title, { exact: true }).click()
      }
      await expect(impact.getByRole('listitem')).toContainText(targetID(1))
      await page
        .getByRole('checkbox', { name: 'All devices (macOS)', exact: true })
        .check()
      await expect(impact).toContainText('0 eligible devices')
      await expect(impact).not.toContainText('Sign-in baseline')
      await impact.getByText('Ineligible or unconfirmed (1)').click()
      await expect(impact.getByRole('listitem')).toContainText(
        'Requires a Mac device enrolment.',
      )
      await expect(page.locator('html')).not.toHaveAttribute(
        'data-profile-writes',
        /./u,
      )
      await expect(page.locator('html')).toHaveAttribute(
        'data-publication-attempts',
        '0',
      )
    })
  },
)

test(
  'a group-only profile can be revised, previewed and published without direct delivery',
  { timeout: 60000 },
  async () => {
    await withTargetBuilder('?group-only', async (page) => {
      await page.getByLabel('Search types').fill('com.apple.loginwindow')
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await page
        .getByRole('checkbox', { name: 'Pilot ring', exact: true })
        .check()
      await page
        .getByRole('button', { name: 'Save and preview group', exact: true })
        .click()
      const evidence = page.locator('html')
      await expect(
        page.getByRole('table', { name: 'Preview targets' }),
      ).toBeVisible()
      await expect(
        page.getByText(/Group previews here cover Macs.*Assign to a group/u),
      ).toBeVisible()
      await expect(
        page.getByRole('link', { name: 'Open saved profile' }),
      ).toHaveAttribute('href', '/library/configuration/profile/' + targetID(5))
      await expect(evidence).toHaveAttribute('data-profile-writes', '1')
      await expect(evidence).not.toHaveAttribute('data-direct-delivery', 'true')
      await expect(evidence).toHaveAttribute('data-publication-attempts', '0')
      await page
        .getByRole('button', { name: '‹ Configure', exact: true })
        .click()
      await page
        .getByLabel('Name', { exact: true })
        .fill('Revised sign-in options')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await page
        .getByRole('button', {
          name: /^(Save and preview group|Publish to 0 devices)$/u,
        })
        .click()
      await expect(
        page.getByRole('link', { name: 'Open saved profile' }),
      ).toHaveAttribute(
        'href',
        '/library/configuration/profile/' + targetID(36),
      )
      await expect(
        page.getByRole('table', { name: 'Preview targets' }),
      ).toBeVisible()
      await expect(evidence).toHaveAttribute(
        'data-preview-source',
        targetID(36),
      )
      await expect(evidence).toHaveAttribute('data-publication-attempts', '0')
      await expect(evidence).not.toHaveAttribute('data-direct-delivery', 'true')
      await page
        .getByRole('button', { name: 'Publish to 1 device', exact: true })
        .click()
      await expect(
        page.getByRole('link', { name: 'View delivery evidence' }),
      ).toBeVisible()
      await expect(evidence).toHaveAttribute('data-publication-attempts', '1')
      await expect(evidence).toHaveAttribute('data-profile-writes', '1')
    })
  },
)

test(
  'a blocked group still permits a direct change before a fresh preview',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?blocked-direct', async (page) => {
      const click = (name) =>
        page.getByRole('button', { name, exact: true }).click()
      const evidence = page.locator('html')
      await page.getByLabel('Search types').fill('com.apple.loginwindow')
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await click('Next: targets')
      const group = page.getByRole('checkbox', {
        name: 'Pilot ring',
        exact: true,
      })
      await group.check()
      await click('Save and preview group')
      await expect(evidence).toHaveAttribute('data-preview-source', targetID(5))
      const mac = await targetDevice(page, 'Mac')
      await mac.check()
      await expect(evidence).toHaveAttribute('data-preview-count', '2')
      await expect(page.getByText(/Publication blocked/u)).toBeVisible()
      const direct = page.getByRole('button', {
        name: 'Apply direct changes and preview group',
      })
      await expect(direct).toBeEnabled()
      const override = page.getByRole('button', {
        name: 'Publish to 1, leave 1 out',
      })
      await expect(override).toBeDisabled()
      await direct.click()
      await expect(evidence).toHaveAttribute('data-direct-delivery', 'true')
      await expect(evidence).toHaveAttribute('data-preview-count', '3')
      await expect(evidence).toHaveAttribute('data-publication-attempts', '0')
      await expect(override).toBeDisabled()
      await page
        .getByLabel('Reason', { exact: true })
        .fill('Excluded device is under review')
      await expect(override).toBeEnabled()
    })
  },
)

test(
  'an unassigned profile can be revised without publishing or repeating the import',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?profile-revisions', async (page) => {
      const button = (name) => page.getByRole('button', { name, exact: true })
      const evidence = page.locator('html')
      const save = button('Save without assigning')
      const link = page.getByRole('link', { name: 'Open saved configuration' })
      await page.getByLabel('Search types').fill('com.apple.loginwindow')
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await button('Next: targets').click()
      await save.click()
      await expect(link).toHaveAttribute(
        'href',
        '/library/configuration/profile/' + targetID(5),
      )
      await expect(save).toHaveCount(0)

      await button('‹ Configure').click()
      await page
        .getByLabel('Name', { exact: true })
        .fill('Revised sign-in options')
      await button('Next: targets').click()
      await expect(save).toBeEnabled()
      const mac = await targetDevice(page, 'Mac')
      await mac.check()
      await expect(save).toHaveCount(0)
      await expect(button('Publish to 1 device')).toBeEnabled()
      await mac.uncheck()
      await button('Review changes').click()
      await expect(
        page.getByRole('button', { name: /^Publish to/u }),
      ).toHaveCount(0)
      await save.click()
      await expect(link).toHaveAttribute(
        'href',
        '/library/configuration/profile/' + targetID(36),
      )
      await expect(save).toHaveCount(0)
      await expect(evidence).toHaveAttribute('data-saved-revision', '2')
      await expect(evidence).toHaveAttribute('data-profile-writes', '1')
      await expect(evidence).toHaveAttribute('data-publication-attempts', '0')
      await expect(evidence).not.toHaveAttribute('data-direct-delivery', 'true')
    })
  },
)

test(
  'direct delivery reuses the exact bytes of a saved profile revision',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?profile-revisions', async (page) => {
      const click = (name) =>
        page.getByRole('button', { name, exact: true }).click()
      const evidence = page.locator('html')
      await page.getByLabel('Search types').fill('com.apple.loginwindow')
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await click('Next: targets')
      const group = page.getByRole('checkbox', {
        name: 'Pilot ring',
        exact: true,
      })
      await group.check()
      await click('Save and preview group')
      await expect(evidence).toHaveAttribute('data-preview-source', targetID(5))
      await click('‹ Configure')
      await page
        .getByLabel('Name', { exact: true })
        .fill('Revised sign-in options')
      await click('Next: targets')
      await click('Save and preview group')
      await expect(evidence).toHaveAttribute(
        'data-preview-source',
        targetID(36),
      )
      await group.uncheck()
      const mac = await targetDevice(page, 'Mac')
      const secondMac = page.getByRole('checkbox', {
        name: /Second Mac.*include\s*Mac, 15.0$/u,
      })
      await mac.check()
      await secondMac.check()
      await click('Publish to 2 devices')
      await expect(evidence).toHaveAttribute(
        'data-direct-profile',
        'saved-revision',
      )
      await expect(page.getByRole('alert')).toContainText(
        'saved and assigned to 1 device',
      )
      await expect(mac).toBeChecked()
      await expect(secondMac).toBeChecked()
      await click('Publish to 2 devices')
      await expect(evidence).toHaveAttribute(
        'data-retried-same-delivery',
        'true',
      )
      await expect(
        page.getByRole('link', { name: 'View delivery evidence' }),
      ).toHaveAttribute(
        'href',
        '/library/configuration/profile/' + targetID(36),
      )

      await mac.uncheck()
      await click('‹ Configure')
      await page.getByLabel('Name', { exact: true }).fill('Direct revision')
      await click('Next: targets')
      await click('Publish to 1 device')
      await expect(page.getByRole('alert')).toContainText(
        'No device delivery was confirmed',
      )
      await expect(evidence).toHaveAttribute('data-saved-revision', '3')
      await expect(secondMac).toBeChecked()
      await click('Publish to 1 device')
      await expect(
        page.getByRole('link', { name: 'View delivery evidence' }),
      ).toHaveAttribute(
        'href',
        '/library/configuration/profile/' +
          targetID(37) +
          '?enrolment=' +
          targetID(2),
      )
      const attempts = JSON.stringify([
        `2:${targetID(1)}`,
        `2:${targetID(2)}`,
        `2:${targetID(2)}`,
        `3:${targetID(2)}`,
        `3:${targetID(2)}`,
      ])
      await expect(evidence).toHaveAttribute('data-direct-attempts', attempts)
      await expect(
        page.getByRole('region', { name: 'Prior profile delivery requests' }),
      ).toContainText(targetID(1))

      await secondMac.uncheck()
      await group.check()
      await click('‹ Configure')
      await page.getByLabel('Name', { exact: true }).fill('Group revision')
      await click('Next: targets')
      await click('Save and preview group')
      await expect(evidence).toHaveAttribute(
        'data-preview-source',
        targetID(38),
      )
      await expect(evidence).toHaveAttribute('data-direct-attempts', attempts)
      await click('Publish to 1 device')
      await expect(evidence).toHaveAttribute('data-publication-attempts', '1')
      await click('‹ Configure')
      await page
        .getByLabel('Name', { exact: true })
        .fill('Published group revision')
      await click('Next: targets')
      await click('Save and preview group')
      await expect(evidence).toHaveAttribute(
        'data-preview-source',
        targetID(39),
      )
      await expect(evidence).toHaveAttribute('data-reused-workload', 'true')
      await expect(evidence).toHaveAttribute('data-publication-attempts', '1')

      await page.evaluate(() =>
        window.dispatchEvent(new Event('fixture-competing-revision')),
      )
      await click('‹ Configure')
      await page.getByLabel('Name', { exact: true }).fill('Conflicting edit')
      await click('Next: targets')
      await group.uncheck()
      await mac.check()
      await click('Publish to 1 device')
      await expect(page.getByRole('alert')).toContainText('Nothing was saved')
      await expect(evidence).toHaveAttribute('data-saved-revision', '5')
      await expect(evidence).toHaveAttribute('data-direct-attempts', attempts)
      await click('‹ Configure')
      await expect(page.getByLabel('Name', { exact: true })).toHaveValue(
        'Conflicting edit',
      )
    })
  },
)

test(
  'a directly saved profile retries a group replacement after losing the reply',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?direct-profile-retry', async (page) => {
      const click = (name) =>
        page.getByRole('button', { name, exact: true }).click()
      const evidence = page.locator('html')
      await page.getByLabel('Search types').fill('com.apple.loginwindow')
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await click('Next: targets')
      const mac = await targetDevice(page, 'Mac')
      await mac.check()
      await click('Publish to 1 device')
      await expect(page.getByRole('alert')).toBeVisible()
      await click('Publish to 1 device')
      await expect(evidence).toHaveAttribute(
        'data-retried-same-delivery',
        'true',
      )
      await expect(evidence).toHaveAttribute(
        'data-direct-attempts',
        JSON.stringify([`1:${targetID(1)}`, `1:${targetID(1)}`]),
      )
      await expect(
        page.getByRole('link', { name: 'View delivery evidence' }),
      ).toHaveAttribute(
        'href',
        '/library/configuration/profile/' +
          targetID(5) +
          '?enrolment=' +
          targetID(1),
      )
      await mac.uncheck()
      await page
        .getByRole('checkbox', { name: 'Pilot ring', exact: true })
        .check()
      await click('‹ Configure')
      await page
        .getByLabel('Name', { exact: true })
        .fill('Revised sign-in options')
      await click('Next: targets')
      await click('Save and preview group')
      await expect(page.getByRole('alert')).toBeVisible()
      await expect(evidence).toHaveAttribute('data-saved-revision', '2')
      await click('Save and preview group')
      await expect(evidence).toHaveAttribute(
        'data-retried-same-replacement',
        'true',
      )
      await expect(evidence).toHaveAttribute('data-library-read', targetID(5))
      await expect(evidence).toHaveAttribute('data-library-reads', '1')
      await expect(evidence).toHaveAttribute(
        'data-preview-source',
        targetID(36),
      )
      await expect(evidence).toHaveAttribute(
        'data-direct-attempts',
        JSON.stringify([`1:${targetID(1)}`, `1:${targetID(1)}`]),
      )
    })
  },
)

test(
  'Firewall target review blocks a phone and mixed selection before saving',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?firewall-targets', async (page) => {
      await page
        .getByRole('region', { name: 'Starting points' })
        .getByRole('button', { name: 'Firewall', exact: true })
        .click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('com.example.firewall-targets')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      const phone = page.getByRole('checkbox', {
        name: /include\s*iPhone, 27.1$/u,
      })
      const mac = page.getByRole('checkbox', { name: /include\s*Mac, 15.1$/u })
      const review = page.getByRole('region', {
        name: 'Preview before publish',
      })
      const publish = page.getByRole('button', { name: /^Publish to/u })
      await phone.check()
      await expect(publish).toHaveCount(0)
      await expect(review).toContainText(
        'iOS is outside the supported platforms',
      )
      await mac.check()
      await expect(review).toContainText(
        '2 selected · 1 platform match · 1 incompatible · 0 unknown',
      )
      await expect(publish).toHaveCount(0)
      await expect(page.locator('html')).toHaveAttribute(
        'data-profile-writes',
        '0',
      )
      await phone.uncheck()
      const unknown = page.getByRole('checkbox', { name: /Unknown device/u })
      await unknown.check()
      await expect(review).toContainText(
        '2 selected · 1 platform match · 0 incompatible · 1 unknown',
      )
      await unknown.uncheck()
      await expect(publish).toHaveText('Publish to 1 device')
      await publish.click()
      await expect(page.locator('html')).toHaveAttribute(
        'data-profile-writes',
        '1',
      )
    })
  },
)

test(
  'optional Firewall booleans distinguish Apple defaults and save only explicit values',
  { timeout: 60_000 },
  async () => {
    const configure = async (page) => {
      await page
        .getByRole('link', { name: 'New configuration', exact: true })
        .first()
        .click()
      await page
        .getByRole('region', { name: 'Starting points' })
        .getByRole('button', { name: 'Firewall', exact: true })
        .click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('com.example.firewall')
    }
    const next = (page) =>
      page.getByRole('button', { name: 'Next: targets', exact: true }).click()
    const save = async (page) => {
      await page
        .getByRole('button', { name: 'Save without assigning', exact: true })
        .click()
      await expect(
        page.getByRole('link', { name: 'Open saved configuration' }),
      ).toBeVisible()
      return page.locator('html').getAttribute('data-last-profile')
    }

    await withTargetBuilder('?optional-booleans', async (page) => {
      await configure(page)
      for (const name of ['AllowSigned', 'AllowSignedApp']) {
        const control = page.getByRole('combobox', { name, exact: true })
        await expect(control.locator('option:checked')).toHaveText(
          'Not set (Apple default is On)',
        )
      }
      await next(page)
      const contents = await save(page)
      assert.match(contents, /<key>EnableFirewall<\/key><true\/>/u)
      assert.doesNotMatch(contents, /<key>AllowSigned(?:App)?<\/key>/u)
    })

    await withTargetBuilder('?optional-booleans', async (page) => {
      await configure(page)
      const builtIn = page.getByRole('combobox', {
        name: 'AllowSigned',
        exact: true,
      })
      const downloaded = page.getByRole('combobox', {
        name: 'AllowSignedApp',
        exact: true,
      })
      const noDefault = page.getByRole('combobox', {
        name: 'BlockAllIncoming',
        exact: true,
      })
      await builtIn.selectOption({ label: 'Off' })
      await downloaded.selectOption({ label: 'On' })
      await noDefault.selectOption({ label: 'Not set' })
      await next(page)
      await page
        .getByRole('button', { name: '‹ Configure', exact: true })
        .click()
      await expect(builtIn.locator('option:checked')).toHaveText('Off')
      await expect(downloaded.locator('option:checked')).toHaveText('On')
      await expect(noDefault.locator('option:checked')).toHaveText('Not set')
      await next(page)
      const contents = await save(page)
      assert.match(contents, /<key>AllowSigned<\/key><false\/>/u)
      assert.match(contents, /<key>AllowSignedApp<\/key><true\/>/u)
      assert.doesNotMatch(contents, /<key>BlockAllIncoming<\/key>/u)
    })

    await withTargetBuilder('?optional-booleans-reader', async (page) => {
      await configure(page)
      await expect(
        page.getByRole('combobox', { name: 'AllowSignedApp', exact: true }),
      ).toBeVisible()
      await next(page)
      await expect(
        page.getByRole('region', { name: 'Preview before publish' }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', {
          name: 'Save without assigning',
          exact: true,
        }),
      ).toHaveCount(0)
      await expect(page.locator('html')).toHaveAttribute(
        'data-profile-writes',
        '0',
      )
    })
  },
)

test(
  'all four Mac starting points open the editor prefilled and save cleanly including FileVault',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?starters', async (page) => {
      const evidence = page.locator('html')
      const starterSection = page.getByRole('region', {
        name: 'Starting points',
      })
      for (const title of ['FileVault', 'Firewall', 'Gatekeeper', 'Passcode']) {
        await expect(
          starterSection.getByRole('button', { name: title, exact: true }),
        ).toBeVisible()
      }

      // 1. Passcode starting point
      await starterSection
        .getByRole('button', { name: 'Passcode', exact: true })
        .click()
      await expect(
        page.getByRole('heading', { name: 'New Passcode:Settings' }),
      ).toBeVisible()
      await expect(page.locator('#field-RequirePasscode')).toHaveValue('true')
      await expect(page.locator('#field-MinimumLength')).toHaveValue('8')
      await expect(
        page.locator('#field-MaximumInactivityInMinutes'),
      ).toHaveValue('15')
      await expect(
        page.locator('#field-RequireComplexPasscode option:checked'),
      ).toHaveText('Not set (Apple default is Off)')
      await expect(page.locator('#field-MaximumPasscodeAgeInDays')).toHaveValue(
        '',
      )
      await expect(page.locator('#field-MaximumFailedAttempts')).toHaveValue('')
      await expect(evidence).toHaveAttribute('data-declaration-writes', '0')
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('com.example.starter-passcode')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await (await targetDevice(page, 'Mac')).check()
      await page
        .getByRole('button', { name: 'Publish to 1 device', exact: true })
        .click()
      await expect(evidence).toHaveAttribute('data-declaration-writes', '1')
      const savedDeclaration = JSON.parse(
        await evidence.getAttribute('data-last-declaration'),
      )
      assert.deepEqual(savedDeclaration, {
        type: 'com.apple.configuration.passcode.settings',
        identifier: 'com.example.starter-passcode',
        payload: {
          RequirePasscode: true,
          MinimumLength: 8,
          MaximumInactivityInMinutes: 15,
        },
        enrolmentIds: [targetID(1)],
      })
    })

    // 2. Firewall starting point
    await withTargetBuilder('?starters', async (page) => {
      const evidence = page.locator('html')
      await page
        .getByRole('region', { name: 'Starting points' })
        .getByRole('button', { name: 'Firewall', exact: true })
        .click()
      await expect(
        page.getByRole('heading', { name: 'New Firewall' }),
      ).toBeVisible()
      await expect(page.locator('#field-EnableFirewall')).toBeChecked()
      await expect(page.locator('#field-EnableStealthMode')).toHaveValue(
        'false',
      )
      await expect(page.locator('#field-BlockAllIncoming')).toHaveValue('false')
      const preview = page.getByLabel('Configuration preview')
      await expect(preview).toContainText('<key>EnableFirewall</key><true/>')
      await expect(preview).toContainText(
        '<key>EnableStealthMode</key><false/>',
      )
      await expect(preview).toContainText('<key>BlockAllIncoming</key><false/>')
      await expect(evidence).toHaveAttribute('data-profile-writes', '0')
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('com.example.starter-firewall')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await (await targetDevice(page, 'Mac')).check()
      await page
        .getByRole('button', { name: 'Publish to 1 device', exact: true })
        .click()
      await expect(evidence).toHaveAttribute('data-profile-writes', '1')
      const savedProfile = JSON.parse(
        await evidence.getAttribute('data-last-profile'),
      )
      assert.equal(savedProfile.enrolmentId, targetID(1))
      assert.match(savedProfile.contents, /com\.apple\.security\.firewall/u)
      assert.match(savedProfile.contents, /<key>EnableFirewall<\/key><true\/>/u)
      assert.match(
        savedProfile.contents,
        /<key>EnableStealthMode<\/key><false\/>/u,
      )
      assert.match(
        savedProfile.contents,
        /<key>BlockAllIncoming<\/key><false\/>/u,
      )
    })

    // 3. Gatekeeper starting point
    await withTargetBuilder('?starters', async (page) => {
      const evidence = page.locator('html')
      await page
        .getByRole('region', { name: 'Starting points' })
        .getByRole('button', { name: 'Gatekeeper', exact: true })
        .click()
      await expect(
        page.getByRole('heading', { name: 'New System Policy Control' }),
      ).toBeVisible()
      await expect(page.locator('#field-EnableAssessment')).toHaveValue('true')
      await expect(
        page.locator('#field-AllowIdentifiedDevelopers'),
      ).toHaveValue('true')
      const preview = page.getByLabel('Configuration preview')
      await expect(preview).toContainText('<key>EnableAssessment</key><true/>')
      await expect(preview).toContainText(
        '<key>AllowIdentifiedDevelopers</key><true/>',
      )
      await expect(evidence).toHaveAttribute('data-profile-writes', '0')
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('com.example.starter-gatekeeper')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await (await targetDevice(page, 'Mac')).check()
      await page
        .getByRole('button', { name: 'Publish to 1 device', exact: true })
        .click()
      await expect(evidence).toHaveAttribute('data-profile-writes', '1')
      const savedProfile = JSON.parse(
        await evidence.getAttribute('data-last-profile'),
      )
      assert.equal(savedProfile.enrolmentId, targetID(1))
      assert.match(savedProfile.contents, /com\.apple\.systempolicy\.control/u)
      assert.match(
        savedProfile.contents,
        /<key>EnableAssessment<\/key><true\/>/u,
      )
      assert.match(
        savedProfile.contents,
        /<key>AllowIdentifiedDevelopers<\/key><true\/>/u,
      )
    })

    // 4. FileVault starting point opens FileVaultEditor and saves through the FileVault editor route
    await withTargetBuilder('?starters', async (page) => {
      const evidence = page.locator('html')
      await page
        .getByRole('region', { name: 'Starting points' })
        .getByRole('button', { name: 'FileVault', exact: true })
        .click()
      await expect(
        page.getByRole('heading', { name: 'New FileVault profile' }),
      ).toBeVisible()
      await expect(page.locator('main, body').first()).toContainText(
        'Enable On, Defer true, UseRecoveryKey true',
      )
      await expect(evidence).toHaveAttribute('data-file-vault-writes', '0')
      await expect(evidence).toHaveAttribute('data-profile-writes', '0')
      await page.locator('#filevault-enrolment').selectOption(targetID(1))
      await expect(page.locator('#filevault-mode')).toHaveValue('enforce')
      await expect(page.locator('#filevault-location')).toHaveValue(
        'Managed by BrewMDM',
      )
      await expect(
        page.locator('#filevault-deferForceAtUserLoginMaxBypassAttempts'),
      ).toHaveValue('0')
      await expect(
        page.locator('#filevault-deferDontAskAtUserLogout'),
      ).not.toBeChecked()
      await expect(page.locator('#filevault-showRecoveryKey')).not.toBeChecked()
      await expect(evidence).toHaveAttribute('data-file-vault-writes', '0')
      await page
        .locator('#filevault-profile-id')
        .fill('com.example.starter-filevault')
      await page
        .getByRole('button', { name: 'Save FileVault policy', exact: true })
        .click()
      await expect(evidence).toHaveAttribute('data-file-vault-writes', '1')
      await expect(evidence).toHaveAttribute('data-profile-writes', '0')
      await expect(evidence).toHaveAttribute('data-router-url', '/library')
      const savedFileVault = JSON.parse(
        await evidence.getAttribute('data-last-file-vault'),
      )
      assert.deepEqual(savedFileVault, {
        enrolmentId: targetID(1),
        displayName: 'FileVault recovery custody',
        profileIdentifier: 'com.example.starter-filevault',
        payload: {
          mode: 'enforce',
          location: 'Managed by BrewMDM',
          deferForceAtUserLoginMaxBypassAttempts: 0,
          deferDontAskAtUserLogout: false,
          showRecoveryKey: false,
        },
      })
    })
  },
)

test(
  'builder pickers let an untouched FileVault draft leave without a warning',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?starters-anomaly', async (page) => {
      await page.getByRole('button', { name: 'FileVault', exact: true }).click()
      await expect(
        page.getByRole('heading', { name: 'New FileVault profile' }),
      ).toBeVisible()
      await page.getByRole('link', { name: 'Back to library' }).click()
      await expect(
        page.locator('html'),
        'untouched FileVault must not block navigation',
      ).toHaveAttribute('data-router-url', '/library')
    })
  },
)

test(
  'builder pickers retry failed reads and offer only named Mac device enrolments in FileVault and privacy',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?picker-retry', async (page) => {
      await expect(
        page.getByRole('heading', {
          name: 'The configuration types could not be loaded',
        }),
      ).toBeVisible()
      const retry = page.getByRole('button', { name: 'Try again', exact: true })
      await retry.click()
      await page.getByRole('button', { name: 'FileVault', exact: true }).click()
      await expect(
        page.getByText('The device list could not be loaded.', {
          exact: false,
        }),
      ).toBeVisible()
      await retry.click()
      const expectMacOptions = async (id) => {
        await expect(
          page.getByText('2 Choose device and configure', { exact: true }),
        ).toBeVisible()
        await expect(
          page.getByText('3 Targets and preview', { exact: true }),
        ).toHaveCount(0)
        const picker = page.locator(id)
        await expect(
          picker.getByRole('option', {
            name: /Fixture workbench.*FIXTURE-MAC-SERIAL/u,
          }),
        ).toHaveAttribute('value', targetID(11))
        await expect(picker.locator('option')).toHaveCount(2)
        await picker.selectOption(targetID(11))
      }
      await expectMacOptions('#filevault-enrolment')
      await page.getByRole('button', { name: /Choose type/u }).click()
      await page
        .getByRole('button', { name: 'Profile payloads', exact: true })
        .click()
      await page
        .getByRole('button', { name: /Fixture privacy preferences/u })
        .click()
      await expectMacOptions('#pppc-enrolment')
      await page
        .getByRole('button', { name: 'Load editor', exact: true })
        .click()
      await page
        .getByLabel('Profile name', { exact: true })
        .fill('Edited fixture privacy profile')
      await page.getByRole('link', { name: 'Back to library' }).click()
      const dialog = page.getByRole('dialog', {
        name: 'Discard unsaved changes?',
      })
      await expect(dialog).toBeVisible()
      await dialog.getByRole('button', { name: 'Keep editing' }).click()
      await expect(
        page.getByLabel('Profile name', { exact: true }),
      ).toHaveValue('Edited fixture privacy profile')
    })
  },
)

test(
  'builder pickers keep checked direct targets when searching by serial number',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?picker-retry', async (page) => {
      const retry = page.getByRole('button', { name: 'Try again', exact: true })
      await retry.click()
      await page
        .getByRole('button', { name: 'Profile payloads', exact: true })
        .click()
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await retry.click()
      const mac = page.getByRole('checkbox', {
        name: /Fixture workbench.*FIXTURE-MAC-SERIAL/u,
      })
      await mac.check()
      const search = page.getByRole('searchbox', {
        name: 'Search individual devices',
      })
      await search.fill('does-not-match')
      await expect(mac).toHaveCount(0)
      await expect(
        page.getByRole('button', { name: 'Publish to 1 device', exact: true }),
      ).toBeVisible()
      await search.fill('FIXTURE-MAC-SERIAL')
      await expect(mac).toBeChecked()
      await expect(
        page.getByRole('checkbox', { name: /include\s*iPad$/u }),
      ).toHaveCount(0)
    })
  },
)

test(
  'resolving a FileVault escrow anomaly stays on the builder and preserves the unsaved draft',
  { timeout: 60_000 },
  async () => {
    await withTargetBuilder('?starters-anomaly', async (page) => {
      const evidence = page.locator('html')
      await page
        .getByRole('region', { name: 'Starting points' })
        .getByRole('button', { name: 'FileVault', exact: true })
        .click()
      await page.locator('#filevault-enrolment').selectOption(targetID(1))
      await page
        .locator('#filevault-profile-id')
        .fill('com.example.starter-filevault-anomaly')
      await page
        .getByRole('button', { name: 'Resolve anomaly', exact: true })
        .click()
      await page
        .getByRole('button', { name: 'Confirm resolution', exact: true })
        .click()
      await expect(evidence).toHaveAttribute('data-anomaly-resolves', '1')
      await expect(evidence).toHaveAttribute('data-file-vault-writes', '0')
      await expect(
        page.getByText(/Anomaly resolved\. Custody status was recomputed/u),
      ).toBeVisible()
      await expect(page.locator('#filevault-profile-id')).toHaveValue(
        'com.example.starter-filevault-anomaly',
      )
      await expect(evidence).toHaveAttribute(
        'data-router-url',
        '/library/configuration/new',
      )

      // Leaving before saving still prompts via UnsavedChangesGuard.
      await page.getByRole('link', { name: 'Back to library' }).click()
      const dialog = page.getByRole('dialog', {
        name: 'Discard unsaved changes?',
      })
      await expect(dialog).toBeVisible()
      await dialog.getByRole('button', { name: 'Keep editing' }).click()
      await expect(dialog).toHaveCount(0)
      await expect(page.locator('#filevault-profile-id')).toHaveValue(
        'com.example.starter-filevault-anomaly',
      )

      // Choosing a different type also drops the editor without a route change.
      await page.getByRole('button', { name: /Choose type/u }).click()
      await expect(dialog).toBeVisible()
      await dialog.getByRole('button', { name: 'Keep editing' }).click()
      await expect(page.locator('#filevault-profile-id')).toHaveValue(
        'com.example.starter-filevault-anomaly',
      )

      // Saving the FileVault policy itself clears the guard and navigates.
      await page
        .getByRole('button', { name: 'Save FileVault policy', exact: true })
        .click()
      await expect(evidence).toHaveAttribute('data-file-vault-writes', '1')
      await expect(evidence).toHaveAttribute('data-router-url', '/library')
    })
  },
)

test(
  'Library creation intent opens the selected app editor, credential family, profiles or declarations',
  { timeout: 60000 },
  async () => {
    await withTargetBuilder('?intent-app', async (page) => {
      await expect(
        page.getByRole('heading', { name: 'New Managed app' }),
      ).toBeVisible()
      const id = page.getByLabel('Identifier', { exact: true })
      await id.fill('com.example.intent')
      await page.getByRole('button', { name: '‹ Choose type' }).click()
      await page.getByRole('button', { name: 'Resume draft' }).click()
      await expect(id).toHaveValue('com.example.intent')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      const mac = await targetDevice(page, 'Mac')
      await mac.check()
      await page.getByRole('button', { name: 'Review changes' }).click()
      const review = page.getByRole('region', {
        name: 'Preview before publish',
      })
      await expect(review).toBeFocused()
      await expect(
        review.getByRole('button', { name: 'Publish to 1 device' }),
      ).toBeEnabled()
      await review.getByRole('button', { name: 'Back to scope' }).click()
      await expect(
        page.getByRole('region', { name: 'Assignment scope' }),
      ).toBeFocused()
      await expect(mac).toBeChecked()
      await page.getByRole('button', { name: /Configure/u }).click()
      await expect(id).toHaveValue('com.example.intent')
    })
    for (const [intent, family, type] of [
      ['credential', 'Credential assets', 'SCEP credential'],
      ['profile', 'Profile payloads', 'Login Window'],
      ['declaration', 'Configurations', 'Safari settings'],
    ]) {
      await withTargetBuilder('?intent-' + intent, async (page) => {
        await expect(
          page.getByRole('button', { name: family, pressed: true }),
        ).toBeVisible()
        await expect(page.getByRole('table', { name: family })).toContainText(
          type,
        )
        await expect(
          page.getByRole('region', { name: 'Starting points' }),
        ).toHaveCount(0)
      })
    }
  },
)

test(
  'Library import error keeps the file for correction and sends no target',
  { timeout: 60000 },
  async () => {
    await withTargetBuilder('?intent-import', async (page) => {
      await page.getByRole('button', { name: 'Import a profile' }).click()
      const dialog = page.getByRole('dialog', { name: 'Import profile' })
      const input = dialog.getByLabel('Unsigned mobileconfig file')
      await input.setInputFiles({
        name: 'invalid.mobileconfig',
        mimeType: 'application/xml',
        buffer: Buffer.from('<invalid/>'),
      })
      await dialog.getByRole('button', { name: 'Save to library' }).click()
      await expect(dialog).toContainText(
        'The profile could not be saved to the library.',
      )
      assert.deepEqual(
        JSON.parse(await page.locator('html').getAttribute('data-import-body')),
        { profile: Buffer.from('<invalid/>').toString('base64') },
      )
      await expect(input).toHaveValue(/invalid\.mobileconfig$/u)
    })
  },
)

test('Library support intersects complete profile payloads and leaves gaps unknown', async () => {
  const { schemaPlatforms } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/library-view.ts',
  )
  const profiles = [['a', 'b'], ['a', 'unknown'], []].map((payloadTypes) => ({
    kind: 'profile',
    payloadTypes,
  }))
  const schema = (payloadType, os) => ({
    family: 'profile',
    payloadType,
    support: os.map((OS) => ({ OS, Introduced: '13' })),
  })
  const result = schemaPlatforms(profiles, [
    schema('a', ['iOS', 'macOS']),
    schema('b', ['macOS']),
  ])
  assert.equal(result.get(profiles[0]), 'macOS')
  assert.equal(result.size, 1)
})

test(
  'Library authoring saves a new unassigned profile and links its exact revision and assignment panel',
  { timeout: 60000 },
  async () => {
    await withTargetBuilder('?intent-profile', async (page) => {
      await page.getByRole('button', { name: /Login Window/u }).click()
      await page
        .getByLabel('Identifier', { exact: true })
        .fill('example.test.targets')
      await page.getByRole('button', { name: 'Next: targets' }).click()
      await expect(
        page.getByRole('button', { name: /^Publish to/u }),
      ).toHaveCount(0)
      await page.getByRole('button', { name: 'Save without assigning' }).click()
      await expect(
        page.getByRole('link', { name: 'Open saved configuration' }),
      ).toHaveAttribute('href', '/library/configuration/profile/' + targetID(5))
      await expect(page.locator('html')).toHaveAttribute(
        'data-unassigned-profile',
        'true',
      )
    })
    await withTargetBuilder('?profile', async (page) => {
      const evidence = page.locator('html')
      const path = '/library/configuration/profile/' + targetID(5)
      await page.getByRole('button', { name: 'Detail columns' }).click()
      await page
        .getByRole('link', { name: /Revisions for Fixture profile/u })
        .click()
      await expect(evidence).toHaveAttribute(
        'data-router-url',
        path + '#revisions',
      )
      await expect(
        page.getByRole('tab', { name: 'Revisions' }),
      ).toHaveAttribute('aria-selected', 'true')
      await page.getByRole('link', { name: '‹ Configuration' }).click()
      await page.locator('a[href$="#assignments"]').click()
      await expect(evidence).toHaveAttribute(
        'data-router-url',
        path + '#assignments',
      )
      await expect(page.locator('#assignments')).toHaveAttribute('open', '')
    })
  },
)
