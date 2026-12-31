import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const fixture = async (name) =>
  JSON.parse(await readFile(new URL(name, import.meta.url), 'utf8'))
const [snapshot, partial, options, devices] = await Promise.all([
  fixture('../../../../internal/mdm/adeprofile/testdata/console/page.json'),
  fixture('../../../../internal/mdm/adeprofile/testdata/console/change.json'),
  fixture('../../../../internal/mdm/adeprofile/testdata/console/options.json'),
  fixture('../fleet/ade-page.fixture.json'),
])
const resultRequest = `result-${partial.id}`
const pendingChange = {
  ...snapshot.changes[0],
  outcome: 'pending',
  assignedCount: null,
  readback: null,
  resolvedAt: null,
}
const fixturePath = '/src/features/ade-profiles/ade-currentness.fixture.html'
const timeout = 30_000
let server
let browser
let url

test.before(async () => {
  server = await createServer({ server: { host: '127.0.0.1', port: 0 } })
  await server.listen()
  url = `http://127.0.0.1:${server.httpServer.address().port}${fixturePath}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})
test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

async function settle(page, name, status, value = null) {
  await expect
    .poll(() => page.evaluate(() => window.adeFixture.active()))
    .toContain(name)
  await page.evaluate(
    ([method, status, value]) =>
      window.adeFixture.settle(method, status, value),
    [name, status, value],
  )
}

const button = (page, name) => page.getByRole('button', { name, exact: true })
const protectedList = (page) =>
  page.getByRole('table', { name: 'Automated enrolment profiles' })

function mounted(name, run, profilesPage = snapshot) {
  test(name, { timeout }, async () => {
    const page = await browser.newPage()
    try {
      await page.clock.install()
      await page.goto(url)
      await expect(
        page.getByRole('heading', {
          name: 'Automated enrolment profiles',
          exact: true,
        }),
      ).toBeVisible({ timeout: 10_000 })
      await settle(page, 'profiles', 200, profilesPage)
      await expect(protectedList(page)).toContainText('Office Macs')
      await expect(button(page, 'New profile')).toBeEnabled()
      await run(page)
    } finally {
      await page.close()
    }
  })
}

mounted(
  'profile rows sort by count and keep setup evidence behind a row disclosure',
  async (page) => {
    const profiles = protectedList(page)
    const names = profiles
      .getByRole('cell')
      .filter({ hasText: /Office (Macs|Tablets)/u })
    const sortByCount = button(profiles, 'Devices at last sync')
    await expect(sortByCount, 'ADE device count must be sortable').toBeVisible()
    await sortByCount.click()
    await expect(names).toHaveText([/Office Macs/u, /Office Tablets/u])
    await sortByCount.click()
    await expect(names).toHaveText([/Office Tablets/u, /Office Macs/u])

    const search = page.getByRole('searchbox', { name: 'Search profiles' })
    await search.fill('profile-one')
    await expect(names).toHaveText([/Office Macs/u])
    const macs = profiles.getByRole('row', { name: /Office Macs/u })
    await expect(
      macs.getByRole('cell', { name: 'macOS 26.1', exact: true }),
    ).toBeVisible()
    await expect(button(macs, 'Assign to devices')).toBeVisible()
    const required = macs.getByText('Enrolment required', { exact: true })
    await expect(required).toBeHidden()
    await macs.getByText('Profile details', { exact: true }).click()
    for (const fact of [
      'Enrolment required',
      'Supervised',
      'Cannot be removed',
      'Waits for settings',
      '2 panes skipped',
    ]) {
      await expect(macs.getByText(fact, { exact: true })).toBeVisible()
    }

    await button(page, 'New profile').click()
    const create = page.getByRole('dialog', { name: 'New profile' })
    await expect(
      create.getByRole('textbox', { name: 'Profile name' }),
    ).toBeVisible()
    await button(create, 'Close New profile').click()
    await expect(search).toHaveValue('profile-one')
    await expect(required).toBeVisible()
    await search.clear()
    await expect(names).toHaveText([/Office Tablets/u, /Office Macs/u])
    await expect(
      page.getByRole('table', { name: 'Profiles defined elsewhere' }),
    ).toContainText('FOREIGN-PROFILE')
    await expect(
      page.getByRole('table', { name: 'Recent profile changes' }),
    ).toContainText('Assignment: Office Macs')
  },
  {
    ...snapshot,
    profiles: [
      { ...snapshot.profiles[0], observedDevices: 2 },
      {
        ...snapshot.profiles[0],
        id: 'UFJPRklMRS1UV08',
        profileUuid: 'PROFILE-TWO',
        profileName: 'Office Tablets',
        platform: 'ipados',
        observedDevices: 12,
      },
    ],
  },
)

async function assertRetired(page, reason) {
  // Include hidden nodes so an inert page behind a drawer cannot look cleared.
  assert.equal(
    await page.getByText('FOREIGN-PROFILE', { exact: true }).count(),
    0,
    reason,
  )
  await expect(page.getByRole('dialog', { includeHidden: true })).toHaveCount(0)
  await expect(protectedList(page)).toHaveCount(0)
  await expect(button(page, 'New profile')).toHaveCount(0)
  await expect(button(page, 'Assign to devices')).toHaveCount(0)
  await expect(button(page, 'Show result')).toHaveCount(0)
  await expect(page.getByText(/This session is not permitted/u)).toBeVisible()
}

mounted(
  'a refused options read retires a newer drawer and in-flight reads',
  async (page) => {
    await button(page, 'Show result').first().click()
    await settle(page, resultRequest, 200, partial)
    // A completed result refreshes the list. Leave that read pending.
    await expect
      .poll(() => page.evaluate(() => window.adeFixture.active()))
      .toContain('profiles')
    await button(page, 'Close Change result').click()
    await button(page, 'New profile').click()
    await expect
      .poll(() => page.evaluate(() => window.adeFixture.active()))
      .toContain('panes-27.2')
    await button(page, 'Close New profile').click()
    await button(page, 'Show result').first().click()
    const dialog = page.getByRole('dialog', { name: 'Change result' })
    await expect(dialog).toBeVisible()
    await settle(page, 'panes-27.2', 403)
    await assertRetired(
      page,
      'options 403 must retire the shared fleet snapshot',
    )
    await settle(page, resultRequest, 200, partial)
    await settle(page, 'profiles', 200, snapshot)
    await assertRetired(
      page,
      'late list and result must not restore retired evidence',
    )
    assert.deepEqual(await page.evaluate(() => window.adeFixture.active()), [])
  },
)

mounted(
  'picker transport failure retains devices, but a refusal retires shared evidence',
  async (page) => {
    await button(page, 'Assign to devices').click()
    const cursor = devices.devices.at(-1).id
    await settle(page, 'devices', 200, { ...devices, nextCursor: cursor })
    const target = page.getByRole('checkbox', { name: /^ACTIVE\b/u })
    await target.check()
    await button(page, 'Load more devices').click()
    await settle(page, cursor, 503)
    await expect(target).toBeChecked()
    await expect(button(page, 'Assign profile')).toBeEnabled()
    await button(page, 'Try again').click()
    await settle(page, cursor, 403)
    await assertRetired(
      page,
      'picker 403 must clear selected devices and the shared fleet snapshot',
    )
  },
)

mounted(
  'a refused change poll retires previously displayed result detail',
  async (page) => {
    await button(page, 'Show result').first().click()
    const pending = {
      ...pendingChange,
      devices: partial.devices.map((device) => ({ ...device, result: null })),
    }
    await settle(page, resultRequest, 200, pending)
    await expect(page.getByRole('link', { name: 'SERIAL-A' })).toBeVisible()
    await page.clock.runFor(3_000)
    await settle(page, resultRequest, 401)
    await assertRetired(
      page,
      'result poll 401 must retire the shared fleet snapshot',
    )
    await expect(page.getByRole('link', { name: 'SERIAL-A' })).toHaveCount(0)
    await page.clock.runFor(3_000)
    assert.deepEqual(await page.evaluate(() => window.adeFixture.active()), [])
  },
)

mounted(
  'a duplicate offers to move devices only after Apple creates the new profile',
  async (page) => {
    await protectedList(page)
      .getByText('Profile details', { exact: true })
      .click()
    await button(page, 'Duplicate').click()
    await settle(page, 'panes-26.1', 200, options)
    await expect(
      page.getByRole('textbox', { name: 'Profile name' }),
    ).toHaveValue('Copy of Office Macs')
    const drawer = page.getByRole('dialog')
    const panes = drawer.getByRole('group', {
      name: 'Setup Assistant panes to skip',
    })
    const advanced = drawer
      .locator('summary')
      .filter({ hasText: 'Setup Assistant panes to skip' })
    await expect(panes).toBeHidden()
    await advanced.click()
    await expect(panes).toBeVisible()
    await panes.getByRole('checkbox').first().check()
    await advanced.click()
    const review = drawer.getByRole('region', { name: 'Profile review' })
    await expect(review).toContainText('Setup Assistant panes skipped')
    await expect(review).toContainText('1')
    await button(page, 'Create profile').click()
    const change = {
      ...snapshot.changes.find(({ kind }) => kind === 'define'),
      profileUuid: 'PROFILE-TWO',
      profileName: 'Copy of Office Macs',
      devices: [],
    }
    await settle(page, 'define', 202, { id: change.id })
    await expect(button(page, 'Choose devices to move')).toHaveCount(0)
    await settle(page, `result-${change.id}`, 200, change)
    await button(page, 'Choose devices to move').click()
    const candidate = devices.devices.find(
      ({ assignmentState }) => assignmentState === 'assigned',
    )
    await settle(page, 'devices', 200, {
      ...devices,
      nextCursor: null,
      devices: [
        {
          ...candidate,
          serial: 'USING-ORIGINAL',
          profileUuid: 'PROFILE-ONE',
          profileStatus: 'pushed',
        },
        {
          ...candidate,
          id: 'other-id',
          serial: 'OTHER-DEVICE',
          profileUuid: 'PROFILE-OTHER',
          profileStatus: 'assigned',
        },
      ],
    })
    await expect(
      page.getByRole('checkbox', { name: /^USING-ORIGINAL\b/u }),
    ).not.toBeChecked()
    await expect(
      page.getByRole('checkbox', { name: /^OTHER-DEVICE\b/u }),
    ).toHaveCount(0)
    await expect(button(page, 'Assign profile')).toBeDisabled()
    assert.equal(
      (await page.evaluate(() => window.adeFixture.active())).includes(
        'assign',
      ),
      false,
    )
  },
)

async function startWrite(page, kind) {
  if (kind === 'assign') {
    await button(page, 'Assign to devices').click()
    await settle(page, 'devices', 200, devices)
    await page.getByRole('checkbox', { name: /^ACTIVE\b/u }).check()
    await button(page, 'Assign profile').click()
  } else {
    await button(page, 'New profile').click()
    await settle(page, 'panes-27.2', 200, {
      ...options,
      osMajor: 27,
      osMinor: 2,
    })
    await page
      .getByRole('textbox', { name: 'Profile name' })
      .fill('Synthetic draft')
    for (const radio of await page
      .getByRole('radio', { name: /^Yes\./u })
      .all())
      await radio.check()
    await button(page, 'Create profile').click()
  }
  await expect
    .poll(() => page.evaluate(() => window.adeFixture.active()))
    .toContain(kind)
}

// A drawer is held while its write is in flight, so nothing newer can be
// started under it and no late reply can replace a newer draft.
for (const [kind, title] of [
  ['assign', 'Assign profile'],
  ['define', 'New profile'],
]) {
  mounted(
    `a ${kind} write in flight holds its drawer until the reply`,
    async (page) => {
      await startWrite(page, kind)
      const drawer = page.getByRole('dialog', { name: title, exact: true })
      await expect(button(page, `Close ${title}`)).toBeDisabled()
      await page.keyboard.press('Escape')
      await expect(drawer).toBeVisible()
      await expect(
        page.getByRole('dialog', { name: 'Discard unsaved changes?' }),
      ).toHaveCount(0)
      await settle(page, kind, 202, pendingChange)
      await expect(drawer).toHaveCount(0)
    },
  )
}

mounted(
  'a management-only refusal hides write actions without erasing fleet evidence',
  async (page) => {
    await startWrite(page, 'assign')
    await expect(button(page, 'Close Assign profile')).toBeDisabled()
    await settle(page, 'assign', 403)
    assert.equal(
      await page.getByRole('dialog').count(),
      0,
      'write 403 must retire the write drawer',
    )
    await expect(protectedList(page)).toContainText('Office Macs')
    await expect(button(page, 'New profile')).toHaveCount(0)
    await expect(button(page, 'Assign to devices')).toHaveCount(0)
    await expect(button(page, 'Show result').first()).toBeVisible()
  },
)

mounted(
  'a current assignment opens its result and refreshes the list',
  async (page) => {
    await startWrite(page, 'assign')
    await settle(page, 'assign', 202, pendingChange)
    await settle(page, 'profiles', 200, snapshot)
    await settle(page, resultRequest, 200, {
      ...pendingChange,
      devices: partial.devices.map((device) => ({ ...device, result: null })),
    })
    await expect(
      page.getByRole('dialog', { name: 'Change result' }),
    ).toContainText('SERIAL-A')
  },
)
