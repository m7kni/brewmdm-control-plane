import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

let server
let browser
let origin
test.before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})
test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

const cases = [
  {
    name: 'capability withdrawal',
    change: 'Withdraw check capability',
    restore: 'Restore check capability',
  },
  { name: 'session replacement', change: 'Replace fixture session' },
  {
    name: 'item selection',
    change: 'Second fixture item',
    restore: 'First fixture item',
  },
]

async function openFixture(t, { staging = 403, refresh = '' } = {}) {
  const page = await browser.newPage({ serviceWorkers: 'block' })
  t.after(() => page.close())
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    return url.origin === origin &&
      !/^\/api(?:\/|$)/u.test(url.pathname) &&
      request.method() === 'GET' &&
      ['document', 'script', 'stylesheet'].includes(request.resourceType())
      ? route.continue()
      : route.abort()
  })
  await page.goto(
    `${origin}/test/fixtures/catalogue-release-scope.fixture.html?staging=${staging}&refresh=${refresh}`,
  )
  const button = (name) => page.getByRole('button', { name, exact: true })
  const back = () =>
    page.getByRole('link', { name: 'Back to signed packages' }).click()
  const changeScope = async (name) => {
    if (name === 'First fixture item' || name === 'Second fixture item') {
      await back()
      await page.getByRole('link', { name, exact: true }).click()
    } else {
      await button(name).click()
    }
  }
  const check = button('Check upstream version')
  const reviewedSource = page
    .getByRole('heading', { name: 'Reviewed release source' })
    .locator('xpath=..')
  const result = reviewedSource.getByRole('status')
  const start = async () => {
    await check.click()
    await expect(result).toContainText('Checking upstream metadata')
  }
  const release = async (number) => {
    await button('Release fixture response').click()
    await expect(
      page.getByText(`Fixture responses released: ${number}`, { exact: true }),
    ).toBeVisible()
  }
  const expectObserved = async (number) => {
    await expect(result).toContainText(`Upstream reports ${number}.23.45`)
    await expect(result.locator('time')).toHaveAttribute(
      'datetime',
      '2026-01-02T03:04:05.000Z',
    )
  }
  const expectRetired = async () => {
    await expect(result).toHaveText(
      'Release check result unavailable. Try again.',
    )
    await expect(result.locator('time')).toHaveCount(0)
  }
  const delayRefresh = async () => {
    await button('Delay next fixture refresh').click()
    await button('Refresh').click()
    await expect(button('Refuse fixture refresh')).toBeEnabled()
  }
  const refuseRefresh = async () => {
    await button('Refuse fixture refresh').click()
    await expect(page.getByText('Fixture refresh: refused')).toBeVisible()
  }
  return {
    page,
    button,
    back,
    changeScope,
    check,
    reviewedSource,
    result,
    start,
    release,
    expectObserved,
    expectRetired,
    delayRefresh,
    refuseRefresh,
  }
}

for (const { name, change, restore } of cases) {
  test(
    `a rendered release observation is discarded on ${name}`,
    { timeout: 60_000 },
    async (t) => {
      const view = await openFixture(t)
      await view.start()
      await view.release(1)
      await view.expectObserved(1)

      await view.changeScope(change)
      await expect(view.reviewedSource).not.toContainText('1.23.45')
      await expect(view.reviewedSource.locator('time')).toHaveCount(0)
      if (restore) await view.changeScope(restore)
      await expect(view.result).toHaveText('Not checked in this view.')
    },
  )

  test(
    `a pending release observation is discarded on ${name}`,
    { timeout: 60_000 },
    async (t) => {
      const view = await openFixture(t)
      await view.start()
      await view.changeScope(change)
      // Keep this check independent of the already-rendered case. Resolve while
      // the originating scope is gone, then look for the delivered value.
      await view.release(1)
      await expect(view.reviewedSource).not.toContainText('1.23.45')
      await expect(view.reviewedSource.locator('time')).toHaveCount(0)
      if (restore) await view.changeScope(restore)
      await expect(view.result).toHaveText('Not checked in this view.')
      await expect(view.check).toBeEnabled()

      await view.start()
      await view.release(2)
      await view.expectObserved(2)
    },
  )
}

test(
  'adding a custom item asks for the package first and confirms the selected inventory version',
  { timeout: 60_000 },
  async (t) => {
    const { page, button, back } = await openFixture(t)
    await back()
    const dialog = page.getByRole('dialog', { name: 'Add a catalogue item' })
    await expect(dialog).not.toBeVisible()
    await button('Add a catalogue item').click()
    await expect(dialog).toBeVisible()
    await expect(dialog.getByLabel('Name', { exact: true })).toHaveCount(0)
    const file = dialog.getByLabel('Signed flat package (.pkg)')
    const upload = async (contents) => {
      await file.setInputFiles({
        name: 'fixture.pkg',
        mimeType: 'application/octet-stream',
        buffer: Buffer.from(contents),
      })
      await dialog.getByRole('button', { name: 'Verify package' }).click()
    }
    await upload('unreadable metadata')
    await expect(dialog.getByRole('alert')).toContainText(
      'does not have readable',
    )
    await expect(dialog.getByLabel('Name', { exact: true })).toHaveCount(0)
    await upload('synthetic package')
    await expect(
      dialog.getByText('test.fixture.intake', { exact: true }),
    ).toBeVisible()
    await expect(dialog.getByText('EXAMPLE001', { exact: true })).toBeVisible()
    const bundle = dialog.getByLabel('App bundle identifier')
    const version = dialog.getByLabel('Version inventory reports')
    await expect(bundle).toHaveValue('test.fixture.inventory')
    await expect(version).toHaveValue('CFBundleShortVersionString')
    await expect(
      version.getByRole('option', { name: 'Short version: 1.2.3' }),
    ).toBeAttached()
    await bundle.selectOption('test.fixture.second-bundle')
    await version.selectOption({ label: 'Build version: 234' })
    await dialog
      .getByLabel('Name', { exact: true })
      .fill('Fixture uploaded title')
    await dialog.getByRole('button', { name: 'Add item' }).click()
    await expect(
      page.getByRole('heading', {
        name: 'Fixture uploaded title',
        exact: true,
      }),
    ).toBeVisible()
  },
)

test(
  'a rejected create shows its reason in the open dialog, not behind it',
  { timeout: 60_000 },
  async (t) => {
    const { page, button, back } = await openFixture(t)
    await back()
    await button('Add a catalogue item').click()
    const dialog = page.getByRole('dialog', { name: 'Add a catalogue item' })
    await dialog.getByLabel('Reviewed title').selectOption('fixture-title-0')
    const name = dialog.getByLabel('Name', { exact: true })
    await name.fill('Fixture conflicting title')
    const submit = dialog.getByRole('button', { name: 'Add item' })
    await submit.click()

    const reason = /This conflicts with the catalogue:.*Nothing changed\./
    await expect(dialog.getByRole('alert')).toHaveText(reason)
    await expect(page.getByText(reason)).toHaveCount(1)
    await expect(dialog).toBeVisible()
    await expect(name).toHaveValue('Fixture conflicting title')
    await expect(submit).toBeEnabled()
  },
)

test(
  'the selected catalogue item can be renamed from its detail',
  { timeout: 60_000 },
  async (t) => {
    const { page, button, back } = await openFixture(t)
    const heading = (name) => page.getByRole('heading', { name, exact: true })
    await expect(heading('First fixture item')).toBeVisible()
    await button('Withdraw check capability').click()
    await expect(button('Rename item')).toHaveCount(0)
    await button('Restore check capability').click()
    await button('Rename item').click()
    const dialog = page.getByRole('dialog', { name: 'Rename catalogue item' })
    const name = dialog.getByLabel('Name', { exact: true })
    await expect(name).toHaveValue('First fixture item')
    await name.fill('Renamed fixture item')
    await dialog.getByRole('button', { name: 'Save name' }).click()
    await expect(dialog).not.toBeVisible()
    await expect(heading('Renamed fixture item')).toBeVisible()
    await back()
    await expect(
      page.getByRole('link', { name: 'Renamed fixture item', exact: true }),
    ).toBeVisible()
  },
)

const stagingActions = [
  {
    name: 'reviewed staging',
    button: 'Check and import latest release',
    refusedPackage:
      'No package could be imported from the reviewed release source.',
  },
  {
    name: 'vendor URL import',
    button: 'Import and verify',
    prepare: (page) =>
      page
        .getByLabel('Vendor package URL (HTTPS)')
        .fill('https://metadata.example.test/vendor.pkg'),
  },
  {
    name: 'binary upload',
    button: 'Upload and verify',
    refusedPackage: 'The server refused this package:',
    prepare: (page) =>
      page.getByLabel('Signed flat package (.pkg)').setInputFiles({
        name: 'fixture.pkg',
        mimeType: 'application/octet-stream',
        buffer: Buffer.from('synthetic package'),
      }),
  },
]

for (const { name, button, refusedPackage, prepare } of stagingActions) {
  const outcomes = [
    [
      403,
      name === 'reviewed staging'
        ? 'The import was not authorised. A reviewed import needs software.manage'
        : 'This needs the software.manage capability',
    ],
  ]
  // The two JSON imports share response handling. The binary path does not.
  if (refusedPackage !== undefined)
    outcomes.push(
      [422, refusedPackage],
      [503, 'Package admission is not available on this server.'],
    )
  for (const [staging, notice] of outcomes) {
    test(
      `${name} ${staging} ${staging === 403 ? 'retires' : 'preserves'} the same-scope observation`,
      { timeout: 60_000 },
      async (t) => {
        const view = await openFixture(t, { staging })
        await view.start()
        await view.release(1)
        await view.expectObserved(1)

        // The transport, item, session and projected capabilities stay put.
        await prepare?.(view.page)
        await view.button(button).click()
        await expect(
          view.page.getByText(notice, { exact: false }),
        ).toBeVisible()
        if (staging === 403) {
          // Successful fleet reads do not re-authorise old release metadata.
          await view.expectRetired()
          await view.start()
          await view.release(2)
          await view.expectObserved(2)
        } else {
          await view.expectObserved(1)
        }
      },
    )
  }
}

for (const [refresh, retry] of [
  ['catalogue', 'Retry the package catalogue'],
  ['item', 'Retry the catalogue item'],
]) {
  test(
    `${refresh} refresh 403 retires the observation through a successful retry`,
    { timeout: 60_000 },
    async (t) => {
      const view = await openFixture(t, { refresh })
      await view.start()
      await view.release(1)
      await view.expectObserved(1)

      await view.delayRefresh()
      await view.refuseRefresh()
      await view.button(retry).click()
      await view.expectRetired()
    },
  )
}

test(
  'catalogue refresh 403 retires a pending check even if it finishes after a successful retry',
  { timeout: 60_000 },
  async (t) => {
    const view = await openFixture(t, { refresh: 'catalogue' })
    await view.start()
    await view.delayRefresh()
    await view.refuseRefresh()
    await view.button('Retry the package catalogue').click()
    await expect(view.reviewedSource).toBeVisible()
    await view.release(1)
    await view.expectRetired()
  },
)

test(
  'catalogue refresh 403 from a replaced session preserves the current observation',
  { timeout: 60_000 },
  async (t) => {
    const view = await openFixture(t, { refresh: 'catalogue' })
    await view.delayRefresh()
    await view.button('Replace fixture session').click()
    await view.start()
    await view.release(1)
    await view.expectObserved(1)

    await view.refuseRefresh()
    await expect(view.button('Retry the package catalogue')).toHaveCount(0)
    await view.expectObserved(1)
  },
)
