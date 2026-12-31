import assert from 'node:assert/strict'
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

const itemPath = '/items/22222222-2222-4222-8222-222222222222'
const quit = '11111111-1111-4111-8111-111111111111'
const licence = '33333333-3333-4333-8333-333333333333'

function scriptDetail(id) {
  const revision = (number, body) => ({
    revision: number,
    body,
    interpreter: 'zsh',
    executionContext: 'root',
    timeoutMilliseconds: 30000,
    parameters: [{ name: 'MODE', value: 'quiet' }],
  })
  return {
    id,
    revisions:
      id === quit
        ? [
            revision(3, 'echo newer'),
            revision(2, 'echo "/opt/homebrew"'),
            revision(1, 'echo original'),
          ]
        : [revision(1, 'echo licence')],
  }
}

async function open(t, query) {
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
  await page.route('**/api/v1/scripts/*', (route) => {
    const id = new URL(route.request().url()).pathname.split('/').at(-1)
    return route.fulfill({ json: scriptDetail(id) })
  })
  await page.goto(
    `${origin}/test/fixtures/catalogue-scripts.fixture.html?${query}`,
  )
  return {
    page,
    button: (name) => page.getByRole('button', { name, exact: true }),
    requests: page.locator('#fixture-requests'),
  }
}

// openItem starts at the catalogue list and opens the item as a person does.
async function openItem(t, query = '') {
  const { page, button, requests } = await open(t, query)
  await page.getByRole('link', { name: 'Example Tool', exact: true }).click()
  const section = page.getByRole('region', { name: 'Scripts', exact: true })
  await expect(section).toBeVisible()
  return { page, button, section, requests }
}

test(
  'the item page attaches a script by its exact version',
  { timeout: 60_000 },
  async (t) => {
    const { page, button, section, requests } = await openItem(t)
    await expect(section).toContainText('Before install: None')
    await button('Change scripts').click()
    const dialog = page.getByRole('dialog', { name: 'Change scripts' })
    const save = dialog.getByRole('button', { name: 'Approve and save' })
    await expect(save).toBeDisabled()
    const before = dialog.getByLabel('Before install')
    await expect(before.locator('option')).toHaveText([
      'No script',
      'Quit the app, version 2',
      'Write the licence, version 1',
    ])
    await before.selectOption({ label: 'Quit the app, version 2' })
    await dialog
      .getByLabel('After install')
      .selectOption({ label: 'Write the licence, version 1' })
    await save.click()
    await expect(dialog).toHaveCount(0)
    await expect(section).toContainText('Quit the app, version 2 Approved')
    await expect(section).toContainText('Write the licence, version 1 Approved')
    assert.equal(
      await requests.textContent(),
      `${itemPath}/scripts ${JSON.stringify({
        preInstall: { scriptId: quit, revision: 2 },
        postInstall: { scriptId: licence, revision: 1 },
        uninstall: null,
      })}`,
    )
  },
)

test(
  'a changed script says so, and a change to the other script does not approve it',
  { timeout: 60_000 },
  async (t) => {
    const { page, button, section, requests } = await openItem(t, 'stale=1')
    await expect(section).toContainText('Script changed')
    await expect(section).toContainText('until someone approves version 2')
    await button('Change scripts').click()
    const dialog = page.getByRole('dialog', { name: 'Change scripts' })
    await dialog
      .getByLabel('After install')
      .selectOption({ label: 'Write the licence, version 1' })
    await dialog.getByRole('button', { name: 'Approve and save' }).click()
    await expect(dialog).toHaveCount(0)
    await expect(section).toContainText('Script changed')
    await button('Change scripts').click()
    await dialog
      .getByLabel('Before install')
      .selectOption({ label: 'Quit the app, version 2' })
    await dialog.getByRole('button', { name: 'Approve and save' }).click()
    await expect(section).not.toContainText('Script changed')
    const sent = (await requests.textContent())
      .split('\n')
      .map((line) => JSON.parse(line.slice(line.indexOf(' ') + 1)).preInstall)
    assert.deepEqual(sent, [
      { scriptId: quit, revision: 1 },
      { scriptId: quit, revision: 2 },
    ])
  },
)

for (const [code, words] of [
  ['script-changed', 'That script has a newer version'],
  ['script-unavailable', 'That script cannot run around a package'],
])
  test(
    `a ${code} refusal keeps the choice open and says why`,
    { timeout: 60_000 },
    async (t) => {
      const { page, button, section } = await openItem(t, `refused=${code}`)
      await button('Change scripts').click()
      const dialog = page.getByRole('dialog', { name: 'Change scripts' })
      await dialog
        .getByLabel('Before install')
        .selectOption({ label: 'Quit the app, version 2' })
      await dialog.getByRole('button', { name: 'Approve and save' }).click()
      await expect(dialog).toContainText(words)
      await expect(section).toContainText('Before install: None')
    },
  )

test(
  'a failed script shows its exit code and output, and a retry names that step',
  { timeout: 60_000 },
  async (t) => {
    const { page, requests } = await openItem(t)
    const results = page.getByRole('table', {
      name: 'Status of Example Tool on assigned Macs',
    })
    await expect(results).toContainText(
      'The pre-install script did not pass. The package was not sent.',
    )
    await expect(results).toContainText('Before install: Failed (exit 1).')
    await results.getByRole('button', { name: /^View output/u }).click()
    const output = page.getByRole('dialog', { name: /^Script output/u })
    await expect(
      output.getByRole('region', { name: 'Standard error' }),
    ).toContainText('The app is still open')
    await expect(output).toContainText('Truncated at cap')
    await page.keyboard.press('Escape')
    await results.getByRole('button', { name: /^Retry script/u }).click()
    await expect(
      page.getByText('It waits for new inventory from the Mac.'),
    ).toBeVisible()
    await expect(
      results.getByRole('button', { name: /^Retry script/u }),
    ).toHaveCount(0)
    assert.equal(
      await requests.textContent(),
      `${itemPath}/script-steps/77777777-7777-4777-8777-777777777777/retry {}`,
    )
  },
)

test(
  'an install that someone asked for on one Mac shows its scripts and no retry',
  { timeout: 60_000 },
  async (t) => {
    const { page } = await openItem(t, 'stale=1')
    const asked = page.getByRole('table', {
      name: 'Example Tool: asked for on one Mac',
    })
    await expect(
      asked.getByRole('link', { name: 'Studio Mac', exact: true }),
    ).toHaveAttribute(
      'href',
      '/devices/enrolments/fe955d74-3912-4495-b496-bd6331b75fd9',
    )
    await expect(asked).toContainText('SYNTH-MAC-106')
    await expect(
      asked.getByRole('link', {
        name: 'Enrolment 88888888-8888-4888-8888-888888888888',
        exact: true,
      }),
    ).toHaveAttribute(
      'href',
      '/devices/enrolments/88888888-8888-4888-8888-888888888888',
    )
    await expect(asked).toContainText('from self-service')
    await expect(asked).toContainText('A script did not pass.')
    await expect(asked).toContainText('Before install: Failed (exit 1).')
    await expect(
      asked.getByRole('button', { name: /^Retry script/u }),
    ).toHaveCount(0)
    await asked.getByRole('button', { name: /^View output/u }).click()
    await expect(
      page.getByRole('dialog', { name: /^Script output/u }),
    ).toContainText('The app is still open')
  },
)

test(
  'a failed script output read offers a retry button without closing the dialog',
  { timeout: 60_000 },
  async (t) => {
    const { page } = await openItem(t, 'stale=1&outputFailures=2')
    const asked = page.getByRole('table', {
      name: 'Example Tool: asked for on one Mac',
    })
    await asked.getByRole('button', { name: /^View output/u }).click()
    const output = page.getByRole('dialog', { name: /^Script output/u })
    await expect(output).toContainText(
      'The output could not be read. Try again.',
    )
    const retry = output.getByRole('button', { name: 'Try again', exact: true })
    await expect(retry).toBeVisible()
    await retry.click()
    await expect(output).toBeVisible()
    await expect(output).toContainText(
      'The output could not be read. Try again.',
    )
    await expect(retry).toBeVisible()
    await retry.click()
    await expect(output).toBeVisible()
    await expect(
      output.getByRole('region', { name: 'Standard error' }),
    ).toContainText('The app is still open')
  },
)

test(
  'an operator sees the scripts and cannot change them; an auditor cannot read output',
  { timeout: 60_000 },
  async (t) => {
    const operator = await openItem(t, 'role=operator&stale=1')
    await expect(operator.section).toContainText('Quit the app')
    await expect(operator.button('Change scripts')).toHaveCount(0)
    for (const name of [
      'Status of Example Tool on assigned Macs',
      'Example Tool: asked for on one Mac',
    ])
      await expect(
        operator.page
          .getByRole('table', { name, exact: true })
          .getByRole('button', { name: /^View output/u }),
      ).toBeVisible()
    const auditor = await openItem(t, 'role=auditor')
    await expect(
      auditor.page.getByText('Before install: Failed (exit 1).'),
    ).toBeVisible()
    await expect(
      auditor.page.getByRole('button', {
        name: /^(View output|Retry script)/u,
      }),
    ).toHaveCount(0)
  },
)

// openMac chooses the title on the Mac's page.
async function openMac(t, query) {
  const mac = await open(t, `view=mac&${query}`)
  await mac.page
    .getByLabel('Catalogue title')
    .selectOption({ label: 'Example Tool' })
  await expect(mac.button('Review catalogue install')).toBeVisible()
  return mac
}

test(
  'an uninstall is sent only after the confirmation names the app and the Mac',
  { timeout: 60_000 },
  async (t) => {
    const { page, button, requests } = await openMac(t, 'uninstall=1')
    const dialog = page.getByRole('dialog', {
      name: 'Uninstall Example Tool from Studio Mac?',
    })
    await button('Uninstall').click()
    await expect(dialog).toContainText(
      'approved uninstall script once, as root',
    )
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(dialog).toHaveCount(0)
    assert.equal(await requests.textContent(), '')
    await button('Uninstall').click()
    await dialog.getByRole('button', { name: 'Uninstall', exact: true }).click()
    await expect(page.getByText('Uninstall asked for.')).toBeVisible()
    await expect(dialog).toHaveCount(0)
    assert.equal(
      await requests.textContent(),
      `${itemPath}/uninstall {"enrolmentId":"fe955d74-3912-4495-b496-bd6331b75fd9"}`,
    )
  },
)

test(
  'a refused uninstall says that the assignment would install the app again',
  { timeout: 60_000 },
  async (t) => {
    const { page, button } = await openMac(t, 'uninstall=1&refused=assigned')
    await button('Uninstall').click()
    await page
      .getByRole('dialog')
      .getByRole('button', { name: 'Uninstall', exact: true })
      .click()
    await expect(
      page.getByText('BrewMDM would install it again', { exact: false }),
    ).toBeVisible()
  },
)

test(
  'no uninstall is offered without a script or without the right to approve software',
  { timeout: 60_000 },
  async (t) => {
    for (const query of ['', 'uninstall=1&role=operator']) {
      const { button } = await openMac(t, query)
      await expect(button('Uninstall')).toHaveCount(0)
    }
  },
)

test('approval previews only the selected version for each stage, including an older attachment', async (t) => {
  const { page, button } = await openItem(t, 'stale=1')
  await button('Change scripts').click()
  const dialog = page.getByRole('dialog', { name: 'Change scripts' })
  await expect(dialog.locator('pre')).toHaveText('echo original')
  await dialog.getByLabel('Before install').selectOption(quit + ':2')
  await expect(dialog.locator('pre')).toHaveText('echo "/opt/homebrew"')
  await expect(dialog).toContainText('zsh')
  await expect(dialog).toContainText('30 s')
  await expect(dialog).toContainText('MODE')
  await expect(dialog).toContainText('quiet')
  await expect(dialog).toContainText('This script names /opt/homebrew.')
  await expect(dialog.locator('a')).toHaveAttribute(
    'href',
    '/library/scripts/' + quit,
  )
  await dialog.getByLabel('Uninstall').selectOption(licence + ':1')
  await expect(dialog.locator('pre')).toHaveText([
    'echo "/opt/homebrew"',
    'echo licence',
  ])
  await dialog.getByLabel('Before install').selectOption('')
  await expect(dialog.locator('pre')).toHaveText('echo licence')
  await expect(dialog).not.toContainText('echo newer')
})

test('a missing version cannot be approved, and retry reads the selected version again', async (t) => {
  const { page, button, requests } = await openItem(t)
  let reads = 0
  await page.route('**/api/v1/scripts/' + quit, (route) => {
    reads++
    if (reads === 1) return route.fulfill({ status: 403, json: {} })
    const detail = scriptDetail(quit)
    if (reads === 2) detail.revisions = detail.revisions.slice(0, 1)
    return route.fulfill({ json: detail })
  })
  await button('Change scripts').click()
  const dialog = page.getByRole('dialog', { name: 'Change scripts' })
  const retry = dialog.getByRole('button', { name: 'Try again' })
  await dialog.getByLabel('After install').selectOption(quit + ':2')
  await expect(retry).toBeVisible()
  await expect(button('Approve and save')).toBeDisabled()
  await retry.click()
  await expect.poll(() => reads).toBe(2)
  await expect(retry).toBeVisible()
  await expect(dialog.locator('pre')).toHaveCount(0)
  await expect(button('Approve and save')).toBeDisabled()
  await retry.click()
  await expect(dialog.locator('pre')).toHaveText('echo "/opt/homebrew"')
  await button('Approve and save').click()
  await expect(requests).toContainText(
    '"postInstall":{"scriptId":"' + quit + '","revision":2}',
  )
})

test('the chooser explains root eligibility and requires script read access', async (t) => {
  const { page, button } = await openItem(t, 'empty=1')
  await button('Change scripts').click()
  const dialog = page.getByRole('dialog', { name: 'Change scripts' })
  await expect(dialog).toContainText('run as root')
  await expect(dialog.locator('a')).toHaveAttribute('href', '/library/scripts')
  await expect(
    dialog.getByLabel('Before install').locator('option'),
  ).toHaveText(['No script'])
  const denied = await openItem(t, 'noScriptRead=1')
  await expect(denied.button('Change scripts')).toHaveCount(0)
})

test('switching scripts drops a pending preview and saves only the displayed choice', async (t) => {
  const { page, button, requests } = await openItem(t)
  const held = Promise.withResolvers()
  await page.route('**/api/v1/scripts/' + quit, (route) => held.resolve(route))
  await button('Change scripts').click()
  const dialog = page.getByRole('dialog', { name: 'Change scripts' })
  const before = dialog.getByLabel('Before install')
  await before.selectOption(quit + ':2')
  await expect(dialog).toContainText('Loading version 2')
  await expect(button('Approve and save')).toBeDisabled()
  await before.selectOption(licence + ':1')
  await expect(dialog.locator('pre')).toHaveText('echo licence')
  await (await held.promise).fulfill({ json: scriptDetail(quit) })
  await expect(dialog.locator('pre')).toHaveText('echo licence')
  await button('Approve and save').click()
  await expect(requests).toContainText(
    '"preInstall":{"scriptId":"' + licence + '","revision":1}',
  )
})
