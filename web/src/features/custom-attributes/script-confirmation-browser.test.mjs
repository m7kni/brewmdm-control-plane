import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const issuedAt = '2026-01-01T00:00:00Z'
const cycles = {
  definitionId: 'cycles',
  name: 'Battery cycles',
  valueType: 'integer',
}
const script = { interpreter: 'bash', body: 'echo 1', revision: 3 }

// Serves the page over one stored set and records every publish it receives.
async function openAttributes(t, authority) {
  const server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  t.after(() => server.close())
  await server.listen()
  const browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
  t.after(() => browser.close())
  const page = await browser.newPage({ serviceWorkers: 'block' })
  const origin = `http://127.0.0.1:${server.httpServer.address().port}`
  await page.addInitScript((fixtureOrigin) => {
    if (window.location.origin !== fixtureOrigin) return
    document.cookie =
      '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure; SameSite=Strict'
  }, origin)
  const published = []
  let definitions = {
    revision: 1,
    issuedAt,
    definitions: [{ ...cycles, script }],
  }
  await page.route(`${origin}/api/v1/custom-attributes`, (route) => {
    if (route.request().method() !== 'POST')
      return route.fulfill({ json: { definitions, values: [] } })
    const body = route.request().postDataJSON()
    published.push(body)
    definitions = {
      revision: body.expectedRevision + 1,
      issuedAt,
      definitions: body.definitions,
    }
    return route.fulfill({ status: 201, json: definitions })
  })
  await page.goto(
    `${origin}/src/features/custom-attributes/observations.fixture.html?${authority}`,
  )
  await expect(page.getByText('Battery cycles').first()).toBeVisible()
  const dialog = (name) => page.getByRole('dialog', { name })
  const press = (within, name) =>
    within.getByRole('button', { name, exact: true }).click()
  return { page, published, dialog, press }
}

test(
  'editing and removing a script send nothing until each is confirmed',
  { timeout: 60_000 },
  async (t) => {
    const { page, published, dialog, press } = await openAttributes(
      t,
      'manage&scripts',
    )
    const editor = dialog('Edit the script for Battery cycles')
    const publishing = dialog('Publish this script to Macs?')
    const removing = dialog('Remove this script?')

    // This script is older than the choice of user, so no Mac runs it yet.
    await expect(
      page.getByText(/^Choose who this script runs as/u).first(),
    ).toBeVisible()
    await press(page, 'Edit script')
    const runAs = editor.getByLabel('Run as')
    await expect(runAs).toHaveValue('')
    const pythonNeeds = editor.getByText(/Homebrew's Python is never used/u)
    await expect(pythonNeeds).toHaveCount(0)
    await editor.getByLabel('Interpreter').selectOption('python3')
    await expect(pythonNeeds).toBeVisible()
    await editor.getByLabel('Interpreter').selectOption('bash')
    await expect(pythonNeeds).toHaveCount(0)
    await editor.getByLabel('Script', { exact: true }).fill('echo 2')
    await expect(
      editor.getByRole('button', { name: 'Publish script' }),
    ).toBeDisabled()
    await expect(runAs.locator('option:not([disabled])')).toHaveText([
      'Root',
      'Signed-in user',
    ])
    await runAs.selectOption('signed-in-user')
    await expect(editor.getByText(/its result is not proof/u)).toBeVisible()
    await press(editor, 'Publish script')
    await expect(publishing).toContainText('Battery cycles')
    await expect(publishing).toContainText('Every Mac whose agent can run')
    await expect(publishing).toContainText('With nobody signed in, it waits.')
    assert.equal(published.length, 0)
    await press(publishing, 'Cancel')
    await expect(publishing).toHaveCount(0)
    await expect(editor.getByLabel('Script', { exact: true })).toHaveValue(
      'echo 2',
    )
    assert.equal(published.length, 0)
    await press(editor, 'Publish script')
    await press(publishing, 'Publish to Macs')
    await expect(editor).toHaveCount(0)
    assert.deepEqual(published, [
      {
        expectedRevision: 1,
        definitions: [
          {
            ...cycles,
            script: {
              runAs: 'signed-in-user',
              interpreter: 'bash',
              body: 'echo 2',
            },
          },
        ],
      },
    ])

    await press(page, 'Edit script')
    await press(editor, 'Remove script')
    await expect(removing).toContainText('marked stale')
    await expect(removing).toContainText('What is not undone:')
    assert.equal(published.length, 1)
    await press(removing, 'Cancel')
    await expect(removing).toHaveCount(0)
    assert.equal(published.length, 1)
    await press(editor, 'Remove script')
    await press(removing, 'Remove script')
    await expect(editor).toHaveCount(0)
    assert.equal(published.length, 2)
    assert.deepEqual(published[1], {
      expectedRevision: 2,
      definitions: [cycles],
    })
  },
)

test(
  'a new definition with a script sends nothing until it is confirmed',
  { timeout: 60_000 },
  async (t) => {
    const { page, published, dialog, press } = await openAttributes(
      t,
      'manage&scripts',
    )
    const editor = dialog('Publish a definition')
    const publishing = dialog('Publish this script to Macs?')
    await press(page, 'Create definition')
    await editor.getByLabel('Name', { exact: true }).fill('Uptime')
    await editor.getByLabel('Attach a script definition').check()
    await expect(editor.getByLabel('Run as')).toHaveValue('root')
    const pythonNeeds = editor.getByText(/Homebrew's Python is never used/u)
    await expect(pythonNeeds).toHaveCount(0)
    await editor.getByLabel('Interpreter').selectOption('python3')
    await expect(pythonNeeds).toBeVisible()
    await editor.getByLabel('Interpreter').selectOption('bash')
    await expect(pythonNeeds).toHaveCount(0)
    const script = editor.getByLabel('Script', { exact: true })
    await script.fill('/opt/homebrew/bin/brew list')
    await expect(editor.getByText(/gives that account root/u)).toBeVisible()
    await script.fill('uptime')
    await expect(editor.getByText(/gives that account root/u)).toHaveCount(0)
    await press(editor, 'Publish definition')
    await expect(publishing).toContainText('Uptime')
    assert.equal(published.length, 0)
    await expect(publishing).toContainText('runs this script as root')
    await press(publishing, 'Publish to Macs')
    await expect(editor).toContainText('Published Uptime.')
    assert.equal(published.length, 1)
    assert.deepEqual(published[0].definitions[1].script, {
      runAs: 'root',
      interpreter: 'bash',
      body: 'uptime',
    })

    // The next definition starts from root again, and can choose the user.
    await editor.getByLabel('Name', { exact: true }).fill('Dock size')
    await editor.getByLabel('Attach a script definition').check()
    const runAs = editor.getByLabel('Run as')
    await expect(runAs).toHaveValue('root')
    await runAs.selectOption('signed-in-user')
    await expect(
      editor.getByText(
        /cannot change it, but can stop it or alter its output/u,
      ),
    ).toBeVisible()
    await script.fill('defaults read com.apple.dock tilesize')
    await press(editor, 'Publish definition')
    await expect(publishing).toContainText('Dock size')
    await expect(publishing).toContainText('as the signed-in user')
    await expect(publishing).toContainText('With nobody signed in, it waits.')
    assert.equal(published.length, 1)
    await press(publishing, 'Publish to Macs')
    await expect(editor).toContainText('Published Dock size.')
    assert.equal(published.length, 2)
    assert.deepEqual(published[1].definitions[2].script, {
      runAs: 'signed-in-user',
      interpreter: 'bash',
      body: 'defaults read com.apple.dock tilesize',
    })
  },
)

test(
  'script changes are offered only with scripts.manage',
  { timeout: 60_000 },
  async (t) => {
    const { page, dialog, press } = await openAttributes(t, 'manage')
    await expect(page.getByRole('button', { name: 'Edit script' })).toHaveCount(
      0,
    )
    await press(page, 'Create definition')
    const editor = dialog('Publish a definition')
    await expect(editor.getByLabel('Name', { exact: true })).toBeVisible()
    await expect(editor.getByLabel('Attach a script definition')).toHaveCount(0)
  },
)
