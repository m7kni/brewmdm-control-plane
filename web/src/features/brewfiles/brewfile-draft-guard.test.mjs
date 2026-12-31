import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

test(
  'every field of a new Brewfile draft is unsaved input',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch(browserLaunchOptions())
      const page = await browser.newPage()
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        if (url.origin !== origin) return route.abort()
        if (url.pathname.startsWith('/api/'))
          return route.fulfill({ json: { items: [], nextCursor: null } })
        return route.continue()
      })
      await page.goto(`${origin}/test/fixtures/brewfile-draft.fixture.html`)
      const unloadBlocked = () =>
        page.evaluate(() => {
          const event = new Event('beforeunload', { cancelable: true })
          window.dispatchEvent(event)
          return event.defaultPrevented
        })
      await page.getByRole('button', { name: 'New Brewfile' }).first().click()
      const drawer = page.getByRole('dialog', { name: 'New Brewfile' })
      assert.equal(await unloadBlocked(), false)

      const fleet = drawer.getByRole('radio', { name: 'Fleet default' })
      const save = drawer.getByRole('button', { name: 'Save Brewfile' })
      await expect(fleet).toBeChecked()
      await drawer.getByRole('radio', { name: 'One device' }).check()
      await expect(save).toBeDisabled()
      await drawer.getByRole('radio', { name: 'One saved group' }).check()
      await expect(save).toBeDisabled()
      const priority = drawer.getByLabel('Saved group priority')
      await priority.fill('5')
      await expect.poll(unloadBlocked).toBe(true)
      await priority.fill('')
      await expect.poll(unloadBlocked).toBe(false)

      await fleet.check()
      await expect(save).toBeEnabled()
      await drawer.getByLabel('Authoritative package admission').check()
      await expect.poll(unloadBlocked).toBe(true)
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)

test(
  'New Brewfile opens its drawer after the list could not be read',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch(browserLaunchOptions())
      const page = await browser.newPage()
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        if (url.origin !== origin) return route.abort()
        if (url.pathname.startsWith('/api/'))
          return route.fulfill({ status: 500, json: {} })
        return route.continue()
      })
      await page.goto(`${origin}/test/fixtures/brewfile-draft.fixture.html`)
      const retry = page.getByRole('button', { name: 'Retry' })
      await expect(retry).toBeVisible()
      await page.getByRole('button', { name: 'New Brewfile' }).first().click()
      const drawer = page.getByRole('dialog', { name: 'New Brewfile' })
      await expect(
        drawer,
        'the drawer opens instead of the loading placeholder',
      ).toBeVisible()
      await drawer.getByRole('button', { name: 'Close New Brewfile' }).click()
      await expect(retry).toBeVisible()
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
