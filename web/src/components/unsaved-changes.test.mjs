import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

test(
  'unsaved input is asked about before a drawer closes or the page is left',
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
      await page.route('**/*', (route) =>
        new URL(route.request().url()).origin === origin
          ? route.continue()
          : route.abort(),
      )
      await page.goto(`${origin}/test/fixtures/unsaved-changes.fixture.html`)
      const unloadBlocked = () =>
        page.evaluate(() => {
          const event = new Event('beforeunload', { cancelable: true })
          window.dispatchEvent(event)
          return event.defaultPrevented
        })
      const drawer = page.getByRole('dialog', { name: 'Drawer form' })
      const question = page.getByRole('dialog', {
        name: 'Discard unsaved changes?',
      })
      const open = page.getByRole('button', { name: 'Open drawer' })

      // A drawer with nothing typed closes without a question.
      await open.click()
      await page.keyboard.press('Escape')
      await expect(drawer).toHaveCount(0)
      assert.equal(await unloadBlocked(), false)

      await open.click()
      await drawer.getByRole('textbox', { name: 'Drawer name' }).fill('draft')
      await page.keyboard.press('Escape')
      await expect(
        question.getByRole('button', { name: 'Keep editing' }),
      ).toBeFocused()
      await page.keyboard.press('Escape')
      await expect(question).toHaveCount(0)
      await expect(
        drawer.getByRole('textbox', { name: 'Drawer name' }),
      ).toHaveValue('draft')
      await drawer.getByRole('button', { name: 'Close Drawer form' }).click()
      // Exact, or the dialog's own "Close Discard unsaved changes?" matches too.
      await question
        .getByRole('button', { name: 'Discard', exact: true })
        .click()
      await expect(drawer).toHaveCount(0)
      assert.equal(await unloadBlocked(), false)

      // While a request is in flight the drawer stays, and no question is asked
      // until it is answered.
      const answer = (saved) =>
        page.evaluate(
          (detail) =>
            window.dispatchEvent(new CustomEvent('save-answer', { detail })),
          saved,
        )
      const field = drawer.getByRole('textbox', { name: 'Drawer name' })
      const save = drawer.getByRole('button', { name: 'Save' })
      const leave = drawer.getByRole('link', { name: 'Leave from drawer' })
      await open.click()
      await field.fill('draft')
      await save.click()
      await page.keyboard.press('Escape')
      await expect(
        drawer.getByRole('button', { name: 'Close Drawer form' }),
      ).toBeDisabled()
      await leave.click()
      await expect(field).toHaveValue('draft')
      await expect(question).toHaveCount(0)

      // A refused request leaves the input, so the held page change asks.
      await answer(false)
      await question.getByRole('button', { name: 'Keep editing' }).click()

      // A saved one leaves nothing to ask about, so the page changes.
      await save.click()
      await leave.click()
      await answer(true)
      await expect(
        page.getByRole('heading', { name: 'Somewhere else' }),
      ).toBeVisible()
      await expect(question).toHaveCount(0)
      await page.getByRole('link', { name: 'Editor page' }).click()

      // A request with nothing typed holds a page or row change too, asks
      // nothing, and lets it go ahead when it is answered.
      // A page change renders in a transition, so give one that was not held
      // time to show.
      const settle = () => page.waitForTimeout(250)
      await open.click()
      await save.click()
      await leave.click()
      await settle()
      assert.equal(
        await drawer.count(),
        1,
        'the busy drawer holds the page change',
      )
      await expect(question).toHaveCount(0)
      await answer(true)
      await expect(
        page.getByRole('heading', { name: 'Somewhere else' }),
      ).toBeVisible()
      await expect(question).toHaveCount(0)
      await page.getByRole('link', { name: 'Editor page' }).click()

      const query = page.getByTestId('query')
      await open.click()
      await save.click()
      await drawer.getByRole('link', { name: 'Next row from drawer' }).click()
      await settle()
      assert.equal(await query.textContent(), '', 'the row change is held')
      await answer(true)
      await expect(query).toHaveText('?row=2')
      await page.keyboard.press('Escape')
      await expect(drawer).toHaveCount(0)

      await page.getByRole('textbox', { name: 'Page name' }).fill('edited')
      assert.equal(await unloadBlocked(), true)
      await page.getByRole('link', { name: 'Other page' }).click()
      // Keep editing must release the backdrop with the click, even if the
      // router has not rendered its reset yet. Hit-test the next click as
      // soon as the input has been cleared.
      const hit = await question
        .getByRole('button', { name: 'Keep editing' })
        .evaluate(async (keep) => {
          keep.click()
          await Promise.resolve()
          const input = document.querySelector('main > label input')
          const field = input.getBoundingClientRect()
          const ready =
            document.elementFromPoint(
              field.left + field.width / 2,
              field.top + field.height / 2,
            ) === input
          const set = Object.getOwnPropertyDescriptor(
            HTMLInputElement.prototype,
            'value',
          ).set
          set.call(input, '')
          input.dispatchEvent(new Event('input', { bubbles: true }))
          await Promise.resolve()
          const link = document.querySelector('a[href="/other"]')
          const box = link.getBoundingClientRect()
          const target = document.elementFromPoint(
            box.left + box.width / 2,
            box.top + box.height / 2,
          )
          target.click()
          return { ready, hit: target === link }
        })
      assert.deepEqual(hit, { ready: true, hit: true })
      await expect(
        page.getByRole('heading', { name: 'Somewhere else' }),
      ).toBeVisible()
      await page.getByRole('link', { name: 'Editor page' }).click()
      await page.getByRole('textbox', { name: 'Page name' }).fill('edited')
      await page.getByRole('link', { name: 'Other page' }).click()
      await question.getByRole('button', { name: 'Keep editing' }).click()
      await expect(
        page.getByRole('textbox', { name: 'Page name' }),
      ).toHaveValue('edited')
      await page.getByRole('link', { name: 'Other page' }).click()
      await question.getByRole('button', { name: 'Discard and leave' }).click()
      await expect(
        page.getByRole('heading', { name: 'Somewhere else' }),
      ).toBeVisible()
      assert.equal(await unloadBlocked(), false)
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
