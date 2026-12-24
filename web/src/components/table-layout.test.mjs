import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

// Words broken across lines. A hyphen or slash is a legitimate break, so only
// runs of letters and digits count.
function splitWords(table) {
  const split = new Set()
  const walker = document.createTreeWalker(table, NodeFilter.SHOW_TEXT)
  const range = document.createRange()
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!node.parentElement.closest('th, td')) continue
    for (const match of node.data.matchAll(/[\p{L}\p{N}]+/gu)) {
      range.setStart(node, match.index)
      range.setEnd(node, match.index + match[0].length)
      if (range.getClientRects().length > 1) split.add(match[0])
    }
  }
  return [...split]
}

// Rows whose content spills out of the row box, onto the next card.
function spillingRows(table) {
  return [...table.querySelectorAll('tr')].flatMap((row, index) => {
    const bottom = row.getBoundingClientRect().bottom
    const spills = [...row.children].some(
      (cell) => cell.getBoundingClientRect().bottom > bottom + 0.5,
    )
    return spills ? [index] : []
  })
}

test('console tables stay readable', { timeout: 90_000 }, async (t) => {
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
    const open = async (view, width) => {
      await page.setViewportSize({ width, height: 844 })
      await page.goto(
        `${origin}/test/fixtures/table-layout.fixture.html?view=${view}`,
      )
      const table = page.getByRole('table')
      await expect(table).toBeVisible()
      await page.evaluate(() => document.fonts.ready.then(() => undefined))
      return table
    }
    for (const [view, width] of [
      ['devices', 390],
      ['devices', 800],
      ['packages', 1000],
    ]) {
      await t.test(`${view} keeps words whole at ${width}px`, async () => {
        const table = await open(view, width)
        assert.deepEqual(await table.evaluate(splitWords), [])
      })
    }
    for (const view of ['wide', 'wide-cards']) {
      await t.test(`${view} keeps columns readable at 1440px`, async () => {
        const table = await open(view, 1440)
        const split = await table.evaluate(splitWords)
        const digest = table.getByRole('cell').last()
        const width = await digest.evaluate(
          (cell) => cell.getBoundingClientRect().width,
        )
        // Only the digest, which is longer than a column should be, may break.
        assert.deepEqual(
          split.filter((word) => !word.startsWith('3f1c')),
          [],
        )
        assert.ok(width >= 80, `digest column is ${width}px wide`)
        assert.ok(width <= 400, `digest column is ${width}px wide`)
      })
    }
    await t.test('phone cards grow to hold their content', async () => {
      const table = await open('packages', 390)
      assert.deepEqual(await table.evaluate(spillingRows), [])
    })
  } finally {
    try {
      await browser?.close()
    } finally {
      await server.close()
    }
  }
})
