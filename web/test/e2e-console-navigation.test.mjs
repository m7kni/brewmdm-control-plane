import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { test } from 'node:test'

import {
  readSpec,
  specFiles,
  violations,
} from './e2e-console-navigation-check.mjs'

// See e2e-console-navigation-check.mjs for what is refused and why.
const e2e = new URL('../e2e/', import.meta.url)
const specs = specFiles(e2e)

test('the ordinary e2e suite contains only the smoke', () => {
  assert.deepEqual(specs, [
    'apple-connections.spec.ts',
    'console-smoke.spec.ts',
    'console-truth.spec.mjs',
    'dialog-drafts.spec.ts',
    'enrolment-journeys.spec.ts',
  ])
})

for (const path of specs)
  test(`${path} navigates through the console-test fixture`, () => {
    assert.deepEqual(violations(readSpec(e2e, path)), [])
  })

const fixtureImport = "import { expect, test } from './fixtures/console-test'\n"

// Each plant is a spec that must be refused; the clean ones must not be.
const plants = [
  [
    'a single-line value import',
    `import { expect, test } from '@playwright/test'\n${fixtureImport}`,
    /imports a value from @playwright\/test/,
  ],
  [
    'a multi-line value import',
    `import {\n  expect,\n  test,\n  type Page,\n} from '@playwright/test'\n${fixtureImport}`,
    /imports a value from @playwright\/test/,
  ],
  [
    'an aliased value import',
    `import { test as base } from "@playwright/test"\n${fixtureImport}`,
    /imports a value from @playwright\/test/,
  ],
  [
    'a namespace import',
    `import * as pw from '@playwright/test'\n${fixtureImport}`,
    /imports the whole of @playwright\/test/,
  ],
  [
    'a dynamic import',
    `${fixtureImport}const pw = await import('@playwright/test')\n`,
    /loads Playwright by require or dynamic import/,
  ],
  [
    'a require',
    `${fixtureImport}const pw = require('@playwright/test')\n`,
    /loads Playwright by require or dynamic import/,
  ],
  [
    'a type-only import of the fixture test',
    "import type { test as FixtureTest } from './fixtures/console-test'\n",
    /takes no test from fixtures\/console-test/,
  ],
  [
    'an inline type-only import of the fixture test',
    "import { type test as FixtureTest } from './fixtures/console-test'\n",
    /takes no test from fixtures\/console-test/,
  ],
  [
    'no fixture import at all',
    "import type { Page } from '@playwright/test'\n",
    /takes no test from fixtures\/console-test/,
  ],
  [
    'a page built by hand',
    `${fixtureImport}const page = await browser.newPage()\n`,
    /builds a page or context by hand/,
  ],
  [
    'a popup page',
    `${fixtureImport}const popup = await page.waitForEvent('popup')\n`,
    /popup page/,
  ],
  [
    'a popup listener',
    `${fixtureImport}page.on("popup", () => {})\n`,
    /popup page/,
  ],
]

for (const [name, source, expected] of plants)
  test(`the guard refuses ${name}`, () => {
    const found = violations(source)
    assert.ok(
      found.some((reason) => expected.test(reason)),
      `expected ${expected}, got ${JSON.stringify(found)}`,
    )
  })

const clean = [
  [
    'type-only imports beside the fixture',
    `import type { Page, Locator } from '@playwright/test'\nimport { type Request } from '@playwright/test'\nimport {\n  expect,\n  test,\n} from './fixtures/console-test'\n`,
  ],
  [
    'a fixture import from a subdirectory',
    "import { expect, test } from '../fixtures/console-test'\n",
  ],
  [
    'a type named through import()',
    `${fixtureImport}function f(page: import('@playwright/test').Page) {}\n`,
  ],
  [
    'a commented-out violation',
    `${fixtureImport}// const page = await browser.newPage()\n/* import { test } from '@playwright/test' */\n`,
  ],
]

for (const [name, source] of clean)
  test(`the guard allows ${name}`, () => {
    assert.deepEqual(violations(source), [])
  })

test('the scan reaches subdirectories and .test files', () => {
  const root = mkdtempSync(join(tmpdir(), 'e2e-scan-'))
  try {
    for (const path of [
      'a.spec.ts',
      'b.test.ts',
      'sub/deep/c.spec.ts',
      'sub/helper.ts',
    ]) {
      mkdirSync(join(root, path, '..'), { recursive: true })
      writeFileSync(join(root, path), '')
    }
    assert.deepEqual(specFiles(pathToFileURL(`${root}/`)), [
      'a.spec.ts',
      'b.test.ts',
      'sub/deep/c.spec.ts',
    ])
  } finally {
    rmSync(root, { recursive: true })
  }
})
