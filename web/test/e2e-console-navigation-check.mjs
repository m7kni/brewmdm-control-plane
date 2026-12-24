import { readdirSync, readFileSync } from 'node:fs'

// Every console spec gets its `page` from the console-test fixture, which waits
// for the routed shell after a navigation. A spec that takes `test` straight from
// Playwright, or builds a page by hand, navigates without that wait and races the
// bundle and /api/v1/session against a fixed expect window again.

// What the main Playwright config runs: its default testMatch under ./e2e.
const specName = /\.(spec|test)\.[cm]?[jt]sx?$/

/** Every spec file the main Playwright config would run, as paths under e2e. */
export function specFiles(root) {
  const found = []
  const walk = (directory) => {
    for (const entry of readdirSync(new URL(directory, root), {
      withFileTypes: true,
    })) {
      const path = `${directory}${entry.name}`
      if (entry.isDirectory()) {
        if (entry.name !== 'node_modules') walk(`${path}/`)
      } else if (specName.test(entry.name)) found.push(path)
    }
  }
  walk('')
  return found.sort()
}

export function readSpec(root, path) {
  return readFileSync(new URL(path, root), 'utf8')
}

const playwrightModule =
  /^(@playwright\/test|playwright|playwright-core)(\/.*)?$/
const fixtureModule = /(^|\/)fixtures\/console-test$/

function withoutComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
}

/**
 * The reasons a spec would navigate without the shell wait. An empty list is a
 * pass. Type-only imports from Playwright stay allowed.
 */
export function violations(source) {
  const code = withoutComments(source)
  const found = []
  let fromFixture = false
  // An import clause holds no quote or semicolon, so it cannot run across statements.
  for (const match of code.matchAll(
    /\bimport\s+(type\s+)?([^;'"]*?)\s*from\s*['"]([^'"]+)['"]/g,
  )) {
    const [, typeOnly, clause, module] = match
    if (fixtureModule.test(module)) {
      if (
        typeOnly === undefined &&
        /\btest\b/.test(clause.replace(/\btype\s+\w+/g, ''))
      )
        fromFixture = true
      continue
    }
    if (!playwrightModule.test(module) || typeOnly !== undefined) continue
    if (/^\*\s*as\s/.test(clause.trim()))
      found.push(`imports the whole of ${module}, which exposes its own test`)
    else if (
      clause
        .replace(/^\s*\{|\}\s*$/g, '')
        .split(',')
        .map((specifier) => specifier.trim())
        .some((specifier) => specifier !== '' && !/^type\s/.test(specifier))
    )
      found.push(`imports a value from ${module} (${clause.trim()})`)
  }
  // `import('@playwright/test').Page` names a type; a call that is not followed
  // by a member access loads the module.
  if (
    /\brequire\s*\(\s*['"](@playwright\/test|playwright|playwright-core)['"]\s*\)/.test(
      code,
    ) ||
    /\bimport\s*\(\s*['"](@playwright\/test|playwright|playwright-core)['"]\s*\)(?!\s*\.)/.test(
      code,
    )
  )
    found.push('loads Playwright by require or dynamic import')
  if (!fromFixture) found.push('takes no test from fixtures/console-test')
  if (/\.(newPage|newContext)\s*\(/.test(code))
    found.push('builds a page or context by hand')
  if (/\b(waitForEvent|on|once)\s*\(\s*['"](popup|page)['"]/.test(code))
    found.push('uses a popup page, which the fixture does not wrap')
  return found
}
