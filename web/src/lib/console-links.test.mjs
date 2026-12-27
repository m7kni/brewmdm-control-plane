import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const {
  consoleRoutes,
  consoleRedirectForPath,
  consoleRouteForPath,
  complianceDeviceRedirect,
} = await server.ssrLoadModule('/src/app/route-manifest.ts')
const { consoleHref, consoleLinkVisible } = await server.ssrLoadModule(
  '/src/lib/console-links.ts',
)

test.after(async () => {
  await server.close()
})

const srcRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

/**
 * Every quoted or template literal in a TypeScript or TSX source, with each
 * ${...} replaced by one placeholder segment. Comments are skipped, so prose
 * that mentions a legacy path never trips the guard. A quote with no partner on
 * its line is JSX text (an apostrophe), not a string.
 */
export function extractStringLiterals(source) {
  const n = source.length
  const found = []
  function scanString(start) {
    const quote = source[start]
    let value = ''
    for (let i = start + 1; i < n; i++) {
      const c = source[i]
      if (c === '\\') {
        value += source[i + 1] ?? ''
        i++
      } else if (c === quote) {
        return { end: i + 1, value }
      } else if (c === '\n') {
        return null
      } else {
        value += c
      }
    }
    return null
  }

  function scanTemplate(start) {
    let value = ''
    for (let i = start + 1; i < n; i++) {
      const c = source[i]
      if (c === '\\') {
        value += source[i + 1] ?? ''
        i++
      } else if (c === '`') {
        return { end: i + 1, value }
      } else if (c === '$' && source[i + 1] === '{') {
        i = scanCode(i + 2, true) - 1
        value += 'x'
      } else {
        value += c
      }
    }
    return null
  }

  function scanRegex(start) {
    let inClass = false
    for (let i = start + 1; i < n; i++) {
      const c = source[i]
      if (c === '\n') return null
      if (c === '\\') i++
      else if (c === '[') inClass = true
      else if (c === ']') inClass = false
      else if (c === '/' && !inClass) return i + 1
    }
    return null
  }

  function scanCode(start, inTemplateExpression) {
    let depth = 0
    let previous = ''
    let i = start
    while (i < n) {
      const c = source[i]
      if (c === '/' && source[i + 1] === '/') {
        const end = source.indexOf('\n', i)
        i = end === -1 ? n : end
        continue
      }
      if (c === '/' && source[i + 1] === '*') {
        const end = source.indexOf('*/', i + 2)
        i = end === -1 ? n : end + 2
        continue
      }
      if (c === "'" || c === '"') {
        const literal = scanString(i)
        if (literal !== null) {
          found.push({ value: literal.value, index: i })
          i = literal.end
          previous = '"'
          continue
        }
      } else if (c === '`') {
        const literal = scanTemplate(i)
        if (literal !== null) {
          found.push({ value: literal.value, index: i })
          i = literal.end
          previous = '"'
          continue
        }
      } else if (c === '/' && '(,=:[!&|?{;'.includes(previous)) {
        const end = scanRegex(i)
        if (end !== null) {
          i = end
          previous = '"'
          continue
        }
      } else if (inTemplateExpression && c === '{') {
        depth++
      } else if (inTemplateExpression && c === '}') {
        if (depth === 0) return i + 1
        depth--
      }
      if (!/\s/u.test(c)) previous = c
      i++
    }
    return n
  }

  scanCode(0, false)
  return found
}

function pathOf(value) {
  return value.split(/[?#]/u)[0]
}

/** The literals in one source that are an in-console path the router only redirects. */
export function legacyLinkLiterals(source) {
  return extractStringLiterals(source)
    .filter(({ value }) => {
      if (!value.startsWith('/') || value.startsWith('//')) return false
      return consoleRedirectForPath(pathOf(value)) !== undefined
    })
    .map(({ value, index }) => ({
      value,
      line: source.slice(0, index).split('\n').length,
    }))
}

function consoleSources(directory) {
  const files = []
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) files.push(...consoleSources(path))
    else if (
      /\.tsx?$/u.test(entry.name) &&
      !/\.(test|spec)\.tsx?$/u.test(entry.name) &&
      !entry.name.endsWith('.d.ts')
    )
      files.push(path)
  }
  return files
}

test('the scanner reads literals, template placeholders and skips comments', () => {
  const literals = extractStringLiterals(
    [
      "// to='/fleet' in a comment",
      "const a = '/one'",
      'const b = "/two?x=1"',
      'const c = `/three/${id}/four`',
      "const d = `/five/${cond ? '/six' : ''}`",
      '/* "/seven" */',
      'const e = /[\'"]/u.test(f)',
      "<p>Don't panic</p>",
      'const g = "/eight"',
    ].join('\n'),
  ).map(({ value }) => value)
  assert.deepEqual(literals, [
    '/one',
    '/two?x=1',
    '/three/x/four',
    '/six',
    '',
    '/five/x',
    '/eight',
  ])
})

test('a seeded legacy link literal is caught in every link position', () => {
  const seeded = [
    '<Link to="/fleet/groups">Groups</Link>',
    "<a href='/packages?q=1'>Packages</a>",
    'navigate(`/fleet/devices/${id}/effective-configuration`)',
    "const nav = { href: '/policy' }",
    "const back = '/fleet/mdm-posture/abc'",
    "const retired = '/devices/groups/cohorts'",
  ].join('\n')
  assert.deepEqual(
    legacyLinkLiterals(seeded).map(({ value }) => value),
    [
      '/fleet/groups',
      '/packages?q=1',
      '/fleet/devices/x/effective-configuration',
      '/policy',
      '/fleet/mdm-posture/abc',
      '/devices/groups/cohorts',
    ],
  )
})

test('canonical paths, API paths and prose are not flagged', () => {
  const clean = [
    '<Link to="/devices/groups">Groups</Link>',
    "const api = '/api/v1/fleet'",
    "const text = 'Open the fleet from /fleet'",
    "const here = '/'",
    "const external = 'https://example.test/fleet'",
    "const scheme = '//example.test/fleet'",
  ].join('\n')
  assert.deepEqual(legacyLinkLiterals(clean), [])
})

// A legacy path that is data, not a link. Each entry names the file, the literal
// and why it must stay; an entry that no longer matches fails the test, so this
// list cannot go stale.
const legacyPathsThatAreNotLinks = [
  {
    file: 'features/enrolment-hub/enrolment-hub.ts',
    value: '/access',
    reason:
      'preauthorisationsRedirect recognises the retired Access path to forward saved links',
  },
]

test('no console source links to a legacy path', () => {
  const offenders = []
  const allowed = new Set()
  for (const file of consoleSources(srcRoot)) {
    const relativePath = relative(srcRoot, file).split('\\').join('/')
    // The manifest is where legacy paths are declared.
    if (relativePath === 'app/route-manifest.ts') continue
    for (const { value, line } of legacyLinkLiterals(
      readFileSync(file, 'utf8'),
    )) {
      const exception = legacyPathsThatAreNotLinks.find(
        (entry) => entry.file === relativePath && entry.value === value,
      )
      if (exception !== undefined) {
        allowed.add(exception)
        continue
      }
      offenders.push(
        `src/${relativePath}:${line} ${value} -> ${consoleRedirectForPath(pathOf(value))}`,
      )
    }
  }
  assert.deepEqual(
    offenders,
    [],
    'link to the canonical path:\n' + offenders.join('\n'),
  )
  assert.deepEqual(
    legacyPathsThatAreNotLinks.filter((entry) => !allowed.has(entry)),
    [],
    'these exceptions no longer match a literal; delete them',
  )
})

test('scoped navigation keeps signed package searches inside readable sources', async () => {
  const { SoftwareSourceLinks } = await server.ssrLoadModule(
    '/src/features/packages/SoftwareSourceLinks.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const render = (limited) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'member',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities: ['fleet.read', 'policy.read'],
            assignments: [
              { limited, capabilities: ['fleet.read'] },
              { limited: false, capabilities: ['policy.read'] },
            ],
          },
          createElement(SoftwareSourceLinks, {
            source: 'mdm-package-catalogue',
            search: 'editor',
          }),
        ),
      ),
    )
  const mixed = render(true)
  assert.doesNotMatch(
    mixed,
    /href="\/(?:software|library\/apps)/u,
    'limited fleet read must not offer fleet software sources',
  )
  assert.match(mixed, /href="\/devices"/u)
  assert.doesNotMatch(mixed, /·/u)
  const fleet = render(false)
  assert.match(fleet, /href="\/software\?search=editor"/u)
  assert.match(fleet, /href="\/library\/apps\?search=editor"/u)
})

test('scoped navigation respects the grant for each destination', async () => {
  const { visibleEnrolmentHubTabs, enrolmentHubFallback } =
    await server.ssrLoadModule('/src/features/enrolment-hub/enrolment-hub.ts')
  const { editorEntries, readableEntries, changeable } =
    await server.ssrLoadModule(
      '/src/features/settings-directory/settings-directory.ts',
    )
  const grants = [
    'fleet.read',
    'governance.read',
    'governance.mutate',
    'diagnostics.manage',
    'device-groups.read',
  ]
  for (const fleet of [[], ['diagnostics.manage'], grants]) {
    const hasCapability = (key, scope) =>
      (scope === 'fleet' ? fleet : grants).includes(key)
    const session = { hasCapability, deviceGroupScoped: fleet.length === 0 }
    const full = fleet === grants
    assert.equal(consoleLinkVisible('fleet', session), true)
    assert.equal(
      consoleLinkVisible('diagnostics-level', session),
      fleet.length > 0,
    )
    for (const route of [
      'package-detail',
      'mdm-enrolments',
      'fleet-group-assigned',
      'fleet-group-history',
    ])
      assert.equal(consoleLinkVisible(route, session), full, route)
    assert.deepEqual(
      visibleEnrolmentHubTabs(hasCapability).map((tab) => tab.id),
      full ? ['profiles', 'automated', 'migration'] : [],
    )
    assert.equal(
      enrolmentHubFallback('claims', hasCapability),
      full ? '/devices/enrolment/mdm' : undefined,
    )
    const readable = readableEntries(editorEntries, hasCapability)
    assert.equal(
      readable.some((row) => row.href === '/settings/governance'),
      full,
    )
    assert.equal(
      readable.some((row) => row.href === '/settings/diagnostics'),
      fleet.length > 0,
    )
    assert.equal(
      changeable(
        editorEntries.find(
          (row) => row.writeCapability === 'governance.mutate',
        ),
        hasCapability,
      ),
      full,
    )
  }
})

test('consoleHref builds every manifest route from its parameters', () => {
  for (const route of consoleRoutes) {
    const patternSegments = route.path.split('/')
    const testSegments = route.testPath.split('/')
    const params = {}
    patternSegments.forEach((segment, index) => {
      if (segment.startsWith(':'))
        params[segment.slice(1)] = decodeURIComponent(testSegments[index])
    })
    const href = consoleHref(
      route.id,
      Object.keys(params).length === 0 ? undefined : params,
    )
    assert.equal(href, route.testPath, route.id)
    assert.equal(consoleRouteForPath(href)?.id, route.id, route.id)
    assert.equal(
      consoleRedirectForPath(href),
      undefined,
      route.id + ' must not be a legacy path',
    )
  }
})

test('the posture detail path forwards to the enrolment record Compliance tab', () => {
  const id = '11111111-1111-4111-8111-111111111111'
  assert.equal(
    complianceDeviceRedirect('/compliance/devices/' + id),
    consoleHref(
      'mdm-enrolment-detail',
      { enrolmentId: id },
      { tab: 'compliance' },
    ),
  )
  assert.equal(
    complianceDeviceRedirect(
      '/Compliance/Devices/' + id + '/',
      '?from=posture&tab=overview',
    ),
    '/devices/enrolments/' + id + '?from=posture&tab=compliance',
  )
  // The encoded segment is kept as written.
  assert.equal(
    complianceDeviceRedirect('/compliance/devices/a%2Fb'),
    '/devices/enrolments/a%2Fb?tab=compliance',
  )
  assert.equal(
    complianceDeviceRedirect('/compliance/device-posture'),
    undefined,
  )
  assert.equal(complianceDeviceRedirect('/compliance/devices'), undefined)
  assert.equal(
    complianceDeviceRedirect('/compliance/devices/' + id + '/extra'),
    undefined,
  )
})

test('the Configuration Library header offers import in place and keeps the policy tools route', async () => {
  const { ConfigurationHeaderActions } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationLibraryPage.tsx',
  )
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ConfigurationHeaderActions),
    ),
  )
  assert.match(markup, /<button [^>]*>\s*Import a profile\s*<\/button>/u)
  assert.doesNotMatch(markup, /href="\/library\/configuration\/import"/u)
  assert.equal(consoleHref('mdm-profiles'), '/library/configuration/import')
})

test('consoleHref encodes parameters, appends a query and refuses a missing parameter', () => {
  assert.equal(
    consoleHref('package-detail', { packageId: 'formula~openssl@3' }),
    '/software/packages/formula~openssl%403',
  )
  assert.equal(
    consoleHref('fleet', undefined, { retired: 'true', skipped: undefined }),
    '/devices?retired=true',
  )
  assert.equal(
    consoleHref(
      'mdm-enrolment-detail',
      { enrolmentId: 'a/b' },
      new URLSearchParams({ tab: 'compliance' }),
    ),
    '/devices/enrolments/a%2Fb?tab=compliance',
  )
  assert.equal(consoleHref('fleet'), '/devices')
  assert.throws(() => consoleHref('fleet-device', {}), /deviceId/u)
  assert.throws(() => consoleHref('no-such-route'), /no-such-route/u)
})
