import assert from 'node:assert/strict'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

import {
  collectExistingRetiredPaths,
  collectSources,
  findRetiredVendorLayerViolations,
  findTokenViolations,
} from './check-token-conformance.mjs'

test('findTokenViolations reports a literal outside tokens', async () => {
  const fixtureDirectory = dirname(fileURLToPath(import.meta.url))
  const fixture = await readFile(
    join(fixtureDirectory, 'fixtures', 'token-violation.css'),
    'utf8',
  )
  const violations = findTokenViolations(
    new Map([['src/components/violating.css', fixture]]),
  )

  assert.deepEqual(violations, [
    'src/components/violating.css:1: raw color literal #123456',
  ])
})

test('findTokenViolations rejects literals even under a legacy design-system path', () => {
  const violations = findTokenViolations(
    new Map([
      [
        'src/design-system/tokens/colors.css',
        ':root { --color-accent: #123456; }',
      ],
    ]),
  )

  assert.deepEqual(violations, [
    'src/design-system/tokens/colors.css:1: raw color literal #123456',
    'src/design-system/tokens/colors.css:1: retired token --color-accent',
  ])
})

test('console styles reject all retired design-system imports and compatibility tokens', () => {
  const sources = new Map([
    [
      'src/style.css',
      [
        "@import '@m7kni/ui/theme.css';",
        "@import './design-system/styles.css';",
        '@import url("./design-system/tokens/colors.css");',
        "@import './design-system/tokens/fonts.css';",
        "@import './design-system/tokens/base.css';",
        "@import './design-system/tokens/spacing.css';",
        '@import url("./design-system/tokens/motion.css");',
        "@import './design-system/tokens/typography.css';",
        "@import './design-system/tokens/radius.css';",
        "@import './design-system/tokens/elevation.css';",
        "@import './styles/tokens.css';",
        "@import './styles/motion.css';",
      ].join('\n'),
    ],
    [
      'src/styles/consumer.css',
      [
        '.dark { --color-canvas: var(--color-bg-canvas); }',
        'a { color: var(--color-accent); }',
        'a:hover { color: var(--color-accent-hover); }',
        'p { color: var(--color-fg-default); font-size: var(--font-size-md); }',
        '.legacy-alias { background: var(--bg-content); border-radius: var(--radius-panel); }',
        ".legacy-font { font-family: 'Geist', sans-serif; }",
      ].join('\n'),
    ],
  ])

  assert.deepEqual(findTokenViolations(sources), [
    'src/style.css:10: retired design-system stylesheet design-system/tokens/elevation.css',
    'src/style.css:11: retired design-system stylesheet styles/tokens.css',
    'src/style.css:2: retired design-system stylesheet design-system/styles.css',
    'src/style.css:3: retired design-system stylesheet design-system/tokens/colors.css',
    'src/style.css:4: retired design-system stylesheet design-system/tokens/fonts.css',
    'src/style.css:5: retired design-system stylesheet design-system/tokens/base.css',
    'src/style.css:6: retired design-system stylesheet design-system/tokens/spacing.css',
    'src/style.css:7: retired design-system stylesheet design-system/tokens/motion.css',
    'src/style.css:8: retired design-system stylesheet design-system/tokens/typography.css',
    'src/style.css:9: retired design-system stylesheet design-system/tokens/radius.css',
    'src/styles/consumer.css:1: retired token --color-canvas',
    'src/styles/consumer.css:2: retired token --color-accent',
    'src/styles/consumer.css:5: retired token --bg-content',
    'src/styles/consumer.css:5: retired token --radius-panel',
    "src/styles/consumer.css:6: raw font family font-family: 'Geist', sans-serif",
    "src/styles/consumer.css:6: retired v1 font family 'Geist'",
  ])
})

test('script imports reject v1 design-system, lucide-react and Geist packages', () => {
  const sources = new Map([
    [
      'src/features/legacy.ts',
      [
        "import { Button } from '../design-system'",
        "import { Check } from 'lucide-react'",
        "import '@fontsource/geist-sans'",
        "import { Button as V2Button } from '@m7kni/ui'",
      ].join('\n'),
    ],
  ])

  assert.deepEqual(findTokenViolations(sources), [
    'src/features/legacy.ts:1: retired v1 import ../design-system',
    'src/features/legacy.ts:2: retired v1 import lucide-react',
    'src/features/legacy.ts:3: retired v1 import @fontsource/geist-sans',
  ])
})

test('feature styles reject vendored font weights and accept published weights', () => {
  const path = 'src/features/example/example.css'
  const source = [
    '.heading { font-weight: var(--weight-semibold); }',
    '.label { font-weight: var(--weight-medium); }',
    '.heading strong { font-weight: var(--font-weight-semibold); }',
    '.label strong { font-weight: var(--font-weight-medium); }',
  ].join('\n')

  assert.deepEqual(findTokenViolations(new Map([[path, source]])), [
    `${path}:1: retired font weight token --weight-semibold`,
    `${path}:2: retired font weight token --weight-medium`,
  ])
})

test('shell styles reject vendored font weights and accept published weights', () => {
  const path = 'src/styles/shell.css'
  const source = [
    '.brand { font-weight: var(--weight-semibold); }',
    '.note { font-weight: var(--weight-normal); }',
    '.brand strong { font-weight: var(--font-weight-semibold); }',
    '.note strong { font-weight: var(--font-weight-regular); }',
  ].join('\n')

  assert.deepEqual(findTokenViolations(new Map([[path, source]])), [
    `${path}:1: retired font weight token --weight-semibold`,
    `${path}:2: retired font weight token --weight-normal`,
  ])
})

test('every raw consumer mutation changes its target and fails independently', () => {
  const baseline =
    '.example { color: var(--color-fg-default); gap: var(--space-2); font-family: var(--font-family-sans); }'
  const mutations = [
    [
      'hex',
      baseline.replace('var(--color-fg-default)', '#123456'),
      'raw color literal',
    ],
    [
      'rgb',
      baseline.replace('var(--color-fg-default)', 'rgb(1 2 3)'),
      'raw color function',
    ],
    ['px', baseline.replace('var(--space-2)', '8px'), 'raw dimension'],
    [
      'font',
      baseline.replace('var(--font-family-sans)', 'Arial, sans-serif'),
      'raw font family',
    ],
  ]

  for (const [name, mutated, expected] of mutations) {
    assert.notEqual(
      mutated,
      baseline,
      `${name} mutation must change its target`,
    )
    assert.match(
      findTokenViolations(new Map([['src/styles/consumer.css', mutated]])).join(
        '\n',
      ),
      new RegExp(expected),
      `${name} mutation must fail token conformance`,
    )
  }
})

test('font-face names are declarations while consumer font literals still fail', () => {
  const source =
    "@font-face { font-family: 'Space Grotesk'; src: url('../fonts/space-grotesk.woff2'); }\nbody { font-family: Arial; }"
  assert.deepEqual(
    findTokenViolations(new Map([['src/styles/fonts.css', source]])),
    ['src/styles/fonts.css:2: raw font family font-family: Arial'],
  )
})

test('Orbit prevents retired web fonts entering through CSS declarations and imports', () => {
  const source = [
    "@font-face {font-family: 'Hanken Grotesk'}",
    "@font-face {font-family: 'JetBrains Mono'}",
    "@import '@fontsource-variable/hanken-grotesk';",
    "@import '@m7kni/ui/theme.css';",
    'a {color: var(--color-fg-on-action);background: var(--color-bg-action)}',
  ].join('\n')
  assert.deepEqual(findTokenViolations(new Map([['src/style.css', source]])), [
    "src/style.css:1: retired font family 'Hanken Grotesk'",
    "src/style.css:2: retired font family 'JetBrains Mono'",
    'src/style.css:3: retired font import @fontsource-variable/hanken-grotesk',
  ])
})

test('a commented font-face rule cannot exempt a consumer font literal', () => {
  const source = '/* @font-face { */\nbody { font-family: Arial; }'
  assert.deepEqual(
    findTokenViolations(new Map([['src/styles/fonts.css', source]])),
    ['src/styles/fonts.css:2: raw font family font-family: Arial'],
  )
})

test('retired v1 vendor layer, integrity pin and compatibility tokens are refused if re-added', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'brewmdm-token-conformance-'))
  try {
    await mkdir(join(directory, 'src', 'design-system', 'tokens'), {
      recursive: true,
    })
    await mkdir(join(directory, 'src', 'styles'), { recursive: true })
    await writeFile(
      join(directory, 'src', 'design-system', 'tokens', 'spacing.css'),
      ':root {}',
    )
    await writeFile(
      join(directory, 'src', 'design-system.integrity.json'),
      '{}',
    )
    await writeFile(join(directory, 'src', 'styles', 'tokens.css'), ':root {}')

    const existing = await collectExistingRetiredPaths(directory)
    assert.deepEqual(findRetiredVendorLayerViolations(existing), [
      'src/design-system.integrity.json: retired v1 vendor integrity pin must not exist',
      'src/design-system: retired v1 design-system vendor layer must not exist',
      'src/styles/tokens.css: retired v1 compatibility token stylesheet must not exist',
    ])

    const sources = await collectSources(join(directory, 'src'), directory)
    assert.ok(sources.has('src/styles/tokens.css'))
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('the candidate passes token conformance with no retired vendor paths', async () => {
  assert.deepEqual(await collectExistingRetiredPaths(), [])
  assert.deepEqual(findTokenViolations(await collectSources()), [])
})
