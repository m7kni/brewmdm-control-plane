import assert from 'node:assert/strict'
import test from 'node:test'

import {
  compareDiagnostics,
  diagnosticFingerprint,
  findAdherenceImportViolations,
  findAdherenceLiteralViolations,
  normalizeOxlintDiagnostics,
  prepareOxlintConfig,
} from './check-design-system-adherence.mjs'

test('findAdherenceLiteralViolations catches raw hex and px literals in TSX', () => {
  const violations = findAdherenceLiteralViolations(
    new Map([
      [
        'src/features/new-screen.tsx',
        [
          "const accent = '#123456'",
          "const spacing = '12px'",
          "const token = 'var(--color-accent)'",
        ].join('\n'),
      ],
    ]),
  )

  assert.deepEqual(
    violations.map(({ file, line, rule, message }) => ({
      file,
      line,
      rule,
      message,
    })),
    [
      {
        file: 'src/features/new-screen.tsx',
        line: 1,
        rule: 'no-restricted-syntax',
        message: 'Raw hex color — use a design-system color token via var().',
      },
      {
        file: 'src/features/new-screen.tsx',
        line: 2,
        rule: 'no-restricted-syntax',
        message: 'Raw px value — use a design-system spacing token via var().',
      },
    ],
  )
})

test('adherence accepts Orbit typography and rejects v1 and v2 families', () => {
  const source = [
    `const legacy = "font-family:Geist, sans-serif"`,
    `const sans = "font-family: 'Hanken Grotesk', sans-serif"`,
    `const mono = "font-family: 'JetBrains Mono', monospace"`,
    `const token = "font-family: var(--font-family-sans)"`,
    `const orbit = "font-family: 'Space Grotesk', sans-serif"`,
  ].join('\n')

  const violations = findAdherenceLiteralViolations(
    new Map([['src/features/example.ts', source]]),
  )

  assert.deepEqual(
    violations.map(({ line, rule }) => ({ line, rule })),
    [1, 2, 3].map((line) => ({ line, rule: 'no-restricted-syntax' })),
  )
})

test('imports cannot reintroduce the old font packages', () => {
  const names = [
    '@fontsource-variable/hanken-grotesk',
    '@fontsource/jetbrains-mono/latin.css',
    '@fontsource-variable/geist',
  ]
  const source = names.map((name) => "import '" + name + "'").join('\n')
  assert.deepEqual(
    findAdherenceImportViolations(new Map([['src/app.ts', source]]))
      .map(({ line }) => line)
      .sort(),
    [1, 2, 3],
  )
})

test('findAdherenceLiteralViolations ignores comments and template literals', () => {
  const violations = findAdherenceLiteralViolations(
    new Map([
      [
        'src/features/example.ts',
        [
          "// '#123456' and '12px' are examples only",
          'const message = `#123456 and 12px`',
          '/* "#abcdef" and "8px" are documentation */',
        ].join('\n'),
      ],
    ]),
  )

  assert.deepEqual(violations, [])
})

test('findAdherenceLiteralViolations skips regex literals and resumes after division', () => {
  const violations = findAdherenceLiteralViolations(
    new Map([
      [
        'src/features/example.ts',
        [
          'const matcher = /[\'"]#123456 and 12px/',
          'const ratio = total / 12',
          "const violation = '#abcdef'",
        ].join('\n'),
      ],
    ]),
  )

  assert.deepEqual(
    violations.map(({ file, line, message }) => ({ file, line, message })),
    [
      {
        file: 'src/features/example.ts',
        line: 3,
        message: 'Raw hex color — use a design-system color token via var().',
      },
    ],
  )
})

test('findAdherenceImportViolations rejects retired v1 design-system, compatibility and icon imports', () => {
  const violations = findAdherenceImportViolations(
    new Map([
      [
        'src/features/legacy.tsx',
        [
          "import { Panel } from '../design-system'",
          "import '../styles/tokens.css'",
          "import { Check } from 'lucide-react'",
          "import '@fontsource/geist'",
          "import { Button } from '@m7kni/ui'",
        ].join('\n'),
      ],
    ]),
  )

  assert.deepEqual(
    violations.map(({ file, line, rule, message }) => ({
      file,
      line,
      rule,
      message,
    })),
    [
      {
        file: 'src/features/legacy.tsx',
        line: 1,
        rule: 'no-restricted-imports',
        message:
          'v1 design-system and compatibility imports are retired (../design-system).',
      },
      {
        file: 'src/features/legacy.tsx',
        line: 2,
        rule: 'no-restricted-imports',
        message:
          'v1 design-system and compatibility imports are retired (../styles/tokens.css).',
      },
      {
        file: 'src/features/legacy.tsx',
        line: 3,
        rule: 'no-restricted-imports',
        message:
          'v1 design-system and compatibility imports are retired (lucide-react).',
      },
      {
        file: 'src/features/legacy.tsx',
        line: 4,
        rule: 'no-restricted-imports',
        message:
          'v1 design-system and compatibility imports are retired (@fontsource/geist).',
      },
    ],
  )
})

test('prepareOxlintConfig preserves rules while isolating unsupported export metadata', () => {
  const { config, unsupportedRules } = prepareOxlintConfig({
    'x-omelette': { components: {} },
    plugins: ['react'],
    rules: {
      'no-restricted-syntax': ['warn', { selector: 'Literal[value=/px/]' }],
      'react/forbid-elements': ['warn', { forbid: [] }],
    },
  })

  assert.equal(config['x-omelette'], undefined)
  assert.equal(config.rules['no-restricted-syntax'], undefined)
  assert.deepEqual(config.rules['react/forbid-elements'], [
    'warn',
    { forbid: [] },
  ])
  assert.deepEqual(Object.keys(unsupportedRules), ['no-restricted-syntax'])
})

test('normalizeOxlintDiagnostics creates stable file, rule and message fingerprints', () => {
  const diagnostics = normalizeOxlintDiagnostics({
    diagnostics: [
      {
        filename: 'src/example.tsx',
        code: 'eslint(no-unused-vars)',
        message: 'unused',
        severity: 'warning',
        labels: [{ span: { line: 4, column: 7 } }],
      },
    ],
  })

  assert.deepEqual(diagnostics, [
    {
      file: 'src/example.tsx',
      line: 4,
      column: 7,
      rule: 'eslint(no-unused-vars)',
      message: 'unused',
      fingerprint: diagnosticFingerprint({
        file: 'src/example.tsx',
        line: 4,
        column: 7,
        rule: 'eslint(no-unused-vars)',
        message: 'unused',
      }),
    },
  ])
})

test('compareDiagnostics consumes baseline occurrences and reports only new exact diagnostics', () => {
  const existing = {
    file: 'src/example.tsx',
    line: 4,
    column: 7,
    rule: 'eslint(no-unused-vars)',
    message: 'unused',
  }
  const newDiagnostic = {
    file: 'src/new.tsx',
    line: 2,
    column: 3,
    rule: 'no-restricted-syntax',
    message: 'Raw px value',
  }
  const baseline = [
    { ...existing, fingerprint: diagnosticFingerprint(existing) },
  ]

  const result = compareDiagnostics(
    [
      { ...existing, fingerprint: diagnosticFingerprint(existing) },
      { ...newDiagnostic, fingerprint: diagnosticFingerprint(newDiagnostic) },
    ],
    baseline,
  )

  assert.deepEqual(result.newDiagnostics, [
    { ...newDiagnostic, fingerprint: diagnosticFingerprint(newDiagnostic) },
  ])
  assert.deepEqual(result.resolvedDiagnostics, [])
})

test('compareDiagnostics keeps a pre-existing diagnostic stable when surrounding lines move', () => {
  const baselineDiagnostic = {
    file: 'src/example.tsx',
    line: 4,
    column: 7,
    rule: 'eslint(no-unused-vars)',
    message: 'unused',
  }
  const movedDiagnostic = {
    ...baselineDiagnostic,
    line: 40,
    column: 9,
  }

  const result = compareDiagnostics(
    [
      {
        ...movedDiagnostic,
        fingerprint: diagnosticFingerprint(movedDiagnostic),
      },
    ],
    [
      {
        ...baselineDiagnostic,
        fingerprint: diagnosticFingerprint(baselineDiagnostic),
      },
    ],
  )

  assert.deepEqual(result.newDiagnostics, [])
  assert.deepEqual(result.resolvedDiagnostics, [])
})
