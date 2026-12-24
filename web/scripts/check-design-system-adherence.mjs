import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  readFile,
  readdir,
  stat,
  mkdtemp,
  rm,
  writeFile,
} from 'node:fs/promises'
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, extname, join, sep } from 'node:path'
import { promisify } from 'node:util'

import {
  collectExistingRetiredPaths,
  findRetiredVendorLayerViolations,
} from './check-token-conformance.mjs'

const execFileAsync = promisify(execFile)
const scriptDirectory = dirname(fileURLToPath(import.meta.url))
const webDirectory = dirname(scriptDirectory)
const adherenceConfigPath = join(webDirectory, '_adherence.oxlintrc.json')
const baselinePath = join(webDirectory, 'design-system-adherence-baseline.json')

const lintPaths = ['src', 'e2e', 'vite.config.ts', 'playwright.config.ts']
const sourceExtensions = new Set(['.cjs', '.js', '.jsx', '.mjs', '.ts', '.tsx'])

const retiredImportPattern =
  /\bimport(?:\s*\(\s*|\s+(?:[^'";]*?\s+from\s+)?)['"]([^'"]*(?:\bdesign-system(?:\/[^'"]*)?|styles\/tokens\.css|\blucide-react\b|@fontsource(?:-variable)?\/(?:geist|hanken-grotesk|jetbrains-mono)[^'"]*))['"]/g

export function findAdherenceImportViolations(sources) {
  const violations = []
  for (const [file, source] of sources) {
    if (!sourceExtensions.has(extname(file))) continue
    retiredImportPattern.lastIndex = 0
    for (
      let match = retiredImportPattern.exec(source);
      match !== null;
      match = retiredImportPattern.exec(source)
    ) {
      const position = sourcePosition(source, match.index)
      const diagnostic = {
        file,
        line: position.line,
        column: position.column,
        rule: 'no-restricted-imports',
        message: `v1 design-system and compatibility imports are retired (${match[1]}).`,
      }
      violations.push({
        ...diagnostic,
        fingerprint: diagnosticFingerprint(diagnostic),
      })
    }
  }
  return sortDiagnostics(violations)
}

const exportedConfig = JSON.parse(readFileSync(adherenceConfigPath, 'utf8'))

export function prepareOxlintConfig(config) {
  const runtimeConfig = JSON.parse(JSON.stringify(config))
  const unsupportedRules = {}

  for (const key of Object.keys(runtimeConfig)) {
    if (key.startsWith('x-')) delete runtimeConfig[key]
  }

  // Oxlint 1.77 rejects this ESLint rule even though the export uses it for selector-based
  // restrictions. Its Literal selectors are enforced by findAdherenceLiteralViolations below.
  if (runtimeConfig.rules?.['no-restricted-syntax'] !== undefined) {
    unsupportedRules['no-restricted-syntax'] =
      runtimeConfig.rules['no-restricted-syntax']
    delete runtimeConfig.rules['no-restricted-syntax']
  }

  return { config: runtimeConfig, unsupportedRules }
}

function literalRules(config) {
  const configured = config['no-restricted-syntax']
  if (!Array.isArray(configured)) return []

  return configured.slice(1).flatMap((restriction) => {
    if (typeof restriction?.selector !== 'string') return []
    const match = /^Literal\[value=\/((?:\\.|[^/])*)\/([a-z]*)\]$/.exec(
      restriction.selector,
    )
    if (match === null) return []
    return [
      {
        expression: new RegExp(match[1], match[2]),
        message: restriction.message ?? 'Restricted literal.',
      },
    ]
  })
}

function regexLiteralStartsAt(source, slash) {
  const prefix = source.slice(0, slash).trimEnd()
  if (prefix === '') return true
  if (/[([{},:;=!?&|+*%^~<>-]$/.test(prefix)) return true
  const keyword = /([A-Za-z_$][\w$]*)$/.exec(prefix)?.[1]
  return new Set([
    'await',
    'case',
    'delete',
    'do',
    'else',
    'in',
    'instanceof',
    'of',
    'return',
    'throw',
    'typeof',
    'void',
    'yield',
  ]).has(keyword)
}

function skipRegexLiteral(source, slash) {
  let index = slash + 1
  let inCharacterClass = false
  while (index < source.length) {
    if (source[index] === '\\') {
      index += 2
      continue
    }
    if (source[index] === '[') {
      inCharacterClass = true
      index += 1
      continue
    }
    if (source[index] === ']' && inCharacterClass) {
      inCharacterClass = false
      index += 1
      continue
    }
    if (source[index] === '/' && !inCharacterClass) {
      index += 1
      while (/[A-Za-z]/.test(source[index] ?? '')) index += 1
      return index
    }
    if (source[index] === '\n' || source[index] === '\r') return slash + 1
    index += 1
  }
  return slash + 1
}

function sourcePosition(source, offset) {
  const before = source.slice(0, offset)
  const newline = before.lastIndexOf('\n')
  return {
    line: before.split('\n').length,
    column: offset - newline,
  }
}

function scanStringLiterals(source) {
  const literals = []
  let index = 0

  while (index < source.length) {
    const character = source[index]
    const next = source[index + 1]

    if (character === '/' && next === '/') {
      index += 2
      while (index < source.length && source[index] !== '\n') index += 1
      continue
    }

    if (character === '/' && next === '*') {
      index += 2
      while (
        index < source.length &&
        !(source[index] === '*' && source[index + 1] === '/')
      ) {
        index += 1
      }
      index = Math.min(source.length, index + 2)
      continue
    }

    if (character === '/' && regexLiteralStartsAt(source, index)) {
      index = skipRegexLiteral(source, index)
      continue
    }

    // Template literals are TemplateLiteral AST nodes, not Literal AST nodes, and are not
    // selected by the exported restrictions. Skip their contents, including interpolation text.
    if (character === '`') {
      index += 1
      while (index < source.length) {
        if (source[index] === '\\') {
          index += 2
          continue
        }
        if (source[index] === '`') {
          index += 1
          break
        }
        index += 1
      }
      continue
    }

    if (character !== "'" && character !== '"') {
      index += 1
      continue
    }

    const quote = character
    const start = index
    let value = ''
    index += 1
    while (index < source.length) {
      if (source[index] === '\\') {
        value += source[index]
        if (index + 1 < source.length) value += source[index + 1]
        index += 2
        continue
      }
      if (source[index] === quote) {
        index += 1
        literals.push({ value, start })
        break
      }
      value += source[index]
      index += 1
    }
  }

  return literals
}

export function findAdherenceLiteralViolations(
  sources,
  config = exportedConfig,
) {
  const rules = literalRules(config.rules ?? {})
  const violations = []

  for (const [file, source] of sources) {
    if (!sourceExtensions.has(extname(file))) continue
    for (const literal of scanStringLiterals(source)) {
      for (const rule of rules) {
        rule.expression.lastIndex = 0
        if (!rule.expression.test(literal.value)) continue
        const position = sourcePosition(source, literal.start)
        const diagnostic = {
          file,
          line: position.line,
          column: position.column,
          rule: 'no-restricted-syntax',
          message: rule.message,
        }
        violations.push({
          ...diagnostic,
          fingerprint: diagnosticFingerprint(diagnostic),
        })
      }
    }
  }

  return sortDiagnostics(violations)
}

export function diagnosticFingerprint({ file, rule, message }) {
  return createHash('sha256')
    .update(JSON.stringify({ file, rule, message }))
    .digest('hex')
}

function normalizedDiagnostic({ file, line, column, rule, message }) {
  const diagnostic = {
    file: file.split(sep).join('/'),
    line: line ?? null,
    column: column ?? null,
    rule,
    message,
  }
  return {
    ...diagnostic,
    fingerprint: diagnosticFingerprint(diagnostic),
  }
}

export function normalizeOxlintDiagnostics(payload) {
  return sortDiagnostics(
    (payload.diagnostics ?? []).map((diagnostic) => {
      const primaryLabel = diagnostic.labels?.find((label) => label.span)
      const span = primaryLabel?.span
      return normalizedDiagnostic({
        file: diagnostic.filename,
        line: span?.line,
        column: span?.column,
        rule: diagnostic.code ?? 'unknown',
        message: diagnostic.message,
      })
    }),
  )
}

function sortDiagnostics(diagnostics) {
  return [...diagnostics].sort((left, right) =>
    left.fingerprint.localeCompare(right.fingerprint),
  )
}

export function compareDiagnostics(current, baseline) {
  const baselineCounts = new Map()
  for (const diagnostic of baseline) {
    baselineCounts.set(
      diagnostic.fingerprint,
      (baselineCounts.get(diagnostic.fingerprint) ?? 0) + 1,
    )
  }

  const newDiagnostics = []
  for (const diagnostic of current) {
    const remaining = baselineCounts.get(diagnostic.fingerprint) ?? 0
    if (remaining === 0) {
      newDiagnostics.push(diagnostic)
    } else {
      baselineCounts.set(diagnostic.fingerprint, remaining - 1)
    }
  }

  const currentCounts = new Map()
  for (const diagnostic of current) {
    currentCounts.set(
      diagnostic.fingerprint,
      (currentCounts.get(diagnostic.fingerprint) ?? 0) + 1,
    )
  }
  const resolvedDiagnostics = []
  for (const diagnostic of baseline) {
    const remaining = currentCounts.get(diagnostic.fingerprint) ?? 0
    if (remaining === 0) {
      resolvedDiagnostics.push(diagnostic)
    } else {
      currentCounts.set(diagnostic.fingerprint, remaining - 1)
    }
  }

  return { newDiagnostics, resolvedDiagnostics }
}

export async function collectLintSources() {
  const sources = new Map()

  async function collect(path) {
    const absolutePath = join(webDirectory, path)
    const details = await stat(absolutePath)
    if (details.isDirectory()) {
      for (const entry of (
        await readdir(absolutePath, { withFileTypes: true })
      ).sort((left, right) => left.name.localeCompare(right.name))) {
        await collect(join(path, entry.name))
      }
      return
    }
    if (!sourceExtensions.has(extname(path))) return
    sources.set(path.split(sep).join('/'), await readFile(absolutePath, 'utf8'))
  }

  for (const path of lintPaths) await collect(path)
  return sources
}

function oxlintExecutable() {
  const executable = process.platform === 'win32' ? 'oxlint.cmd' : 'oxlint'
  const local = join(webDirectory, 'node_modules', '.bin', executable)
  return existsSync(local) ? local : executable
}

export async function runOxlint(runtimeConfig) {
  const temporaryDirectory = await mkdtemp(
    join(webDirectory, '.tmp-adherence-'),
  )
  const temporaryConfig = join(temporaryDirectory, 'oxlint.json')
  await writeFile(temporaryConfig, JSON.stringify(runtimeConfig))

  try {
    const args = [
      '-c',
      temporaryConfig,
      '--format',
      'json',
      '--deny-warnings',
      '--max-warnings',
      '0',
      ...lintPaths,
    ]
    try {
      const result = await execFileAsync(oxlintExecutable(), args, {
        cwd: webDirectory,
        maxBuffer: 16 * 1024 * 1024,
      })
      return JSON.parse(result.stdout)
    } catch (error) {
      if (typeof error.stdout !== 'string' || error.stdout.trim() === '') {
        throw new Error(
          `Oxlint could not run: ${error.stderr || error.message}`,
        )
      }
      return JSON.parse(error.stdout)
    }
  } finally {
    await rm(temporaryDirectory, { recursive: true, force: true })
  }
}

function baselineDiagnostics(raw) {
  if (!Array.isArray(raw?.diagnostics)) {
    throw new Error(`Invalid adherence baseline at ${baselinePath}`)
  }
  return raw.diagnostics.map((diagnostic) => {
    const normalized = normalizedDiagnostic(diagnostic)
    if (diagnostic.fingerprint !== normalized.fingerprint) {
      throw new Error(
        `Invalid fingerprint for ${diagnostic.file}:${diagnostic.line} in ${baselinePath}`,
      )
    }
    return normalized
  })
}

function formatDiagnostic(diagnostic) {
  const location = `${diagnostic.file}:${diagnostic.line ?? 0}:${diagnostic.column ?? 0}`
  return `${location}: ${diagnostic.rule}: ${diagnostic.message}`
}

async function main() {
  const retiredLayerViolations = findRetiredVendorLayerViolations(
    await collectExistingRetiredPaths(),
  )
  if (retiredLayerViolations.length > 0) {
    process.stderr.write(
      `Retired v1 design-system layer detected:\n${retiredLayerViolations.join('\n')}\n`,
    )
    process.exitCode = 1
    return
  }

  const { config: runtimeConfig, unsupportedRules } =
    prepareOxlintConfig(exportedConfig)
  const sources = await collectLintSources()
  const oxlintDiagnostics = normalizeOxlintDiagnostics(
    await runOxlint(runtimeConfig),
  )
  const literalDiagnostics = findAdherenceLiteralViolations(
    sources,
    exportedConfig,
  )
  const importDiagnostics = findAdherenceImportViolations(sources)
  const currentDiagnostics = sortDiagnostics([
    ...oxlintDiagnostics,
    ...literalDiagnostics,
    ...importDiagnostics,
  ])
  const baseline = baselineDiagnostics(
    JSON.parse(await readFile(baselinePath, 'utf8')),
  )
  const { newDiagnostics, resolvedDiagnostics } = compareDiagnostics(
    currentDiagnostics,
    baseline,
  )

  process.stdout.write(
    `Design-system adherence: ${currentDiagnostics.length} diagnostics (${newDiagnostics.length} new, ${resolvedDiagnostics.length} resolved; ${baseline.length} baseline)\n`,
  )
  process.stdout.write(
    `Oxlint compatibility: removed ${Object.keys(unsupportedRules).join(', ') || 'none'} from the temporary runtime config; selector literals are checked by this script.\n`,
  )
  if (newDiagnostics.length > 0) {
    process.stderr.write(
      `New design-system adherence diagnostics:\n${newDiagnostics
        .map(formatDiagnostic)
        .join('\n')}\n`,
    )
    process.exitCode = 1
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    await main()
  } catch (error) {
    process.stderr.write(
      `Design-system adherence failed to run: ${error instanceof Error ? error.message : String(error)}\n`,
    )
    process.exitCode = 1
  }
}
