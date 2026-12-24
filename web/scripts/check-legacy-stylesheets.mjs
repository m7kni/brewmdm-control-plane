import { readdir, readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname, extname, join, normalize, relative } from 'node:path'

const scriptDirectory = dirname(fileURLToPath(import.meta.url))
const webDirectory = dirname(scriptDirectory)
const sourceDirectory = join(webDirectory, 'src')

// These selectors belonged to the pre-design-system stylesheet. They identify
// a component that still depends on that stylesheet's contract even though the
// stylesheet itself is no longer shipped.
const legacyClasses = new Set([
  'activation-row',
  'app-shell',
  'app-shell__brand',
  'app-shell__content',
  'app-shell__product-icon',
  'app-shell__session-menu',
  'app-shell__sidebar',
  'check-label',
  'compliance-status',
  'compliance-summary',
  'device-list',
  'device-row',
  'empty',
  'eyebrow',
  'failure',
  'form-grid',
  'invitation-form',
  'masthead',
  'non-compliant',
  'panel',
  'policy-form',
  'quiet',
  'quota-cooldown',
  'quota-limited',
  'quota-status',
  'quota-unavailable',
  'revoked',
  'secondary',
  'section-heading',
  'secret-presentation',
  'shell',
  'status',
  'table-wrap',
  'ui-icon',
])

const sourceExtensions = ['.ts', '.tsx', '.js', '.jsx']
// Route modules use literal dynamic imports. Follow them as well as the
// synchronous imports used by the entry point and route modules themselves.
const importExpression =
  /\bimport(?:\s*\(\s*|\s+(?:[^'";]*?\s+from\s+)?)['"]([^'"]+)['"]/g
const classNameExpression = /\bclassName\s*=\s*(?:\{\s*)?['"]([^'"]+)['"]/g

export function findLegacyStylesheetViolations(
  sources,
  entryPoint = 'src/main.tsx',
) {
  const reachable = reachableSourcePaths(sources, entryPoint)
  const violations = []
  for (const path of reachable) {
    const source = sources.get(path)
    if (source === undefined) continue
    for (const className of classNames(source)) {
      if (legacyClasses.has(className)) {
        violations.push(`${path}: legacy stylesheet class ${className}`)
      }
    }
  }
  return violations.sort()
}

function reachableSourcePaths(sources, entryPoint) {
  const visited = new Set()
  const pending = [entryPoint]
  while (pending.length > 0) {
    const path = pending.pop()
    if (path === undefined || visited.has(path)) continue
    const source = sources.get(path)
    if (source === undefined) continue
    visited.add(path)
    for (const specifier of imports(source)) {
      const resolved = resolveSourcePath(sources, path, specifier)
      if (resolved !== null) pending.push(resolved)
    }
  }
  return visited
}

function imports(source) {
  const specifiers = []
  importExpression.lastIndex = 0
  for (
    let match = importExpression.exec(source);
    match !== null;
    match = importExpression.exec(source)
  ) {
    specifiers.push(match[1])
  }
  return specifiers
}

function resolveSourcePath(sources, importer, specifier) {
  if (!specifier.startsWith('.')) return null
  const base = normalize(join(dirname(importer), specifier))
  const extension = extname(base)
  const candidates =
    extension === ''
      ? [
          ...sourceExtensions.map((candidate) => `${base}${candidate}`),
          ...sourceExtensions.map((candidate) =>
            join(base, `index${candidate}`),
          ),
        ]
      : [base]
  return candidates.find((candidate) => sources.has(candidate)) ?? null
}

function classNames(source) {
  const names = []
  classNameExpression.lastIndex = 0
  for (
    let match = classNameExpression.exec(source);
    match !== null;
    match = classNameExpression.exec(source)
  ) {
    names.push(...match[1].trim().split(/\s+/))
  }
  return names
}

async function collectSources(directory) {
  const entries = await readdir(directory, { withFileTypes: true })
  const sources = new Map()
  for (const entry of entries) {
    const absolutePath = join(directory, entry.name)
    if (entry.isDirectory()) {
      for (const [path, source] of await collectSources(absolutePath))
        sources.set(path, source)
      continue
    }
    if (!sourceExtensions.includes(extname(entry.name))) continue
    sources.set(
      relative(webDirectory, absolutePath),
      await readFile(absolutePath, 'utf8'),
    )
  }
  return sources
}

async function main() {
  const sources = await collectSources(sourceDirectory)
  const violations = [
    ...new Set([
      ...findLegacyStylesheetViolations(sources),
      ...findLegacyStylesheetViolations(sources, 'src/features/enrol/main.tsx'),
    ]),
  ].sort()
  if (violations.length === 0) return
  process.stderr.write(
    `Legacy stylesheet conformance failed:\n${violations.join('\n')}\n`,
  )
  process.exitCode = 1
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await main()
}
