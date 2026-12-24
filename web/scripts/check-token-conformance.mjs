import { access, readdir, readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname, join, relative, sep } from 'node:path'

const scriptDirectory = dirname(fileURLToPath(import.meta.url))
const webDirectory = dirname(scriptDirectory)
const sourceDirectory = join(webDirectory, 'src')

const retiredVendorPaths = [
  'src/design-system',
  'src/design-system.integrity.json',
  'src/styles/tokens.css',
]

// These are CSS custom properties from the retired v1 palette and the retired
// compatibility token layer, not Tailwind utility names or @m7kni/tokens names.
// --color-accent-hover and --color-bg-raised are published by Orbit.
const retiredTokens = new Set(
  `--brand-green --brand-green-dark --brand-green-light --brand-ink
   --color-canvas --color-canvas-deep --color-surface --color-surface-raised
   --color-ink --color-ink-light --color-ink-faint --color-muted
   --color-accent --color-accent-light --color-accent-subtle
   --color-accent-product --color-accent-product-light --color-accent-dedupe --color-accent-dedupe-light
   --color-ember --color-ember-light --color-success --color-success-light --color-warn --color-warn-light
   --color-soft --color-border --color-border-hover
   --color-sidebar --color-sidebar-top --color-sidebar-hover --color-sidebar-active --color-sidebar-border
   --color-chart-1 --color-chart-2 --color-chart-3 --color-chart-4 --color-chart-5 --color-chart-6
   --bg-page --bg-page-deep --surface-card --surface-inset
   --text-heading --text-body --text-secondary --text-muted --text-link --text-link-hover --text-on-accent
   --border-default --border-strong --focus-ring
   --bg-window --bg-content --bg-raised --separator
   --label --label-primary --label-secondary --label-tertiary --label-disabled --color-text-muted
   --control-accent --control-accent-hover --control-accent-label
   --status-success --status-warning --status-danger --status-info
   --status-success-bg --status-warning-bg --status-danger-bg --status-info-bg
   --overlay --border-hairline --border-width --focus-width
   --radius-panel --radius-sheet --radius-card --radius-pill --radius-control-lg
   --radius-sm --radius-md --radius-lg --radius-xl --radius-2xl
   --shadow-sm --shadow-md --shadow-lg --shadow-panel --shadow-glow
   --space-0 --space-0-5 --space-1-5 --space-2-5 --space-7 --space-9 --space-10
   --sidebar-width --sidebar-width-wide --topbar-height --mobile-bar-height
   --content-max --content-max-width --panel-padding --panel-inset-padding --stack-gap
   --control-min-height --control-inline-padding --table-cell-padding-block
   --table-min-width --dialog-max-width --skeleton-line-height
   --duration-control --duration-toast --m7-root-basis
   --font-sans --font-mono
   --text-xs --text-sm --text-base --text-lg --text-xl --text-2xl --text-3xl --text-4xl --text-5xl
   --text-caption --text-body-size --text-subhead --text-title --text-title-2 --text-large-title
   --leading-xs --leading-sm --leading-base --leading-lg --leading-xl --leading-2xl --leading-3xl --leading-4xl --leading-5xl
   --line-caption --line-body --line-subhead --line-title --line-large-title
   --tracking-tight --tracking-normal --tracking-wide --tracking-wider
   --type-display --type-h1 --type-h2 --type-body --type-label --type-caption --type-eyebrow --type-code
   --ui-icon-size --ui-icon-source`.split(/\s+/),
)

const patterns = [
  {
    cssOnly: true,
    expression: /['"]?(?:Hanken Grotesk|JetBrains Mono)['"]?/gi,
    description: (match) => 'retired font family ' + match,
  },
  {
    cssOnly: true,
    expression:
      /@import\s*(?:url\(\s*)?['"]?(@fontsource(?:-variable)?\/(?:geist|hanken-grotesk|jetbrains-mono)[^'"\s);]*)/gi,
    description: (_, target) => 'retired font import ' + target,
  },
  {
    cssOnly: true,
    expression:
      /@import\s*(?:url\(\s*)?['"]?[^'"\s);]*\b(design-system\/[^'"\s);]+|styles\/tokens\.css)(?=['"\s);]|$)/gi,
    description: (_, stylesheet) =>
      `retired design-system stylesheet ${stylesheet}`,
  },
  {
    importOnly: true,
    expression:
      /\bimport(?:\s*\(\s*|\s+(?:[^'";]*?\s+from\s+)?)['"]([^'"]*(?:\bdesign-system(?:\/[^'"]*)?|styles\/tokens\.css|\blucide-react\b|@fontsource(?:-variable)?\/(?:geist|hanken-grotesk|jetbrains-mono)[^'"]*))['"]/g,
    description: (_, target) => `retired v1 import ${target}`,
  },
  {
    cssOnly: true,
    expression: /(?<![\w-])--[\w-]+/g,
    description: (match) => `retired token ${match}`,
    allowed: (match) => !retiredTokens.has(match),
  },
  {
    cssOnly: true,
    expression:
      /(?<![\w-])--weight-(?:normal|regular|medium|semibold|bold)(?![\w-])/g,
    description: (match) => `retired font weight token ${match}`,
  },
  {
    cssOnly: true,
    expression: /['"]?Geist(?:\s+Sans)?['"]?/gi,
    description: (match) => `retired v1 font family ${match}`,
  },
  {
    rawLiteral: true,
    expression: /#[0-9a-fA-F]{3,8}\b/g,
    description: (match) => `raw color literal ${match}`,
  },
  {
    rawLiteral: true,
    expression: /\b(?:rgba?|hsla?)\s*\(/gi,
    description: (match) => `raw color function ${match}`,
  },
  {
    rawLiteral: true,
    expression: /\b(?:\d+|\d*\.\d+)px\b/g,
    description: (match) => `raw dimension ${match}`,
  },
  {
    rawLiteral: true,
    expression: /\bfont-family\s*:[^;}\n]+/gi,
    description: (match) => `raw font family ${match}`,
    allowed: (match, source, index) => {
      if (/:\s*(?:var\(|inherit\b)/i.test(match)) return true
      const precedingRules = source
        .slice(0, index)
        .replace(/\/\*[\s\S]*?\*\//g, '')
      return (
        precedingRules.lastIndexOf('@font-face') >
        precedingRules.lastIndexOf('}')
      )
    },
  },
  {
    rawLiteral: true,
    expression: /\bfont\s*:[^;}\n]+/gi,
    description: (match) => `raw font shorthand ${match}`,
    allowed: (match) => /:\s*(?:var\(|inherit\b)/i.test(match),
  },
]

export function findRetiredVendorLayerViolations(existingPaths) {
  const violations = []
  for (const path of existingPaths) {
    if (path === 'src/design-system' || path.startsWith('src/design-system/')) {
      violations.push(
        `${path}: retired v1 design-system vendor layer must not exist`,
      )
    } else if (path === 'src/design-system.integrity.json') {
      violations.push(`${path}: retired v1 vendor integrity pin must not exist`)
    } else if (path === 'src/styles/tokens.css') {
      violations.push(
        `${path}: retired v1 compatibility token stylesheet must not exist`,
      )
    }
  }
  return violations.sort()
}

export function findTokenViolations(sources) {
  const violations = []
  for (const [path, source] of sources) {
    const isCss = path.endsWith('.css')
    const isMarkupScript = /\.[jt]sx$/.test(path)
    const isScript = /\.[jt]sx?$/.test(path)
    for (const {
      expression,
      description,
      allowed,
      cssOnly,
      importOnly,
      rawLiteral,
    } of patterns) {
      if (cssOnly && !isCss) continue
      if (importOnly && !isScript) continue
      if (rawLiteral && !isCss && !isMarkupScript) continue
      expression.lastIndex = 0
      for (
        let match = expression.exec(source);
        match !== null;
        match = expression.exec(source)
      ) {
        if (allowed?.(match[0], source, match.index)) continue
        const line = source.slice(0, match.index).split('\n').length
        violations.push(`${path}:${line}: ${description(match[0], match[1])}`)
      }
    }
  }
  return violations.sort()
}

export async function collectExistingRetiredPaths(root = webDirectory) {
  const found = []
  for (const relativePath of retiredVendorPaths) {
    try {
      await access(join(root, relativePath))
      found.push(relativePath)
    } catch {
      // Expected once retired.
    }
  }
  return found
}

export async function collectSources(
  directory = sourceDirectory,
  rootDirectory = webDirectory,
) {
  const entries = await readdir(directory, { withFileTypes: true })
  const sources = new Map()
  for (const entry of entries) {
    const absolutePath = join(directory, entry.name)
    if (entry.isDirectory()) {
      for (const [path, source] of await collectSources(
        absolutePath,
        rootDirectory,
      )) {
        sources.set(path, source)
      }
      continue
    }
    const path = relative(rootDirectory, absolutePath).split(sep).join('/')
    if (!entry.name.endsWith('.css') && !/\.[jt]sx?$/.test(entry.name)) continue
    sources.set(path, await readFile(absolutePath, 'utf8'))
  }
  return sources
}

async function main() {
  const violations = [
    ...findRetiredVendorLayerViolations(await collectExistingRetiredPaths()),
    ...findTokenViolations(await collectSources()),
  ].sort()
  if (violations.length === 0) return
  process.stderr.write(`Token conformance failed:\n${violations.join('\n')}\n`)
  process.exitCode = 1
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await main()
}
