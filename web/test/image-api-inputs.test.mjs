import assert from 'node:assert/strict'
import { globSync, readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import test from 'node:test'

const root = join(import.meta.dirname, '../..')

function consoleAPIInputs() {
  const inputs = new Set()
  for (const file of globSync('web/src/**/*.{ts,tsx,js,jsx,mjs,mts}', {
    cwd: root,
    exclude: ['**/*.test.*'],
  })) {
    const source = readFileSync(join(root, file), 'utf8')
    // Both Vite and TypeScript use relative imports for the shared API JSON.
    // Resolve from the importing file, not from the web or repository root.
    const imports =
      /(?:^\s*(?:(?:import|export)\s+[\w$\s*{},]+?\s+from\s*|import\s*)|\bimport\s*\(\s*)(['"])(\.{1,2}\/[^'"\r\n]+\.json)\1/gm
    for (const [, , specifier] of source.matchAll(imports)) {
      const input = posix.join(
        posix.dirname(file.split('\\').join('/')),
        specifier,
      )
      if (/^api\/[^/]+\.json$/.test(input)) inputs.add(input)
    }
  }
  return [...inputs].sort()
}

function webBuildCopies(dockerfile) {
  const copies = []
  let inWebBuild = false
  let workdir = '/'
  const lines = dockerfile
    .split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith('#'))
    .join('\n')
    .replace(/\\\n/g, '')
    .split('\n')
  for (const line of lines) {
    const [, instruction, args] = line.trim().match(/^(\w+)\s+(.+)$/) ?? []
    switch (instruction?.toUpperCase()) {
      case 'FROM':
        inWebBuild = /\s+AS\s+web-build$/i.test(args)
        workdir = '/'
        break
      case 'WORKDIR':
        if (inWebBuild) workdir = posix.resolve(workdir, args)
        break
      case 'RUN':
        if (inWebBuild && /^pnpm\s+run\s+build:image(?:\s|$)/.test(args)) {
          return { copies, workdir }
        }
        break
      case 'COPY': {
        if (!inWebBuild) break
        const options = args.match(/^(?:--\S+\s+)*/)[0]
        // These options change the source context or the copied paths.
        if (/(?:^|\s)--(?:from|exclude|parents)[=\s]/.test(options)) break
        const operands = args.slice(options.length)
        const paths = operands.startsWith('[')
          ? JSON.parse(operands)
          : operands.split(/\s+/)
        const target = paths.pop()
        const destination = posix.resolve(workdir, target)
        for (const source of paths) {
          copies.push({
            source: posix.resolve('/', source).slice(1),
            destination,
            intoDirectory: target.endsWith('/') || destination === workdir,
          })
        }
        break
      }
    }
  }
  assert.fail('Dockerfile has no pnpm run build:image in the web-build stage')
}

function copiesInput({ source, destination, intoDirectory }, input, expected) {
  // Context directories copy their contents; a file copied to a directory keeps
  // its basename.
  if (source === input) {
    return (
      (intoDirectory
        ? posix.join(destination, posix.basename(input))
        : destination) === expected
    )
  }
  const child = posix.relative(source || '.', input)
  return (
    !child.startsWith('../') &&
    child !== '..' &&
    posix.join(destination, child) === expected
  )
}

test('web-build copies every console API JSON import before the image build', () => {
  const inputs = consoleAPIInputs()
  assert.ok(inputs.length > 0, 'no console API JSON imports found')
  const { copies, workdir } = webBuildCopies(
    readFileSync(join(root, 'Dockerfile'), 'utf8'),
  )
  // The shared API files are siblings of the web tree, not inside it.
  const missing = inputs.flatMap((input) => {
    const expected = posix.resolve(workdir, '..', input)
    return copies.some((copy) => copiesInput(copy, input, expected))
      ? []
      : [`${input} -> ${expected}`]
  })
  assert.deepEqual(
    missing,
    [],
    `Dockerfile web-build missing COPY inputs: ${missing.join(', ')}`,
  )
})
