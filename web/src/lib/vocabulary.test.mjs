import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseSync } from 'vite'

const sourceRoot = fileURLToPath(new URL('../', import.meta.url))
const proseProps = new Set([
  'actionLabel',
  'aria-description',
  'aria-label',
  'blastRadius',
  'caption',
  'confirmLabel',
  'consequences',
  'description',
  'detail',
  'empty',
  'emptyMessage',
  'header',
  'heading',
  'label',
  'message',
  'missing',
  'placeholder',
  'title',
  'unchanged',
])

// Only exact visible text in a named file qualifies, and only when the text
// needs the technical meaning of endpoint rather than meaning a managed device.
const technicalProseExceptions = new Map([
  [
    'features/fleet/diagnostics-levels-panel.tsx',
    // The denial names the capability verbatim so an operator can identify it.
    [
      'Reading diagnostics levels requires the endpoint.update.read capability.',
    ],
  ],
])
const retiredWord = /\bendpoints?\b/iu
const messageSetters = new Set(['setMessage', 'setFailure', 'setSaveFailure'])
const proseSubjectComponents = new Set([
  'DataEmptyState',
  'DataErrorState',
  'QueryBoundary',
])

function propertyName(node) {
  if (node.type === 'Property' && !node.computed)
    return node.key.name ?? node.key.value
}

function visitChildren(node, visitor) {
  for (const child of Object.values(node)) {
    if (Array.isArray(child)) child.forEach(visitor)
    else visitor(child)
  }
}

function* sourceFiles(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) yield* sourceFiles(path)
    else if (
      /\.[cm]?[jt]sx?$/u.test(entry.name) &&
      !/\.(test|spec|d)\.[^.]+$/u.test(entry.name)
    )
      yield path
  }
}

function findDeviceWordViolations(path, source) {
  const { program, errors } = parseSync(path, source)
  assert.deepEqual(errors, [], `Could not parse ${path}`)
  const exceptions = technicalProseExceptions.get(path) ?? []
  const violations = []

  function check(node, value) {
    const text = value.replace(/\s+/gu, ' ').trim()
    if (!retiredWord.test(text) || exceptions.includes(text)) return
    const line = source.slice(0, node.start).split('\n').length
    violations.push(`${path}:${line}: ${text}`)
  }

  // Only follow parts of an expression that may become text themselves, not
  // conditions, call arguments, lookup keys or other machine values.
  function checkExpression(node) {
    if (!node) return
    switch (node.type) {
      case 'Literal':
        if (typeof node.value === 'string') check(node, node.value)
        break
      case 'JSXExpressionContainer':
      case 'TSAsExpression':
      case 'TSSatisfiesExpression':
        checkExpression(node.expression)
        break
      case 'TemplateLiteral':
        for (const part of node.quasis)
          check(part, part.value.cooked ?? part.value.raw)
        for (const expression of node.expressions) checkExpression(expression)
        break
      case 'ConditionalExpression':
        checkExpression(node.consequent)
        checkExpression(node.alternate)
        break
      case 'LogicalExpression':
        if (node.operator !== '&&') checkExpression(node.left)
        checkExpression(node.right)
        break
      case 'BinaryExpression':
        if (node.operator === '+') {
          checkExpression(node.left)
          checkExpression(node.right)
        }
        break
      case 'ArrayExpression':
        for (const item of node.elements) checkExpression(item)
        break
    }
  }

  function checkReturns(node) {
    if (!node || typeof node.type !== 'string') return
    if (node.type === 'ReturnStatement') checkExpression(node.argument)
    else if (!node.type.includes('Function')) visitChildren(node, checkReturns)
  }

  function checkPresentationProps({ name, attributes }) {
    for (const attr of attributes) {
      if (attr.type !== 'JSXAttribute') continue
      if (proseProps.has(attr.name.name)) checkExpression(attr.value)
      // Some components use subject as prose, unlike NotFoundPage's discriminator.
      if (attr.name.name === 'subject' && proseSubjectComponents.has(name.name))
        checkExpression(attr.value)
      if (
        name.name === 'ConfirmWithBlastRadius' &&
        attr.name.name === 'object'
      ) {
        const object = attr.value?.expression
        if (object?.type === 'ObjectExpression') {
          const kind = object.properties.find(
            (prop) => propertyName(prop) === 'kind',
          )
          checkExpression(kind?.value)
        }
      }
    }
  }

  function checkTableColumn({ properties }) {
    const byName = (name) =>
      properties.find((prop) => propertyName(prop) === name)
    if (!byName('key') || !byName('header')) return
    const render = byName('render')?.value
    if (
      render?.type === 'ArrowFunctionExpression' ||
      render?.type === 'FunctionExpression'
    ) {
      if (render.body.type === 'BlockStatement') checkReturns(render.body)
      else checkExpression(render.body)
    }
  }

  function visit(node) {
    if (!node || typeof node.type !== 'string') return
    if (node.type === 'JSXText') check(node, node.value)
    if (node.type === 'JSXElement' || node.type === 'JSXFragment') {
      for (const child of node.children) {
        if (child.type === 'JSXExpressionContainer') checkExpression(child)
      }
    }
    if (node.type === 'CallExpression' && messageSetters.has(node.callee.name))
      checkExpression(node.arguments[0])
    if (
      node.type === 'JSXOpeningElement' ||
      node.type === 'JSXSelfClosingElement'
    )
      checkPresentationProps(node)
    if (node.type === 'ObjectExpression') checkTableColumn(node)
    if (proseProps.has(propertyName(node))) checkExpression(node.value)
    if (
      node.type === 'FunctionDeclaration' &&
      node.id?.name === 'operationErrorMessage'
    )
      checkReturns(node.body)
    visitChildren(node, visit)
  }

  visit(program)
  return violations
}

test('visible console prose says device, not endpoint', () => {
  const violations = [...sourceFiles(sourceRoot)]
    .sort()
    .flatMap((file) =>
      findDeviceWordViolations(
        relative(sourceRoot, file),
        readFileSync(file, 'utf8'),
      ),
    )
  if (violations.length > 0) assert.fail(violations.join('\n'))
})

// Restore one old word in each real presentation path, without editing source.
for (const { sink, path, current, regressed, text } of [
  {
    sink: 'device access error subject',
    path: 'features/fleet/DeviceDetailPage.tsx',
    current: 'subject="device access"',
    regressed: 'subject="endpoint access"',
    text: 'endpoint access',
  },
  {
    sink: 'retirement confirmation object kind',
    path: 'features/fleet/device-retirement-control.tsx',
    current: "? 'Device' : 'Device set'",
    regressed: "? 'Endpoint' : 'Device set'",
    text: 'Endpoint',
  },
  {
    sink: 'invalid operation message',
    path: 'features/operations/operation-presentation.ts',
    current:
      'The operation request was invalid. Review the selected package and devices.',
    regressed:
      'The operation request was invalid. Review the selected package and endpoints.',
    text: 'The operation request was invalid. Review the selected package and endpoints.',
  },
  {
    sink: 'vetted command validation message',
    path: 'features/vetted-commands/VettedCommandsPage.tsx',
    current: 'A check name and at least one device ID are required.',
    regressed: 'A check name and at least one endpoint ID are required.',
    text: 'A check name and at least one endpoint ID are required.',
  },
  {
    sink: 'Secrets target-count cell',
    path: 'features/endpoint-secrets/EndpointSecretsPage.tsx',
    current: "secretTargetsText(item.targets, ' · ')",
    regressed:
      '`${item.targets.endpointIds.length} endpoints · ${item.targets.groupIds.length} groups`',
    text: 'endpoints ·',
  },
]) {
  test(`the vocabulary guard catches a regression in the ${sink}`, () => {
    const source = readFileSync(join(sourceRoot, path), 'utf8')
    assert.equal(source.split(current).length, 2, 'one source anchor expected')
    const violations = findDeviceWordViolations(
      path,
      source.replace(current, regressed),
    )
    assert.equal(violations.length, 1, violations.join('\n'))
    assert.ok(violations[0].endsWith(`: ${text}`), violations[0])
  })
}
