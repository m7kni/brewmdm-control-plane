import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { CapabilityProvider, useCapabilities } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { policyActivationMode } = await server.ssrLoadModule(
  '/src/features/policy/policy-presentation.ts',
)
test.after(async () => server.close())

const sourceRoot = fileURLToPath(new URL('..', import.meta.url))

function consoleSources(dir = sourceRoot) {
  const found = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) found.push(...consoleSources(path))
    else if (
      /\.(ts|tsx)$/u.test(entry.name) &&
      !/\.(test|fixture)\./u.test(entry.name)
    )
      found.push(path)
  }
  return found
}

function Probe() {
  const { ownerAuthority } = useCapabilities()
  return String(ownerAuthority)
}

function ErasureAuthorityProbe() {
  const { ownerAuthority, deviceDataErasureAuthority } = useCapabilities()
  return `${String(ownerAuthority)}:${String(deviceDataErasureAuthority)}`
}

const provide = (props) =>
  renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      { sessionIdentity: {}, capabilities: [], ...props },
      createElement(Probe),
    ),
  )

const provideErasure = (props) =>
  renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      { sessionIdentity: {}, capabilities: [], ...props },
      createElement(ErasureAuthorityProbe),
    ),
  )

test('the capability provider carries the server ownerAuthority and refuses a session without it', () => {
  assert.equal(provide({ role: 'owner', ownerAuthority: true }), 'true')
  // The role name never stands in for the server's decision.
  assert.equal(provide({ role: 'owner', ownerAuthority: false }), 'false')
  assert.equal(provide({ role: 'custom', ownerAuthority: true }), 'true')
  for (const role of ['owner', 'admin', 'custom']) {
    assert.throws(() => provide({ role }), /ownerAuthority/u, role)
    assert.throws(
      () => provide({ role, ownerAuthority: 'yes' }),
      /ownerAuthority/u,
      role,
    )
  }
})

test('a fleet Admin assignment enables policy activation without conferring Owner status', () => {
  function PolicyProbe() {
    const {
      role,
      ownerAuthority,
      administrativeAuthority,
      hasFleetCapability,
    } = useCapabilities()
    return `${ownerAuthority}:${policyActivationMode(role, hasFleetCapability('policy.activate'), administrativeAuthority)}`
  }
  const render = (assignments) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          deviceGroupScoped: true,
          sessionIdentity: {},
          capabilities: ['policy.activate', 'policy.read'],
          assignments,
        },
        createElement(PolicyProbe),
      ),
    )
  const reader = {
    id: 'one',
    role: 'auditor',
    limited: true,
    capabilities: ['policy.read'],
  }
  const admin = {
    id: 'two',
    role: 'admin',
    limited: false,
    capabilities: ['policy.activate', 'policy.read'],
  }
  assert.equal(render([reader, admin]), 'false:editable')
  assert.equal(render([reader, { ...admin, limited: true }]), 'false:read-only')
  assert.equal(
    render([
      reader,
      {
        id: 'two',
        customRoleId: 'custom',
        limited: false,
        capabilities: admin.capabilities,
      },
    ]),
    'false:read-only',
  )
})

const ownerRoleGatePattern =
  /[!=]==?\s*['"]owner['"]|['"]owner['"]\s*[!=]==?|\bcase\s+['"]owner['"]\s*:|humanRoles\.Owner\b/u

test('the capability provider carries server deviceDataErasureAuthority without inferring from role', () => {
  assert.equal(
    provideErasure({
      role: 'owner',
      ownerAuthority: true,
      deviceDataErasureAuthority: true,
    }),
    'true:true',
  )
  assert.equal(
    provideErasure({
      role: 'admin',
      ownerAuthority: false,
      deviceDataErasureAuthority: true,
    }),
    'false:true',
  )
  assert.equal(
    provideErasure({
      role: 'admin',
      ownerAuthority: false,
      sessionIdentity: { deviceDataErasureAuthority: true },
    }),
    'false:true',
  )
  // Absent or false server authority never falls back to role or ownerAuthority.
  assert.equal(
    provideErasure({ role: 'owner', ownerAuthority: true }),
    'true:false',
  )
  assert.equal(
    provideErasure({ role: 'admin', ownerAuthority: false }),
    'false:false',
  )
  assert.equal(
    provideErasure({
      role: 'custom',
      ownerAuthority: false,
      deviceDataErasureAuthority: false,
    }),
    'false:false',
  )
  assert.throws(
    () =>
      provideErasure({
        role: 'admin',
        ownerAuthority: false,
        deviceDataErasureAuthority: 'yes',
      }),
    /deviceDataErasureAuthority/u,
  )
})

test('no console source gates an action on the Owner role name', () => {
  // The server names Owner authority; only the wire parsers and the role
  // vocabulary may mention the Owner role at all.
  const vocabulary = new Set([
    'auth-client.ts',
    join('features', 'access', 'access-api.ts'),
  ])
  const offenders = consoleSources()
    .filter((path) => !vocabulary.has(relative(sourceRoot, path)))
    .filter((path) => ownerRoleGatePattern.test(readFileSync(path, 'utf8')))
    .map((path) => relative(sourceRoot, path))
  assert.deepEqual(offenders, [])
})

test('the Owner role-name scan catches reversed comparisons and switch cases', () => {
  for (const sample of [
    "role === 'owner'",
    'role !== "owner"',
    "'owner' === role",
    '"owner" === role',
    "'owner' !== role",
    '"owner" !== session.role',
    "case 'owner':",
    'case "owner":',
    'humanRoles.Owner',
  ]) {
    assert.equal(ownerRoleGatePattern.test(sample), true, sample)
  }
  for (const allowed of [
    'if (ownerAuthority) return true',
    '<NativeSelectOption value="owner">Owner</NativeSelectOption>',
    "type InvitationRole = 'owner' | 'admin'",
  ]) {
    assert.equal(ownerRoleGatePattern.test(allowed), false, allowed)
  }
})

test('policy activation follows ownerAuthority for any role that can edit', () => {
  assert.equal(policyActivationMode('admin', true, true), 'editable')
  assert.equal(
    policyActivationMode('owner', true, false),
    'owner-approval-required',
  )
  assert.equal(policyActivationMode('operator', true, true), 'editable')
  assert.equal(policyActivationMode('custom', true, true), 'editable')
  assert.equal(policyActivationMode('auditor', true, true), 'editable')
  assert.equal(policyActivationMode('custom', false, false), 'read-only')
})
