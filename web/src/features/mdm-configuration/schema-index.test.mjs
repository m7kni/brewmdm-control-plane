import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const { types } = JSON.parse(
  await readFile(
    new URL(
      '../../../../internal/mdm/schema/builder_catalogue_generated.json',
      import.meta.url,
    ),
    'utf8',
  ),
)
const { GeneratedForm, fieldDomId, initialPayload } =
  await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
const facts = await server.ssrLoadModule(
  '/src/features/mdm-configuration/schema-facts.ts',
)
const { childFields } = await server.ssrLoadModule(
  '/src/features/mdm-declarations/BuilderFields.tsx',
)

const schema = (payloadType) => {
  const found = types.find((type) => type.payloadType === payloadType)
  assert.ok(found, payloadType)
  return found
}

const render = (type, payload, serverErrors = {}) =>
  renderToStaticMarkup(
    createElement(GeneratedForm, {
      type,
      payload,
      onChange: () => {},
      serverErrors,
    }),
  )

test('one edit of the VPN profile reads the schema a few times over, not once per control', (t) => {
  const vpn = schema('com.apple.vpn.managed')
  let reads = 0
  const fields = new Proxy(vpn.fields, {
    get(target, property, receiver) {
      if (typeof property === 'string' && /^\d+$/u.test(property)) reads += 1
      return Reflect.get(target, property, receiver)
    },
  })
  const type = { ...vpn, fields }
  const edit = (payload) => {
    reads = 0
    // What the builder page computes for one change of the payload.
    facts.attentionFields(type.fields, payload)
    render(type, payload)
    return reads
  }
  const payload = initialPayload(type)
  const first = edit(payload)
  const next = edit({ ...payload, UserDefinedName: 'Office' })
  t.diagnostic(
    `${vpn.fields.length} fields: ${first} reads first, ${next} for one edit`,
  )
  assert.ok(next <= 2 * vpn.fields.length, `${next} reads for one edit`)
})

// The lookups as whole-list scans, which the index must answer identically.
const parentPath = (field) =>
  field.path === field.wireKey
    ? ''
    : field.path.slice(0, -field.wireKey.length - 1)

function scannedChildren(fields, path) {
  const from = fields.find((f) => f.path === path)?.recursesTo ?? path
  return fields.filter((f) => parentPath(f) === from)
}

test('indexed lookups match a scan of every catalogue schema', () => {
  for (const { fields, payloadType } of types) {
    for (const path of ['', 'absent', ...fields.map((f) => f.path)])
      assert.deepEqual(
        childFields(fields, path),
        scannedChildren(fields, path),
        `${payloadType} ${path}`,
      )
    for (const field of fields) {
      if (field.valueType !== 'array' || (field.range?.length ?? 0) > 0)
        continue
      const item = fields.find(
        (f) =>
          f.arrayItem === true &&
          f.path === `${field.recursesTo ?? field.path}.${f.wireKey}`,
      )
      const expected =
        item === undefined
          ? 'array'
          : item.valueType === 'dictionary'
            ? 'array of dictionaries'
            : `array of ${item.valueType}s`
      assert.equal(facts.valueKind(field, fields), expected, field.path)
    }
  }
})

// Every key present with a value of the wrong kind, so each one that can need
// attention does.
function wrongPayload(fields, path, depth) {
  return Object.fromEntries(
    fields
      .filter((f) => parentPath(f) === path && !f.arrayItem)
      .map((f) => [
        f.wireKey,
        f.valueType === 'dictionary' && depth < 3
          ? wrongPayload(fields, f.path, depth + 1)
          : f.valueType === 'string'
            ? 7
            : 'wrong',
      ]),
  )
}

test('the fields needing attention exclude those under array items in every schema', () => {
  for (const { fields, payloadType } of types) {
    const payload = wrongPayload(fields, '', 0)
    for (const field of facts.attentionFields(fields, payload))
      assert.ok(
        !fields.some((f) => f.arrayItem && field.path.startsWith(`${f.path}.`)),
        `${payloadType} ${field.path}`,
      )
    const expected = fields.filter((field) => {
      if (field.arrayItem || field.wireKey === 'ANY') return false
      if (
        fields.some((f) => f.arrayItem && field.path.startsWith(`${f.path}.`))
      )
        return false
      const keys = field.path.split('.')
      let parent = payload
      for (const key of keys.slice(0, -1)) {
        parent = parent?.[key]
        if (parent === undefined) return false
      }
      const value = parent?.[keys.at(-1)]
      return (
        (field.required && (value === undefined || value === '')) ||
        facts.fieldHint(field, value) !== null
      )
    })
    assert.deepEqual(
      facts.attentionFields(fields, payload),
      expected,
      payloadType,
    )
  }
})

test('real schemas still show server errors and hints and mask secret keys', () => {
  let masked = 0
  for (const payloadType of [
    'com.apple.vpn.managed',
    'com.apple.applicationaccess',
    'com.apple.wifi.managed',
    'com.apple.configuration.network.vpn.ikev2',
    'com.apple.mail.managed',
  ]) {
    const type = schema(payloadType)
    const strings = childFields(type.fields, '').filter(
      (f) => f.valueType === 'string' && !f.range?.length,
    )
    const payload = Object.fromEntries(
      strings.map((f) => [f.wireKey, `value-of-${f.wireKey}`]),
    )
    const [first] = childFields(type.fields, '').filter(
      (f) => !f.arrayItem && f.wireKey !== 'ANY',
    )
    const markup = render(type, payload, { [first.path]: 'Refused here.' })
    assert.match(markup, /Refused here\./u, payloadType)
    for (const field of strings) {
      const input = new RegExp(
        `<input[^>]*id="${fieldDomId(field.path)}"[^>]*>`,
        'u',
      ).exec(markup)?.[0]
      if (input === undefined) continue
      const secret = facts.sensitiveKeyName(field.wireKey)
      assert.equal(input.includes('type="password"'), secret, field.path)
      if (secret) masked += 1
    }
    const wrong = render(type, wrongPayload(type.fields, '', 0))
    assert.match(wrong, /The value is not of type/u, payloadType)
  }
  assert.ok(masked > 0, 'no secret field was rendered')
})

test('draft impact sends populated nested Apple paths without content or free-form keys', async () => {
  const { draftSettingKeys } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/schema-facts.ts',
  )
  const type = types.find(
    (t) => t.payloadType === 'com.apple.configuration.softwareupdate.settings',
  )
  const input = {
    RapidSecurityResponse: { Enable: false, Unknown: 'synthetic' },
    Unrecognised: 'private',
  }
  assert.deepEqual(draftSettingKeys(type, input), [
    'RapidSecurityResponse.Enable',
  ])
  assert.deepEqual(
    draftSettingKeys(type, { RapidSecurityResponse: { EnableRollback: true } }),
    ['RapidSecurityResponse.EnableRollback'],
  )
  assert.deepEqual(
    draftSettingKeys(type, { RapidSecurityResponse: { NotApple: 'test' } }),
    [],
  )
})

test('profile draft checks nested DNS features without disclosing their values', async () => {
  const { draftSettingKeys } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/schema-facts.ts',
  )
  const dns = types.find(
    (t) => t.payloadType === 'com.apple.dnsSettings.managed',
  )
  const fields = draftSettingKeys(dns, {
    DNSSettings: {
      AllowFailover: false,
      ServerName: 'private.example.test',
      NotApple: true,
    },
    OnDemandRules: [{ Action: 'Connect' }, { Action: 'Disconnect' }],
  })
  assert.deepEqual(fields, [
    'DNSSettings',
    'DNSSettings.AllowFailover',
    'DNSSettings.ServerName',
    'OnDemandRules',
    'OnDemandRules.OnDemandRulesElement.Action',
  ])
  assert.deepEqual(draftSettingKeys(dns, { DNSSettings: {} }), ['DNSSettings'])
  assert.deepEqual(
    draftSettingKeys(dns, { DNSSettings: { DNSProtocol: 'HTTPS' } }),
    ['DNSSettings', 'DNSSettings.DNSProtocol'],
  )
})
