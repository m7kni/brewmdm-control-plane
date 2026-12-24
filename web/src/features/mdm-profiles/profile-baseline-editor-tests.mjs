import assert from 'node:assert/strict'
import test from 'node:test'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'

const enrolmentId = '11111111-1111-4111-8111-111111111111'
const targetId = '22222222-2222-4222-8222-222222222222'
const identity = {
  identifier: 'com.example.baseline',
  displayName: 'Baseline & <policy> — safe',
  profileUuid: '33333333-3333-4333-8333-333333333333',
  payloadUuid: '44444444-4444-4444-8444-444444444444',
}
const fixtures = {
  firewall: {
    EnableFirewall: true,
    BlockAllIncoming: false,
    Applications: [{ BundleID: 'com.example.app', Allowed: false }],
  },
  gatekeeper: { EnableAssessment: true, AllowIdentifiedDevelopers: false },
  managed_login_items: {
    Rules: [
      {
        RuleType: 'BundleIdentifier',
        RuleValue: 'com.example.app',
        Comment: 'Example & <managed>',
      },
    ],
  },
  notifications: {
    NotificationSettings: [
      {
        BundleIdentifier: 'com.example.app',
        NotificationsEnabled: true,
        AlertType: 2,
      },
    ],
  },
}
function transport(fetch) {
  const previous = {
    fetch: globalThis.fetch,
    document: globalThis.document,
    window: globalThis.window,
  }
  globalThis.document = { cookie: '__Host-brewmdm-csrf=profile-fixture-csrf' }
  globalThis.window = { location: { origin: 'https://console.example' } }
  globalThis.fetch = fetch
  return () => Object.assign(globalThis, previous)
}
function delivery(
  profileIdentity = identity,
  payloadType = 'com.apple.security.firewall',
) {
  return {
    id: enrolmentId,
    profileId: targetId,
    profileIdentifier: profileIdentity.identifier,
    profileUuid: profileIdentity.profileUuid,
    displayName: profileIdentity.displayName,
    payloadTypes: [payloadType],
    commandUuid: enrolmentId,
    source: 'raw_upload',
    requestedAt: '2026-10-07T10:00:00Z',
  }
}
export function registerProfileBaselineTests(
  [form, { ProfileBaselineEditor }],
  { BaselineFields },
  api,
  MDMProfilesPage,
  CapabilityProvider,
) {
  test('profile baseline validation enforces canonical required fields, nested types, numeric and string enums', () => {
    for (const [kind, payload] of Object.entries(fixtures))
      assert.deepEqual(form.profileBaselineErrors(kind, payload), [])
    for (const [kind, payload] of [
      ['firewall', {}],
      ['firewall', { EnableFirewall: 'true' }],
      ['firewall', { EnableFirewall: true, Unexpected: true }],
      [
        'firewall',
        {
          EnableFirewall: true,
          Applications: [{ BundleID: 'com.example.app' }],
        },
      ],
      ['managed_login_items', { Rules: [] }],
      [
        'managed_login_items',
        { Rules: [{ RuleType: 'Unknown', RuleValue: 'com.example.app' }] },
      ],
      [
        'managed_login_items',
        { Rules: [{ RuleType: 'Label', RuleValue: '' }] },
      ],
      [
        'managed_login_items',
        {
          Rules: [
            { Rule: { RuleType: 'Label', RuleValue: 'com.example.app' } },
          ],
        },
      ],
      [
        'notifications',
        {
          NotificationSettings: [
            { BundleIdentifier: 'com.example.app', AlertType: 3 },
          ],
        },
      ],
      [
        'notifications',
        {
          NotificationSettings: [
            { BundleIdentifier: 'com.example.app', AlertType: '2' },
          ],
        },
      ],
      [
        'notifications',
        {
          NotificationSettings: [
            { BundleIdentifier: 'com.example.app', ShowInCarPlay: true },
          ],
        },
      ],
      ['gatekeeper', []],
      ['gatekeeper', { PayloadType: 'com.apple.mdm' }],
    ])
      assert.ok(
        form.profileBaselineErrors(kind, payload).length,
        `${kind} ${JSON.stringify(payload)}`,
      )
    assert.ok(
      form.profileBaselineDescriptors.notifications.fields.some(
        (field) => field.wireKey === 'ShowInCarPlay',
      ),
    )
    assert.ok(
      !form
        .profileBaselineDescriptor('notifications')
        .fields.some((field) => field.wireKey === 'ShowInCarPlay'),
    )
  })
  test('numeric notification selector emits a number and schema-invalid values cannot serialize', () => {
    let value
    const fields = BaselineFields({
      descriptor: form.profileBaselineDescriptor('notifications'),
      path: 'NotificationSettings.NotificationSettingsItem',
      prefix: 'notification',
      payload: {},
      disabled: false,
      onChange: (next) => {
        value = next
      },
    })
    const field = fields.find(
      (node) => node.props.field.wireKey === 'AlertType',
    )
    field
      .type(field.props)
      .props.children.props.onChange({ target: { value: '2' } })
    assert.deepEqual(value, { AlertType: 2 })
    assert.throws(
      () =>
        form.profileBaselineBytes(
          'notifications',
          {
            NotificationSettings: [
              { BundleIdentifier: 'com.example.app', AlertType: 3 },
            ],
          },
          identity,
        ),
      /validation failed/,
    )
    for (const text of ['bad\u0000text', 'bad\ud800text', 'bad\ufffftext'])
      assert.throws(
        () =>
          form.profileBaselineBytes(
            'gatekeeper',
            {},
            { ...identity, displayName: text },
          ),
        /XML characters/,
      )
  })
  for (const [kind, payload] of Object.entries(fixtures)) {
    test(`profile baseline ${kind} renders generated controls and existing upload wire contract`, async () => {
      const markup = renderToStaticMarkup(
        createElement(BaselineFields, {
          descriptor: form.profileBaselineDescriptor(kind),
          prefix: kind,
          payload,
          disabled: false,
          onChange: () => {},
        }),
      )
      assert.doesNotMatch(markup, /JSON payload|cannot be edited/)
      if (kind === 'managed_login_items') {
        assert.match(markup, /Rule type \(required\)/)
        assert.match(markup, /Rule value \(required\)/)
      }
      if (kind === 'notifications') {
        assert.match(markup, /value="2" selected=""/)
        assert.doesNotMatch(markup, /Show in CarPlay/)
      }
      const restore = transport(async (url, init) => {
        assert.equal(url, '/api/v1/mdm/profiles')
        assert.equal(init.method, 'POST')
        assert.equal(init.credentials, 'same-origin')
        assert.equal(init.redirect, 'error')
        assert.equal(init.headers['Content-Type'], 'application/json')
        assert.equal(init.headers['X-CSRF-Token'], 'profile-fixture-csrf')
        assert.equal(
          init.headers['Idempotency-Key'],
          'profile-baseline-save-key',
        )
        assert.equal(init.headers.Origin, 'https://console.example')
        assert.equal(init.headers['Sec-Fetch-Site'], 'same-origin')
        assert.equal(init.headers['Sec-Fetch-Mode'], 'cors')
        const body = JSON.parse(init.body)
        assert.deepEqual(Object.keys(body).sort(), ['enrolmentId', 'profile'])
        assert.equal(body.enrolmentId, enrolmentId)
        const bytes = Buffer.from(body.profile, 'base64')
        assert.deepEqual(
          bytes,
          Buffer.from(form.profileBaselineBytes(kind, payload, identity)),
        )
        const xml = bytes.toString('utf8')
        assert.match(xml, /Baseline &amp; &lt;policy&gt; — safe/)
        assert.ok(
          xml.includes(
            `<string>${form.profileBaselineDescriptors[kind].payloadType}</string>`,
          ),
        )
        assert.match(xml, /<key>PayloadScope<\/key><string>System<\/string>/)
        assert.doesNotMatch(xml, /<key>Rule<\/key>/)
        if (kind === 'notifications')
          assert.match(xml, /<key>AlertType<\/key><integer>2<\/integer>/)
        return Response.json(
          delivery(identity, form.profileBaselineDescriptors[kind].payloadType),
          { status: 202 },
        )
      })
      try {
        await api.saveProfileBaseline(
          { kind, payload, identity, enrolmentId },
          'profile-baseline-save-key',
        )
      } finally {
        restore()
      }
    })
  }
  test('profile baseline response must correlate the authored identity and reject unexpected receipts', async () => {
    const input = {
      kind: 'firewall',
      payload: fixtures.firewall,
      identity,
      enrolmentId,
    }
    for (const changes of [
      { profileIdentifier: 'com.example.other' },
      { profileUuid: targetId },
      { displayName: 'Other' },
      { source: 'editor_sysext' },
      { payloadTypes: ['com.apple.servicemanagement'] },
      { payloadTypes: ['com.apple.security.firewall', 'com.apple.mdm'] },
      { extra: true },
    ]) {
      const restore = transport(async () =>
        Response.json({ ...delivery(), ...changes }, { status: 202 }),
      )
      try {
        await assert.rejects(
          () => api.saveProfileBaseline(input, 'profile-response-test-key'),
          (error) => error.cause?.kind === 'invalid-response',
        )
      } finally {
        restore()
      }
    }
    for (const status of [200, 409, 403]) {
      const restore = transport(async () =>
        Response.json(delivery(), { status }),
      )
      try {
        await assert.rejects(() =>
          api.saveProfileBaseline(input, 'profile-response-test-key'),
        )
      } finally {
        restore()
      }
    }
  })
  test('profile baseline entries preserve the existing system-extension editor and creator capability boundary', () => {
    for (const [role, ownerAuthority] of [
      ['owner', true],
      ['admin', false],
      ['operator', false],
      ['viewer', false],
    ]) {
      const markup = renderToStaticMarkup(
        createElement(
          CapabilityProvider,
          {
            role,
            ownerAuthority,
            capabilities:
              role === 'viewer'
                ? ['operations.read']
                : ['operations.read', 'operations.create'],
          },
          createElement(MDMProfilesPage),
        ),
      )
      for (const title of Object.values(form.profileBaselineTitles))
        assert.equal(
          markup.includes(`New ${title.toLowerCase()} profile`),
          role !== 'viewer',
        )
      assert.equal(
        markup.includes('New system extensions policy'),
        role !== 'viewer',
      )
      if (role !== 'viewer') {
        assert.match(markup, /deprecated from macOS 27.0/)
        assert.doesNotMatch(markup, /role="status"/)
      }
    }
  })
  test(
    'profile editor reserves the XML text hint for serialization errors before transport',
    { timeout: 5000 },
    async () => {
      const busy = [],
        errors = []
      const page = editorBoundary(ProfileBaselineEditor, {
        kind: 'gatekeeper',
        enrolmentId,
        disabled: false,
        onBusyChange: (value) => busy.push(value),
        onError: (value) => errors.push(value),
        onSaved: async () => {},
      })
      page
        .field('gatekeeper-profile-identifier')
        .onChange({ target: { value: identity.identifier } })
      page
        .field('gatekeeper-display-name')
        .onChange({ target: { value: 'Invalid\u0000name' } })
      let requests = 0
      const restore = transport(async () => {
        requests++
        throw new Error('unexpected transport')
      })
      try {
        page.control('Save and assign gatekeeper profile').onClick()
        for (let attempt = 0; attempt < 20 && busy.at(-1) !== false; attempt++)
          await new Promise((resolve) => setTimeout(resolve, 5))
        assert.equal(busy.at(-1), false)
        assert.equal(requests, 0)
        assert.ok(
          errors.some((error) => error.includes('unsupported XML characters')),
        )
      } finally {
        restore()
      }
    },
  )
  test(
    'profile editor retries identical bytes/key, retains identity on revision, and assigns last saved bytes',
    { timeout: 5000 },
    async () => {
      const busy = [],
        errors = [],
        requests = []
      const page = editorBoundary(ProfileBaselineEditor, {
        kind: 'firewall',
        enrolmentId,
        disabled: false,
        onBusyChange: (value) => busy.push(value),
        onError: (value) => errors.push(value),
        onSaved: async () => {},
      })
      page
        .field('firewall-profile-identifier')
        .onChange({ target: { value: identity.identifier } })
      page.fields().onChange(fixtures.firewall)
      const restore = transport(async (url, init) => {
        requests.push({ url, init })
        if (requests.length === 1) throw new Error('lost receipt after commit')
        const xml = Buffer.from(
          JSON.parse(init.body).profile,
          'base64',
        ).toString('utf8')
        const profileUuid = xml.match(
          /<key>PayloadUUID<\/key><string>([^<]+)<\/string>/u,
        )[1]
        return Response.json(
          delivery({ ...identity, displayName: 'Firewall', profileUuid }),
          { status: 202 },
        )
      })
      const settle = async () => {
        for (let attempt = 0; attempt < 20 && busy.at(-1) !== false; attempt++)
          await new Promise((resolve) => setTimeout(resolve, 5))
        assert.equal(busy.at(-1), false)
      }
      try {
        page.control('Save and assign firewall profile').onClick()
        page.control('Save and assign firewall profile').onClick()
        await settle()
        assert.equal(requests.length, 1)
        assert.ok(errors.some((error) => error.includes('server connection')))
        assert.ok(!errors.some((error) => error.includes('XML characters')))
        page.control('Save and assign firewall profile').onClick()
        await settle()
        assert.equal(requests.length, 2)
        assert.equal(requests[0].init.body, requests[1].init.body)
        assert.equal(
          requests[0].init.headers['Idempotency-Key'],
          requests[1].init.headers['Idempotency-Key'],
        )
        assert.equal(
          page.control('Save and assign firewall profile').disabled,
          true,
        )
        assert.equal(page.field('firewall-profile-identifier').disabled, true)
        assert.match(page.text(), /aria-live="polite" aria-atomic="true"/)
        page.fields().onChange({ ...fixtures.firewall, EnableFirewall: false })
        page
          .field('firewall-assignment-target')
          .onChange({ target: { value: targetId } })
        page
          .control('Assign last saved firewall profile to another enrolment')
          .onClick()
        await settle()
        const assignment = JSON.parse(requests[2].init.body)
        assert.equal(assignment.enrolmentId, targetId)
        assert.equal(
          assignment.profile,
          JSON.parse(requests[1].init.body).profile,
        )
        page.control('Save and assign firewall profile').onClick()
        await settle()
        const revision = Buffer.from(
          JSON.parse(requests[3].init.body).profile,
          'base64',
        ).toString('utf8')
        assert.match(revision, /<key>EnableFirewall<\/key><false\/>/)
        const prior = Buffer.from(
          JSON.parse(requests[1].init.body).profile,
          'base64',
        ).toString('utf8')
        assert.deepEqual(
          [
            ...revision.matchAll(
              /<key>PayloadUUID<\/key><string>([^<]+)<\/string>/gu,
            ),
          ].map((match) => match[1]),
          [
            ...prior.matchAll(
              /<key>PayloadUUID<\/key><string>([^<]+)<\/string>/gu,
            ),
          ].map((match) => match[1]),
        )
        assert.equal(
          new Set(
            requests
              .slice(1)
              .map(({ init }) => init.headers['Idempotency-Key']),
          ).size,
          3,
        )
      } finally {
        restore()
      }
    },
  )
}
function editorBoundary(Component, props) {
  const slots = []
  let cursor = 0
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const render = () => {
    cursor = 0
    const previous = internals.H
    internals.H = {
      useEffect() {},
      useLayoutEffect() {},
      // No provider stands around the editor here.
      useContext: (context) => context._currentValue,
      useRef(initial) {
        const index = cursor++
        slots[index] ??= { current: initial }
        return slots[index]
      },
      useState(initial) {
        const index = cursor++
        if (!(index in slots)) slots[index] = initial
        return [
          slots[index],
          (value) => {
            slots[index] =
              typeof value === 'function' ? value(slots[index]) : value
          },
        ]
      },
    }
    try {
      return Component(props)
    } finally {
      internals.H = previous
    }
  }
  const nodes = (node) =>
    node == null || typeof node !== 'object'
      ? []
      : [node, ...React.Children.toArray(node.props?.children).flatMap(nodes)]
  const find = (predicate) => {
    const node = nodes(render()).find(predicate)
    assert.ok(node)
    return node.props
  }
  return {
    field: (id) => find((node) => node.props?.id === id).children.props,
    control: (label) =>
      find(
        (node) =>
          React.Children.toArray(node.props?.children)
            .filter((child) => typeof child === 'string')
            .join('') === label,
      ),
    fields: () => find((node) => node.type?.name === 'BaselineFields'),
    text: () => renderToStaticMarkup(render()),
  }
}
