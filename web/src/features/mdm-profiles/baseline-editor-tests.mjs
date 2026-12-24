import assert from 'node:assert/strict'
import test from 'node:test'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'

export function registerBaselineTests(
  modules,
  profilesPageBoundary,
  respond,
  id,
  MDMProfilesPage,
  CapabilityProvider,
  api,
) {
  const [form, { BaselineFields }, { BaselineDeclarationEditor }] = modules
  const fixtures = {
    passcode: {
      RequirePasscode: true,
      MinimumLength: 12,
      CustomRegex: {
        Regex: '.{12,}',
        Description: {
          default: 'A strong password — twelve characters',
          'en-US': 'Twelve characters',
        },
      },
    },
    diskmanagement: {
      Restrictions: {
        ExternalStorage: 'ReadOnly',
        NetworkStorage: 'Disallowed',
      },
    },
    extensible_sso: {
      ExtensionComposedIdentifier: 'com.example.app.extension (teamid)',
      Type: 'Credential',
      Hosts: ['login.example.test'],
      PlatformSSO: {
        Policies: {
          FileVault: ['RequireTouchID'],
          Login: ['RequireTouchIDOrWatch'],
          Unlock: ['AllowTouchIDOrWatchForUnlock'],
        },
      },
    },
    background_tasks: {
      TaskType: 'com.example.background',
      ExecutableAssetReference: 'com.example.executables',
      LaunchdConfigurations: [
        { FileAssetReference: 'com.example.launchd', Context: 'daemon' },
      ],
    },
  }
  test('Platform SSO rejects wrapped scalar arrays and requires conditional host intent', () => {
    const payload = fixtures.extensible_sso
    assert.deepEqual(form.baselineErrors('extensible_sso', payload), [])
    assert.ok(
      form.baselineErrors('extensible_sso', { ...payload, Hosts: undefined })
        .length,
    )
    assert.ok(
      form.baselineErrors('extensible_sso', {
        ...payload,
        Hosts: [{ hostname: 'login.example.test' }],
      }).length,
    )
    assert.ok(
      form.baselineErrors('extensible_sso', {
        ...payload,
        PlatformSSO: { Policies: { FileVault: ['NotAPolicy'] } },
      }).length,
    )
  })
  test('unsupported provider dictionaries and data are unavailable and retained without reinterpretation', () => {
    const payload = {
      ...fixtures.extensible_sso,
      ExtensionData: { opaque: { enabled: true } },
      PlatformSSO: {
        AdditionalHTTPHeaders: { 'X-Plain': 'SYNTHETIC-HEADER-VALUE' },
        Authorization: { AuthorizationGroups: { group: 'claim' } },
        AccessKey: { ReaderGroupIdentifier: 'YQ==' },
        AuthenticationMethod: 'UserSecureEnclaveKey',
      },
    }
    const before = JSON.stringify(payload)
    const markup = renderToStaticMarkup(
      createElement(BaselineFields, {
        descriptor: form.baselineDescriptors.extensible_sso,
        prefix: 'psso',
        payload,
        disabled: false,
        onChange: () => assert.fail('render mutated payload'),
      }),
    )
    assert.match(markup, /Extension data: authoring unavailable/)
    assert.match(markup, /Authorization groups: authoring unavailable/)
    assert.match(markup, /Reader group identifier: authoring unavailable/)
    assert.match(markup, /Saved value retained unchanged/)
    assert.doesNotMatch(
      markup,
      /Add language|Description \(group\)|value="UserSecureEnclaveKey"|X-Plain|SYNTHETIC-HEADER-VALUE/,
    )
    assert.equal(JSON.stringify(payload), before)
    assert.deepEqual(form.baselineErrors('extensible_sso', payload), [])
  })
  test('baseline generated bounds reject out-of-range passcode intent', () => {
    assert.ok(
      form
        .baselineErrors('passcode', { MinimumLength: 17 })
        .some((error) => error.includes('at most 16')),
    )
    assert.ok(form.baselineErrors('passcode', { MinimumLength: 1.5 }).length)
    assert.ok(
      form
        .baselineErrors('passcode', { CustomRegex: {} })
        .some((error) => error.includes('Regex is required')),
    )
    assert.ok(
      form.baselineErrors('diskmanagement', {
        Restrictions: { ExternalStorage: 'WriteOnly' },
      }).length,
    )
    assert.ok(
      form
        .baselineErrors('background_tasks', { TaskType: 'com.example.task' })
        .some((error) => error.includes('executable asset')),
    )
    assert.ok(
      form.baselineErrors('background_tasks', {
        TaskType: 'com.example.task',
        LaunchdConfigurations: [{ Context: 'other' }],
      }).length >= 2,
    )
  })
  for (const [kind, payload] of Object.entries(fixtures)) {
    test(`baseline ${kind} renders generated named fields and preserves structured intent`, () => {
      assert.deepEqual(form.baselineErrors(kind, payload), [])
      const markup = renderToStaticMarkup(
        createElement(BaselineFields, {
          descriptor: form.baselineDescriptors[kind],
          prefix: kind,
          payload,
          disabled: false,
          onChange: () => {},
        }),
      )
      assert.doesNotMatch(markup, /cannot be edited|JSON payload/)
      if (kind === 'passcode') {
        assert.match(markup, /max="16"/)
        assert.match(markup, /Description \(en-US\)/)
      }
      if (kind === 'diskmanagement')
        assert.match(markup, /value="ReadOnly" selected=""/)
      if (kind === 'background_tasks') {
        assert.match(markup, /File asset reference \(required\)/)
        assert.match(markup, /value="daemon" selected=""/)
      }
    })
    test(`baseline ${kind} creates and assigns using the declaration wire contract`, async () => {
      const restore = transport(async (url, init) => {
        assert.equal(url, '/api/v1/mdm/declarations')
        assert.equal(init.method, 'POST')
        assert.equal(init.credentials, 'same-origin')
        assert.equal(init.redirect, 'error')
        assert.equal(init.headers['X-CSRF-Token'], 'fixture-csrf')
        assert.equal(
          init.headers['Idempotency-Key'],
          'baseline-create-idempotency-key',
        )
        assert.equal(init.headers.Origin, 'https://console.example')
        assert.equal(init.headers['Sec-Fetch-Site'], 'same-origin')
        assert.equal(init.headers['Sec-Fetch-Mode'], 'cors')
        const body = JSON.parse(init.body)
        assert.deepEqual(body, {
          class: 'configuration',
          type: form.baselineDescriptors[kind].payloadType,
          identifier: `com.example.${kind}`,
          enrolmentIds: [id],
          payload: Buffer.from(JSON.stringify(payload), 'utf8').toString(
            'base64',
          ),
        })
        assert.deepEqual(
          JSON.parse(Buffer.from(body.payload, 'base64').toString('utf8')),
          payload,
        )
        return Response.json({ declarationId: id, state: 'saved' })
      })
      try {
        assert.deepEqual(
          await api.saveBaselineDeclaration(
            {
              kind,
              payload,
              enrolmentId: id,
              identifier: `com.example.${kind}`,
            },
            'baseline-create-idempotency-key',
          ),
          { declarationId: id, state: 'saved' },
        )
      } finally {
        restore()
      }
    })
  }
  test('baseline mutation parsers reject wrong receipts, statuses and unknown fields', async () => {
    const input = {
      kind: 'passcode',
      payload: fixtures.passcode,
      enrolmentId: id,
      identifier: 'com.example.passcode',
    }
    for (const [receipt, status] of [
      [{ declarationId: id, state: 'saved' }, 202],
      [{ declarationId: id, state: 'assigned' }, 200],
      [
        {
          declarationId: '00000000-0000-0000-0000-000000000000',
          state: 'saved',
        },
        200,
      ],
      [{ declarationId: id, state: 'saved', extra: true }, 200],
    ]) {
      await assert.rejects(
        () =>
          respond(
            { url: '/api/v1/mdm/declarations', method: 'POST' },
            receipt,
            () =>
              api.saveBaselineDeclaration(input, 'baseline-idempotency-key'),
            status,
          ),
        (error) => error.cause?.kind === 'invalid-response',
      )
    }
    const target = '22222222-2222-4222-8222-222222222222'
    await assert.rejects(
      () =>
        respond(
          { url: '/api/v1/mdm/declarations', method: 'POST' },
          { declarationId: target, state: 'saved' },
          () =>
            api.saveBaselineDeclaration(
              { ...input, declarationId: id },
              'baseline-revision-key',
            ),
        ),
      (error) => error.cause?.kind === 'invalid-response',
    )
    await respond(
      { url: '/api/v1/mdm/declarations/assignments', method: 'POST' },
      { declarationId: id, enrolmentId: target, state: 'assigned' },
      () =>
        api.assignBaselineDeclaration(id, target, 'baseline-assignment-key'),
    )
    for (const receipt of [
      { declarationId: target, enrolmentId: target, state: 'assigned' },
      { declarationId: id, enrolmentId: id, state: 'assigned' },
      { declarationId: id, enrolmentId: target, state: 'saved' },
    ]) {
      await assert.rejects(
        () =>
          respond(
            { url: '/api/v1/mdm/declarations/assignments', method: 'POST' },
            receipt,
            () =>
              api.assignBaselineDeclaration(
                id,
                target,
                'baseline-assignment-key',
              ),
          ),
        (error) => error.cause?.kind === 'invalid-response',
      )
    }
  })
  test('unassigning posts the unassignment route with the mutation header contract and checks the receipt', async () => {
    const declaration = '11111111-1111-4111-8111-111111111111'
    const enrolment = '22222222-2222-4222-8222-222222222222'
    await respond(
      {
        url: '/api/v1/mdm/declarations/unassignments',
        method: 'POST',
        body: { declarationId: declaration, enrolmentId: enrolment },
        key: 'baseline-unassignment-key',
      },
      {
        declarationId: declaration,
        enrolmentId: enrolment,
        state: 'unassigned',
      },
      () =>
        api.unassignBaselineDeclaration(
          declaration,
          enrolment,
          'baseline-unassignment-key',
        ),
    )
    for (const receipt of [
      { declarationId: enrolment, enrolmentId: enrolment, state: 'unassigned' },
      {
        declarationId: declaration,
        enrolmentId: declaration,
        state: 'unassigned',
      },
      { declarationId: declaration, enrolmentId: enrolment, state: 'assigned' },
    ])
      await assert.rejects(
        () =>
          respond(
            { url: '/api/v1/mdm/declarations/unassignments', method: 'POST' },
            receipt,
            () =>
              api.unassignBaselineDeclaration(
                declaration,
                enrolment,
                'baseline-unassignment-key',
              ),
          ),
        (error) => error.cause?.kind === 'invalid-response',
      )
  })
  test('baseline editors are reachable from profiles for creators and flag passcode deprecation', () => {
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
      for (const title of Object.values(form.baselineTitles)) {
        if (role === 'viewer')
          assert.ok(!markup.includes(`Save and assign ${title.toLowerCase()}`))
        else
          assert.ok(markup.includes(`Save and assign ${title.toLowerCase()}`))
      }
      if (role !== 'viewer') assert.match(markup, /deprecated from macOS 27.0/)
    }
    const page = profilesPageBoundary()
    page
      .enrolment()
      .onChange({ kind: 'device', name: 'Device', enrolmentId: id })
    const passcode = page.baseline('passcode'),
      background = page.baseline('background_tasks')
    assert.equal(passcode.enrolmentId, id)
    passcode.onBusyChange(true)
    background.onBusyChange(true)
    passcode.onBusyChange(false)
    assert.equal(page.enrolment().disabled, true)
    for (const editor of [
      'PPPCEditor',
      'FileVaultEditor',
      'SystemExtensionsEditor',
    ])
      assert.equal(page.editor(editor).disabled, true)
    background.onBusyChange(false)
    assert.equal(page.enrolment().disabled, false)
  })
  test(
    'baseline editor retries identical bytes with same key and assigns saved identity',
    { timeout: 5000 },
    async () => {
      const errors = [],
        busy = [],
        requests = []
      const page = editorBoundary(BaselineDeclarationEditor, {
        kind: 'passcode',
        enrolmentId: id,
        disabled: false,
        onBusyChange: (value) => busy.push(value),
        onError: (value) => errors.push(value),
      })
      page
        .field('passcode-identifier')
        .onChange({ target: { value: 'com.example.passcode' } })
      page.fields().onChange(fixtures.passcode)
      const restore = transport(async (url, init) => {
        requests.push({ url, init })
        if (requests.length === 1)
          throw new Error('connection lost after commit')
        if (url.endsWith('/assignments'))
          return Response.json({ ...JSON.parse(init.body), state: 'assigned' })
        return Response.json({ declarationId: id, state: 'saved' })
      })
      const settle = async () => {
        for (let attempt = 0; attempt < 20 && busy.at(-1) !== false; attempt++)
          await new Promise((resolve) => setTimeout(resolve, 5))
        assert.equal(busy.at(-1), false)
      }
      try {
        page.control('Save and assign passcode settings').onClick()
        page.control('Save and assign passcode settings').onClick()
        await settle()
        assert.equal(requests.length, 1)
        assert.ok(errors.some((error) => error.includes('failed')))
        page.control('Save and assign passcode settings').onClick()
        await settle()
        assert.equal(requests.length, 2)
        assert.equal(requests[0].init.body, requests[1].init.body)
        assert.equal(
          requests[0].init.headers['Idempotency-Key'],
          requests[1].init.headers['Idempotency-Key'],
        )
        assert.match(page.text(), /Device effect remains pending/)
        assert.equal(
          page.control('Save and assign passcode settings').disabled,
          true,
        )
        const target = '22222222-2222-4222-8222-222222222222'
        page
          .field('passcode-assignment-target')
          .onChange({ target: { value: target } })
        page.control('Assign passcode settings to another enrolment').onClick()
        await settle()
        assert.deepEqual(JSON.parse(requests[2].init.body), {
          declarationId: id,
          enrolmentId: target,
        })
        assert.notEqual(
          requests[1].init.headers['Idempotency-Key'],
          requests[2].init.headers['Idempotency-Key'],
        )
        page.fields().onChange({ ...fixtures.passcode, MinimumLength: 14 })
        assert.equal(
          page.control('Save and assign passcode settings').disabled,
          false,
        )
        page.control('Save and assign passcode settings').onClick()
        await settle()
        assert.equal(JSON.parse(requests[3].init.body).declarationId, id)
        assert.equal(
          JSON.parse(
            Buffer.from(
              JSON.parse(requests[3].init.body).payload,
              'base64',
            ).toString('utf8'),
          ).MinimumLength,
          14,
        )
        assert.notEqual(
          requests[1].init.headers['Idempotency-Key'],
          requests[3].init.headers['Idempotency-Key'],
        )
      } finally {
        restore()
      }
    },
  )
}
function transport(fetch) {
  const previous = {
    fetch: globalThis.fetch,
    document: globalThis.document,
    window: globalThis.window,
  }
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture-csrf' }
  globalThis.window = { location: { origin: 'https://console.example' } }
  globalThis.fetch = fetch
  return () => {
    Object.assign(globalThis, previous)
  }
}
// Narrow component evidence, not a substitute for actual browser transport.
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
