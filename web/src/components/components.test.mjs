import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { Badge } = await server.ssrLoadModule('/src/components/badge.tsx')
const { Button } = await server.ssrLoadModule('/src/components/button.tsx')
const { actionClassName } = await server.ssrLoadModule(
  '/src/components/action-class-name.ts',
)
const { EmptyState } = await server.ssrLoadModule(
  '/src/components/empty-state.tsx',
)
const { FilterBar } = await server.ssrLoadModule(
  '/src/components/filter-bar.tsx',
)
const { ConfirmWithBlastRadius } = await server.ssrLoadModule(
  '/src/components/confirm-with-blast-radius.tsx',
)
const {
  EntityPicker,
  parsePastedIdentifiers,
  searchEntityOptions,
  validateUUIDIdentifier,
} = await server.ssrLoadModule('/src/components/entity-picker.tsx')
const { ErrorState } = await server.ssrLoadModule(
  '/src/components/error-state.tsx',
)
const { Panel } = await server.ssrLoadModule('/src/components/panel.tsx')
const { IdentifierCopy } = await server.ssrLoadModule(
  '/src/components/identifier-copy.tsx',
)
const { Spinner } = await server.ssrLoadModule('/src/components/spinner.tsx')
const { Toast } = await server.ssrLoadModule('/src/components/toast.tsx')
const { Table } = await server.ssrLoadModule('/src/components/table.tsx')
const {
  Timestamp,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  PartialFailureState,
  PageHeader,
  ListPage,
  DetailPage,
  FactList,
  CreateDialog,
  resolveColumnVisibility,
} = await server.ssrLoadModule('/src/components/index.ts')

test.after(async () => {
  await server.close()
})

test('IdentifierCopy renders a non-submitting labelled copy control', () => {
  const markup = renderToStaticMarkup(
    createElement(IdentifierCopy, {
      value: 'endpoint-123',
      label: 'endpoint ID',
    }),
  )

  assert.match(markup, /endpoint-123/)
  assert.match(markup, /Copy endpoint ID/)
  assert.match(markup, /type="button"/)
})

test('shared data-state loading pattern is available to screens', () => {
  assert.equal(typeof DataLoadingState, 'function')
})

test('DataLoadingState announces reads before revealing delayed placeholders', () => {
  const markup = renderToStaticMarkup(
    createElement(DataLoadingState, {
      label: 'Loading endpoints',
      rows: 3,
    }),
  )

  assert.match(markup, /aria-busy="true"/)
  assert.match(markup, /aria-label="Loading endpoints"/)
  assert.doesNotMatch(markup, /ui-data-loading__row/)
})

test('DataEmptyState names a dataset that has not reported data yet', () => {
  assert.equal(typeof DataEmptyState, 'function')

  const markup = renderToStaticMarkup(
    createElement(DataEmptyState, {
      kind: 'no-data',
      subject: 'endpoints',
      description: 'Approve an enrollment claim to add the first endpoint.',
    }),
  )

  assert.match(markup, /No endpoints yet/)
  assert.match(markup, /Approve an enrollment claim/)
  assert.match(markup, /role="status"/)
  assert.doesNotMatch(markup, /<h3|<svg/)
  assert.doesNotMatch(markup, /match these filters/)
})

test('DataEmptyState gives filtered results a distinct recovery action', () => {
  const markup = renderToStaticMarkup(
    createElement(DataEmptyState, {
      kind: 'no-matches',
      subject: 'endpoints',
      description: 'Nothing is hidden by permissions here.',
      clearFiltersAction: createElement(
        Button,
        { variant: 'secondary', size: 'sm' },
        'Clear filters',
      ),
    }),
  )

  assert.match(markup, /No endpoints match these filters/)
  assert.match(markup, /Nothing is hidden by permissions here/)
  assert.match(markup, />Clear filters</)
  assert.doesNotMatch(markup, /No endpoints yet/)
})

test('DataEmptyState keeps its actions outside the announced status region', () => {
  for (const props of [
    {
      kind: 'no-matches',
      subject: 'endpoints',
      description: 'Nothing is hidden by permissions here.',
      clearFiltersAction: createElement(Button, null, 'Clear filters'),
    },
    {
      kind: 'first-run',
      subject: 'endpoints',
      description: 'Enrol the first device.',
      enrollmentAction: createElement(
        'a',
        { href: '/fleet/enrollment' },
        'Enroll a device',
      ),
    },
    {
      kind: 'no-data',
      subject: 'endpoints',
      description: 'Approve an enrollment claim.',
      action: createElement(Button, null, 'Approve'),
    },
  ]) {
    const markup = renderToStaticMarkup(createElement(DataEmptyState, props))
    const region = markup.match(/<div[^>]*role="status"[^>]*>([\s\S]*?)<\/div>/)
    assert.ok(region, `${props.kind} renders a status region`)
    assert.match(region[1], new RegExp(props.description))
    assert.doesNotMatch(region[1], /<(button|a|input)\b/, props.kind)
    assert.match(
      markup,
      /<(button|a)\b/,
      `${props.kind} still renders its action`,
    )
  }
})

test('SegmentedMeter floors an exact integer percentage', async () => {
  const { SegmentedMeter } = await server.ssrLoadModule(
    '/src/components/segmented-meter.tsx',
  )
  const markup = renderToStaticMarkup(
    createElement(SegmentedMeter, {
      label: 'Operation',
      total: 100,
      succeeded: 29,
      failed: 0,
      exhausted: 0,
      running: 0,
    }),
  )
  assert.match(markup, /29\/100 · 29%/)
})

test('FilterBar exposes compact controls with removable active filters', () => {
  const markup = renderToStaticMarkup(
    createElement(
      FilterBar,
      {
        label: 'Fleet list controls',
        activeFilters: [
          {
            key: 'platform',
            label: 'Platform: Linux',
            onRemove: () => {},
          },
        ],
        onClear: () => {},
      },
      createElement('input', { id: 'fleet-platform' }),
    ),
  )

  assert.match(markup, /aria-label="Fleet list controls"/)
  assert.match(markup, /aria-label="Active filters"/)
  assert.match(markup, /Platform: Linux ×/)
  assert.match(markup, /Clear filters/)
  assert.match(markup, /fleet-platform/)
})

test('ConfirmWithBlastRadius names the object, blast radius, and fleet consequence', () => {
  const markup = renderToStaticMarkup(
    createElement(ConfirmWithBlastRadius, {
      open: true,
      title: 'Activate Brewfile?',
      actionLabel: 'Compile and activate',
      object: { kind: 'Brewfile', name: 'Developer tools' },
      blastRadius: 'the entire fleet',
      impact: {
        kind: 'fleet-change',
        description: 'Devices in this target will converge on the new policy.',
      },
      onCancel: () => {},
      onConfirm: () => {},
    }),
  )

  assert.match(markup, /Activate Brewfile\?/)
  assert.match(markup, /Brewfile/)
  assert.match(markup, /Developer tools/)
  assert.match(markup, /Blast radius:/)
  assert.match(markup, /the entire fleet/)
  assert.match(markup, /Devices in this target will converge/)
  assert.match(markup, />Cancel</)
  assert.match(markup, />Compile and activate</)
})

test('ConfirmWithBlastRadius requires irreversible actions to say what is not undone', () => {
  const markup = renderToStaticMarkup(
    createElement(ConfirmWithBlastRadius, {
      open: true,
      title: 'Delete secret?',
      actionLabel: 'Delete secret',
      object: { kind: 'Endpoint secret', name: 'Build token' },
      blastRadius: '12 devices',
      impact: {
        kind: 'irreversible',
        description: 'The stored secret revision will be deleted.',
        notUndone: 'Already completed deliveries are not recalled.',
      },
      onCancel: () => {},
      onConfirm: () => {},
    }),
  )

  assert.match(markup, /What is not undone:/)
  assert.match(markup, /Already completed deliveries are not recalled/)
  // The published Button pairs the destructive fill and text with a distinct edge.
  assert.match(
    markup,
    /<button[^>]*data-slot="button"[^>]*class="(?:[^"\n]*\s)?border-\[color:var\(--nav-button-border,var\(--color-border-action-destructive\)\)\]\sbg-action-destructive\stext-on-action-destructive(?:\s[^"\n]*)?">Delete secret<\/button>/,
  )
})

test('ConfirmWithBlastRadius holds the confirm button back when the action is no longer possible', () => {
  const confirmButton = (confirmDisabled) =>
    renderToStaticMarkup(
      createElement(ConfirmWithBlastRadius, {
        open: true,
        title: 'Retire enrolment?',
        actionLabel: 'Retire enrolment',
        object: { kind: 'MDM enrolment', name: 'iPhone' },
        blastRadius: 'one device channel',
        impact: {
          kind: 'irreversible',
          description: 'The channel is permanently denied.',
          notUndone: 'There is no restore.',
        },
        confirmDisabled,
        onCancel: () => {},
        onConfirm: () => {},
      }),
    ).match(/<button[^>]*>Retire enrolment<\/button>/)?.[0]

  // Match the attributes, not the published classes that name disabled styling.
  const inactive = /\s(disabled=""|aria-disabled="true"|data-disabled="")/
  assert.doesNotMatch(confirmButton(false), inactive)
  assert.doesNotMatch(confirmButton(undefined), inactive)
  assert.match(confirmButton(true), /\sdisabled=""/)
})

test('ConfirmWithBlastRadius busy confirm uses the published busy Button', () => {
  const markup = renderToStaticMarkup(
    createElement(ConfirmWithBlastRadius, {
      open: true,
      title: 'Retire enrolment?',
      actionLabel: 'Retire enrolment',
      object: { kind: 'MDM enrolment', name: 'iPhone' },
      blastRadius: 'one device channel',
      impact: { kind: 'fleet-change', description: 'The channel stops.' },
      busy: true,
      onCancel: () => {},
      onConfirm: () => {},
    }),
  )
  const confirm = markup.match(
    /<button[^>]*>(?:<span[^>]*><\/span>)?Retire enrolment<\/button>/,
  )?.[0]
  assert.ok(confirm)
  assert.match(confirm, /aria-busy="true"/)
  assert.match(confirm, /aria-disabled="true"/)
  assert.match(confirm, /<span aria-hidden="true" data-slot="button-spinner"/)
  assert.doesNotMatch(markup, /ui-spinner/)
})

const pickerOptions = [
  {
    kind: 'device',
    identifier: '11111111-1111-4111-8111-111111111111',
    name: 'Build Mac',
    serialNumber: 'C02TEST12345',
    context: 'London lab',
  },
  {
    kind: 'group',
    identifier: '22222222-2222-4222-8222-222222222222',
    name: 'Design',
    memberCount: 14,
  },
  {
    kind: 'package',
    identifier: 'formula:homebrew/core/curl',
    identity: 'homebrew/core/curl',
    packageKind: 'formula',
  },
]

test('EntityPicker renders an accessible searchable multi-select with disambiguating context', () => {
  const markup = renderToStaticMarkup(
    createElement(EntityPicker, {
      label: 'Targets',
      entityKind: 'device',
      options: pickerOptions.slice(0, 1),
      selectedIdentifiers: [],
      onChange: () => {},
      validateIdentifier: validateUUIDIdentifier,
    }),
  )

  assert.match(markup, /<fieldset/)
  assert.match(markup, /<legend>Targets<\/legend>/)
  assert.match(markup, /type="search"/)
  assert.match(markup, /Search devices by name, serial number, or ID/)
  assert.match(markup, /type="checkbox"/)
  assert.match(markup, /Build Mac/)
  assert.match(markup, /Serial C02TEST12345/)
  assert.match(markup, /11111111-1111-4111-8111-111111111111/)
  assert.match(markup, /Paste identifiers/)
  assert.match(markup, /aria-live="polite"/)
})

test('EntityPicker selected names and removal labels distinguish kinds sharing an identifier', () => {
  const identifier = '11111111-1111-4111-8111-111111111111'
  const device = {
    kind: 'device',
    identifier,
    name: 'Lab Mac',
    serialNumber: null,
  }
  const group = {
    kind: 'group',
    identifier,
    name: 'Canary endpoints',
    memberCount: 1,
  }
  for (const options of [
    [device, group],
    [group, device],
  ]) {
    for (const [entityKind, name, otherName] of [
      ['device', 'Lab Mac', 'Canary endpoints'],
      ['group', 'Canary endpoints', 'Lab Mac'],
    ]) {
      const markup = renderToStaticMarkup(
        createElement(EntityPicker, {
          label: 'Targets',
          entityKind,
          options,
          selectedIdentifiers: [identifier],
          onChange: () => {},
          validateIdentifier: validateUUIDIdentifier,
        }),
      )
      const selectedList = markup.match(/<ul[^>]*>(.*?)<\/ul>/)?.[1]
      assert.ok(selectedList)
      assert.ok(selectedList.includes(name))
      assert.ok(selectedList.includes(`Remove ${name}`))
      assert.ok(!selectedList.includes(otherName))
    }
  }
})

test('EntityPicker does not borrow a selected name from another kind', () => {
  const identifier = '11111111-1111-4111-8111-111111111111'
  const markup = renderToStaticMarkup(
    createElement(EntityPicker, {
      label: 'Targets',
      entityKind: 'device',
      options: [
        { kind: 'group', identifier, name: 'Canary endpoints', memberCount: 1 },
      ],
      selectedIdentifiers: [identifier],
      onChange: () => {},
      validateIdentifier: validateUUIDIdentifier,
    }),
  )
  assert.ok(markup.includes(`Unknown device (${identifier})`))
  assert.ok(markup.includes(`Remove ${identifier}`))
  assert.ok(!markup.includes('Canary endpoints'))
})

test('EntityPicker search covers device name, serial and id plus group and package identity', () => {
  assert.deepEqual(
    searchEntityOptions(pickerOptions, 'c02test').map(
      (option) => option.identifier,
    ),
    ['11111111-1111-4111-8111-111111111111'],
  )
  assert.deepEqual(
    searchEntityOptions(pickerOptions, 'build mac').map(
      (option) => option.identifier,
    ),
    ['11111111-1111-4111-8111-111111111111'],
  )
  assert.deepEqual(
    searchEntityOptions(pickerOptions, '22222222').map(
      (option) => option.identifier,
    ),
    ['22222222-2222-4222-8222-222222222222'],
  )
  assert.deepEqual(
    searchEntityOptions(pickerOptions, 'homebrew/core/curl').map(
      (option) => option.identifier,
    ),
    ['formula:homebrew/core/curl'],
  )
})

test('paste-identifiers validation is all-or-none and reports every invalid id', () => {
  assert.deepEqual(
    parsePastedIdentifiers(
      '11111111-1111-4111-8111-111111111111, not-an-id\n22222222-2222-4222-8222-222222222222 bad',
      validateUUIDIdentifier,
    ),
    {
      identifiers: [],
      errors: [
        { identifier: 'not-an-id', message: 'Enter a canonical UUID.' },
        { identifier: 'bad', message: 'Enter a canonical UUID.' },
      ],
    },
  )
  assert.deepEqual(
    parsePastedIdentifiers(
      '11111111-1111-4111-8111-111111111111 11111111-1111-4111-8111-111111111111',
      validateUUIDIdentifier,
    ),
    {
      identifiers: ['11111111-1111-4111-8111-111111111111'],
      errors: [],
    },
  )
})

test('DataErrorState renders curated failure context without a server message input', () => {
  assert.equal(typeof DataErrorState, 'function')

  const markup = renderToStaticMarkup(
    createElement(DataErrorState, {
      subject: 'fleet',
      statusCode: 503,
      unchanged: 'No rows were replaced, and no filter was applied.',
      action: createElement(
        Button,
        { variant: 'outline', size: 'sm' },
        'Try again',
      ),
    }),
  )

  assert.match(markup, /The fleet could not be loaded/)
  assert.match(markup, /The server is temporarily unavailable/)
  assert.match(markup, /No rows were replaced/)
  assert.match(markup, />Try again</)
  assert.doesNotMatch(markup, /Check your connection/)
})

test('ErrorState renders a permission failure without retry and exposes a copyable request id', async () => {
  const { ConsoleAPIError } = await server.ssrLoadModule(
    '/src/lib/console-api-error.ts',
  )
  const failure = await ConsoleAPIError.fromHTTPResponse(
    Response.json(
      {
        error: 'forbidden',
        cause: 'This session is not permitted to perform this action.',
        retryable: false,
        requestId: 'request-123',
      },
      { status: 403 },
    ),
  )
  const markup = renderToStaticMarkup(
    createElement(ErrorState, {
      title: 'The fleet could not be loaded',
      message: 'No rows were replaced.',
      failure,
      action: createElement(Button, null, 'Try again'),
    }),
  )

  assert.match(markup, /data-permission="true"/)
  assert.match(markup, /This session is not permitted/)
  assert.match(markup, /request-123/)
  assert.match(markup, />Copy</)
  assert.doesNotMatch(markup, />Try again</)
})

test('PartialFailureState names missing data and labels retained rows incomplete', () => {
  assert.equal(typeof PartialFailureState, 'function')

  const markup = renderToStaticMarkup(
    createElement(
      PartialFailureState,
      {
        missing: 'More endpoints',
        statusCode: 500,
        retainedCount: 14,
        totalCount: 207,
        action: createElement(
          Button,
          { variant: 'secondary', size: 'sm' },
          'Try again',
        ),
      },
      createElement('p', null, 'endpoint-014'),
    ),
  )

  assert.match(
    markup,
    /<div[^>]*role="heading"[^>]*aria-level="3"[^>]*>Refresh is partial<\/div>/,
  )
  assert.match(markup, /More endpoints could not be loaded/)
  assert.match(markup, /The server could not complete this request/)
  assert.match(
    markup,
    /14 rows already shown remain available and are unchanged/,
  )
  assert.match(markup, /Showing 14 of 207 · Partial results/)
  assert.match(markup, /endpoint-014/)
  assert.match(markup, />Try again</)
})

test('Button defaults to the exported primary medium contract', () => {
  const markup = renderToStaticMarkup(createElement(Button, null, 'Continue'))

  assert.match(markup, /data-slot="button"/)
  assert.match(markup, /class="[^"]*\bbg-action\b[^"]*\bmin-h-9\b/)
  assert.doesNotMatch(markup, /ui-button/)
  assert.match(markup, /type="button"/)
  assert.match(markup, />Continue<\/button>/)
})

test('Button renders its extended action contract', () => {
  const markup = renderToStaticMarkup(
    createElement(
      Button,
      {
        variant: 'outline',
        size: 'lg',
        icon: 'activity',
        iconRight: 'download',
        loading: true,
        fullWidth: true,
      },
      'Export',
    ),
  )

  assert.match(markup, /class="[^"]*\bborder-strong\b[^"]*\bmin-h-11\b/)
  assert.doesNotMatch(markup, /ui-button/)
  assert.match(markup, /style="display:flex;width:100%"/)
  assert.match(markup, /aria-busy="true"/)
  assert.match(markup, /data-slot="button-spinner"/)
  assert.match(markup, /<svg[^>]*aria-hidden="true"/)
})

test('an outline trigger class keeps the strong border and drops the transparent one', () => {
  const outline = actionClassName({ variant: 'outline', size: 'sm' })

  assert.match(outline, /\bborder-strong\b/)
  assert.doesNotMatch(outline, /\bborder-transparent\b/)
})

test('the global anchor rules skip published button links', () => {
  const base = readFileSync(join('src', 'styles', 'base.css'), 'utf8')

  assert.match(
    base,
    /^a:where\(:not\(\[data-slot='button'\]\)\) \{[^}]*color:/m,
  )
  assert.match(base, /^a:where\(:not\(\[data-slot='button'\]\)\):hover \{/m)
  assert.doesNotMatch(base, /^a(?::hover)? \{/m)
})

test('Button renders an enabled href as a styled anchor', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        Button,
        { href: '/exports', variant: 'ghost' },
        'View exports',
      ),
    ),
  )

  assert.match(markup, /^<a /)
  assert.match(markup, /data-slot="button"/)
  assert.match(markup, /class="[^"]*\bhover:bg-hover\b/)
  assert.doesNotMatch(markup, /ui-button/)
  assert.match(markup, /href="\/exports"/)
  assert.doesNotMatch(markup, /type=/)
})

test('Phosphor bridge preserves the prescribed nav and semantic meanings', async () => {
  const { Icon } = await server.ssrLoadModule('/src/components/icon.tsx')
  const {
    ChartBar,
    Desktop,
    DevicesIcon,
    ArrowLeft,
    Package,
    Pulse,
    ShieldCheck,
    Gear,
    WarningDiamond,
    WarningCircle,
  } = await import('@phosphor-icons/react')
  for (const [name, Glyph] of [
    ['chart-column', ChartBar],
    ['monitor', Desktop],
    ['devices', DevicesIcon],
    ['back', ArrowLeft],
    ['server', Package],
    ['activity', Pulse],
    ['shield-check', ShieldCheck],
    ['settings', Gear],
    ['triangle-alert', WarningDiamond],
    ['error', WarningCircle],
  ]) {
    const actual = renderToStaticMarkup(createElement(Icon, { name }))
    const expected = renderToStaticMarkup(
      createElement(Glyph, {
        weight: name === 'back' ? 'bold' : 'duotone',
        size: 16,
        'aria-hidden': true,
        focusable: 'false',
      }),
    )
    assert.equal(actual, expected, name)
  }
})

test('Badge defaults to neutral and renders a semantic dot', () => {
  const markup = renderToStaticMarkup(
    createElement(Badge, { dot: true }, 'Pending'),
  )

  assert.match(markup, /class="ui-badge ui-badge--neutral"/)
  assert.match(markup, /class="ui-badge__dot"/)
  assert.match(markup, />Pending<\/span>/)
})

test('Spinner exposes its visible caption as its accessible label', () => {
  const markup = renderToStaticMarkup(
    createElement(Spinner, { size: 'lg', label: 'Loading documents' }),
  )

  assert.match(markup, /role="status"/)
  assert.match(markup, /aria-label="Loading documents"/)
  assert.match(markup, /ui-spinner--lg/)
  assert.match(markup, /ui-spinner__label">Loading documents/)
})

test('Panel renders the requested intrinsic surface contract', () => {
  const markup = renderToStaticMarkup(
    createElement(
      Panel,
      { as: 'article', variant: 'inset', padding: 12 },
      'Contents',
    ),
  )

  assert.match(markup, /^<article /)
  assert.match(markup, /class="ui-panel ui-panel--inset"/)
  assert.match(markup, /padding:12px/)
  assert.match(markup, />Contents<\/article>/)
})

test('EmptyState supplies the file-text icon while allowing a title-only state', () => {
  const markup = renderToStaticMarkup(
    createElement(EmptyState, { title: 'No reports' }),
  )

  assert.match(markup, /class="ui-empty-state__icon"/)
  assert.match(markup, /<svg[^>]*aria-hidden="true"/)
  assert.match(markup, /ui-empty-state__title">No reports<\/h3>/)
  assert.doesNotMatch(markup, /<p>/)
})

test('ErrorState renders its message with a supplied action', () => {
  const markup = renderToStaticMarkup(
    createElement(ErrorState, {
      message: 'Reports could not be loaded.',
      action: createElement(
        Button,
        { variant: 'outline', size: 'sm' },
        'Try again',
      ),
    }),
  )

  assert.match(markup, /role="alert"/)
  assert.match(markup, /Reports could not be loaded\./)
  assert.match(markup, /data-slot="button"[^>]*>Try again</)
  assert.doesNotMatch(markup, /ui-button/)
  assert.doesNotMatch(markup, /ui-error-state__title/)
})

test('Toast defaults to the exported info presentation contract', () => {
  const markup = renderToStaticMarkup(
    createElement(Toast, {
      title: 'Assignment saved',
      message: '12 apps updated.',
    }),
  )

  assert.match(markup, /class="ui-toast ui-toast--info"/)
  assert.match(markup, /class="ui-toast__icon"/)
  assert.match(markup, /ui-toast__message">12 apps updated\.<\/p>/)
  assert.match(markup, /class="ui-toast__countdown"/)
  assert.match(markup, /aria-label="Dismiss notification"/)
})

function sourceFiles(directory, extension) {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) return sourceFiles(path, extension)
    return path.endsWith(extension) ? [path] : []
  })
}

test('the console Table renders the published table and no .ui-table class', () => {
  const markup = renderToStaticMarkup(
    createElement(Table, {
      caption: 'Sample',
      columns: [{ key: 'name', header: 'Name', render: (row) => row.name }],
      rows: [{ name: 'one' }],
      rowKey: (row) => row.name,
    }),
  )

  assert.match(markup, /data-slot="table-container"/)
  assert.match(markup, /data-slot="table-cell"/)
  assert.doesNotMatch(markup, /class="[^"]*\bui-table\b(?!-)/)
})

test('no stylesheet targets .ui-table markup the console Table no longer emits', () => {
  const tableClass = /\.ui-table(?![\w-])/
  const sheets = sourceFiles('src', '.css')
  const rawUsers = sourceFiles('src', '.tsx').filter(
    (path) =>
      !path.endsWith(join('components', 'table.tsx')) &&
      /className="ui-table"/.test(readFileSync(path, 'utf8')),
  )
  const offenders = sheets.filter(
    (path) =>
      !path.endsWith(join('styles', 'components.css')) &&
      tableClass.test(readFileSync(path, 'utf8')),
  )

  // Feature sheets reach the published Table through its data-slot hooks.
  assert.deepEqual(offenders, [])
  // The base rules stay only while raw <table class="ui-table"> markup exists.
  const base = readFileSync(join('src', 'styles', 'components.css'), 'utf8')
  if (tableClass.test(base)) assert.notEqual(rawUsers.length, 0)
  assert.doesNotMatch(base, /\.ui-table__empty/)
})

test('the legacy .ui-button class is retired from stylesheets and console source', () => {
  const stylesheets = sourceFiles('src', '.css')
  const sources = sourceFiles('src', '.tsx').concat(sourceFiles('src', '.ts'))
  const offenders = stylesheets
    .concat(sources)
    .filter((path) => /\bui-button\b/.test(readFileSync(path, 'utf8')))

  assert.deepEqual(offenders, [])
})

test('console source has no native select outside NativeSelect and no .ui-input', () => {
  const stylesheets = sourceFiles('src', '.css')
  const sources = sourceFiles('src', '.tsx').concat(sourceFiles('src', '.ts'))
  const offenders = stylesheets
    .concat(sources)
    .filter((path) =>
      /\bui-input\b|<select[\s/>]/.test(readFileSync(path, 'utf8')),
    )

  assert.deepEqual(offenders, [])
})

test('console triggers take the merged button classes', () => {
  const offenders = sourceFiles(join('src', 'features'), '.tsx').filter(
    (path) => /(?<!cn\()\bbuttonVariants\(/.test(readFileSync(path, 'utf8')),
  )

  assert.deepEqual(offenders, [])
})

test('shared list controls render published buttons and no native select', () => {
  const markup = renderToStaticMarkup(
    createElement(
      FilterBar,
      {
        label: 'Filters',
        activeFilters: [{ key: 'kind', label: 'Kind', onRemove: () => {} }],
        onClear: () => {},
      },
      createElement('span', null, 'controls'),
    ),
  )

  assert.equal(markup.match(/data-slot="button"/g)?.length, 2)
  assert.match(markup, /Clear filters/)
  for (const shared of ['table.tsx', 'filter-bar.tsx', 'page-header.tsx'])
    assert.doesNotMatch(
      readFileSync(join('src', 'components', shared), 'utf8'),
      /<select\b|ui-input/,
    )
})

test('PageHeader renders the eyebrow, one h1, description and actions', () => {
  const markup = renderToStaticMarkup(
    createElement(PageHeader, {
      eyebrow: 'Devices',
      title: 'Device groups',
      description: 'Groups used for targeting.',
      actions: createElement('button', { type: 'button' }, 'Export'),
    }),
  )
  assert.match(markup, /console-page-header__eyebrow[^>]*>Devices</)
  assert.equal(markup.match(/<h1/g)?.length, 1)
  assert.match(markup, /<h1[^>]*>Device groups<\/h1>/)
  assert.match(markup, /Groups used for targeting\./)
  assert.match(markup, /console-page-header__actions.*Export/)
})

test('FactList renders aligned rows, keeps a zero and never shows missing data as empty', () => {
  const markup = renderToStaticMarkup(
    createElement(FactList, {
      label: 'Summary',
      items: [
        { label: 'Serial', value: 'C02TEST' },
        { label: 'Failed checks', value: 0 },
        { label: 'Last seen', value: null },
      ],
    }),
  )
  assert.match(markup, /<dl[^>]*aria-label="Summary"/)
  assert.equal(markup.match(/console-fact-list__row/g)?.length, 3)
  assert.match(markup, /<dt[^>]*>Failed checks<\/dt><dd[^>]*>0<\/dd>/)
  assert.match(markup, /<dt[^>]*>Last seen<\/dt><dd[^>]*>Not reported<\/dd>/)
})

test('ListPage puts the toolbar before the collection and no create form on the page', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        ListPage,
        {
          title: 'Device groups',
          filters: createElement('input', { 'aria-label': 'Search groups' }),
          create: {
            label: 'New group',
            dialog: ({ open }) =>
              open ? createElement('form', null, 'draft') : null,
          },
        },
        createElement('p', null, 'collection'),
      ),
    ),
  )
  const toolbar = markup.indexOf('console-list-page__toolbar')
  assert.ok(toolbar > markup.indexOf('<h1'))
  assert.ok(markup.indexOf('Search groups') > toolbar)
  assert.ok(markup.indexOf('New group') > toolbar)
  assert.ok(markup.indexOf('collection') > markup.indexOf('New group'))
  assert.doesNotMatch(markup, /<form/)
})

test('DetailPage orders the header, facts, tabs and body', () => {
  const markup = renderToStaticMarkup(
    createElement(
      DetailPage,
      {
        title: 'Build Mac',
        facts: createElement('p', null, 'facts-slot'),
        tabs: createElement('nav', null, 'tabs-slot'),
      },
      createElement('p', null, 'body-slot'),
    ),
  )
  const order = ['<h1', 'facts-slot', 'tabs-slot', 'body-slot'].map((part) =>
    markup.indexOf(part),
  )
  assert.ok(order[0] >= 0)
  assert.deepEqual(
    order,
    [...order].sort((a, b) => a - b),
  )
})

test('CreateDialog renders nothing closed and binds its submit button to the form', () => {
  const base = {
    title: 'New group',
    submitLabel: 'Create group',
    onSubmit() {},
    onClose() {},
  }
  assert.equal(
    renderToStaticMarkup(
      createElement(CreateDialog, { ...base, open: false }, 'fields'),
    ),
    '',
  )
  const markup = renderToStaticMarkup(
    createElement(
      CreateDialog,
      { ...base, open: true, busy: true, error: 'Name already used' },
      'fields',
    ),
  )
  const formId = markup.match(/<form[^>]*id="([^"]+)"/)?.[1]
  assert.ok(formId)
  assert.match(
    markup,
    new RegExp(
      `type="submit"[^>]*form="${formId}"|form="${formId}"[^>]*type="submit"`,
    ),
  )
  assert.match(markup, /role="alert"[^>]*>Name already used/)
  assert.match(markup, /<button[^>]*disabled[^>]*>.*Create group/)
})

const tableRow = { id: 'a', name: 'Build Mac', os: '26.1' }
const tableBase = {
  caption: 'Devices',
  rows: [tableRow],
  rowKey: (row) => row.id,
}
const nameColumn = {
  key: 'name',
  header: 'Device',
  primary: true,
  render: (row) => row.name,
}
const osColumn = {
  key: 'os',
  header: 'OS',
  visibleFrom: 'desktop',
  render: (row) => row.os,
}

test('Tables keep headings visible by default and leave card and dense modes optional', () => {
  const markup = renderToStaticMarkup(
    createElement(Table, {
      ...tableBase,
      columns: [{ key: 'name', header: 'Device', render: (row) => row.name }],
    }),
  )
  assert.match(markup, /console-table--sticky/)
  assert.doesNotMatch(markup, /console-table--(dense|cards)/)
  assert.doesNotMatch(markup, /data-label/)
})

test('Table marks sticky, dense and card layouts and labels card cells', () => {
  const markup = renderToStaticMarkup(
    createElement(Table, {
      ...tableBase,
      columns: [nameColumn, osColumn],
      stickyHeader: true,
      density: 'dense',
      layout: 'cards',
    }),
  )
  assert.match(markup, /console-table--sticky/)
  assert.match(markup, /console-table--dense/)
  assert.match(markup, /console-table--cards/)
  assert.match(markup, /data-label="OS"/)
  assert.match(markup, /console-table__col--from-desktop/)
})

test('Table row link wraps only the primary cell and refuses a table without one', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(Table, {
        ...tableBase,
        columns: [osColumn, nameColumn],
        rowHref: (row) => `/devices/${row.id}`,
      }),
    ),
  )
  assert.equal(markup.match(/<a /g)?.length, 1)
  assert.match(
    markup,
    /<a[^>]*console-table__row-link[^>]*href="\/devices\/a"[^>]*>Build Mac<\/a>|<a[^>]*href="\/devices\/a"[^>]*console-table__row-link[^>]*>Build Mac<\/a>/,
  )
  assert.throws(
    () =>
      renderToStaticMarkup(
        createElement(
          MemoryRouter,
          null,
          createElement(Table, {
            ...tableBase,
            columns: [osColumn],
            rowHref: () => '/devices/a',
          }),
        ),
      ),
    /primary column/,
  )
})

test('column visibility ignores stale keys and never hides the last or primary column', () => {
  const columns = [nameColumn, osColumn]
  assert.deepEqual(
    resolveColumnVisibility(columns, ['name', 'os', 'gone']).map(
      (column) => column.key,
    ),
    ['name'],
  )
  const plain = [
    { key: 'name', header: 'Device', render: () => null },
    { key: 'os', header: 'OS', render: () => null },
  ]
  assert.deepEqual(
    resolveColumnVisibility(plain, ['name', 'os']).map((column) => column.key),
    ['name'],
  )
  const locked = [{ ...plain[0], hideable: false }, plain[1]]
  assert.deepEqual(
    resolveColumnVisibility(locked, ['name']).map((column) => column.key),
    ['name', 'os'],
  )
})

test('wire time retains offsets and subsecond precision without changing local or UTC text', () => {
  const render = (value, preserveWireTime) =>
    renderToStaticMarkup(
      createElement(Timestamp, {
        value: { kind: 'rfc3339', value },
        preserveWireTime,
      }),
    )
  for (const raw of [
    '2027-01-02T03:04:05Z',
    '2027-01-02T08:34:05.123456789+05:30',
  ]) {
    const canonical = new Date(raw).toISOString()
    const normal = render(raw, false)
    assert.ok(normal.includes(`dateTime="${canonical}"`))
    assert.ok(normal.includes('title="2 Jan 2027, 03:04:05 UTC"'))
    assert.equal(render(raw, true), normal.replace(canonical, raw))
  }
  const invalid = render('2027-02-30T03:04:05Z', true)
  assert.match(invalid, /Recorded time unavailable/)
  assert.doesNotMatch(invalid, /<time/)
})
