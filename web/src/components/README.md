# Frontend shared-component contracts

## Confirming actions

Use `ConfirmWithBlastRadius` before an action that changes fleet state or destroys data. Every confirmation names the object and states the blast radius in operator terms. Use the `irreversible` impact variant when the action cannot be completely reversed; its `notUndone` field must say which prior effects remain.

A reversible toggle is exempt when toggling it back fully restores the prior state and the toggle does not start or halt fleet work. A toggle that starts work, stops work, deletes state, or leaves applied effects behind is not exempt.

```tsx
<ConfirmWithBlastRadius
  open={pending !== null}
  title="Delete endpoint secret?"
  actionLabel="Delete secret"
  object={{ kind: 'Endpoint secret', name: pending.displayName }}
  blastRadius={`${deviceCount} devices / ${groupCount} groups`}
  impact={{
    kind: 'irreversible',
    description: 'The stored secret revision will be deleted.',
    notUndone: 'Already completed deliveries are not recalled.',
  }}
  busy={busy}
  onCancel={() => setPending(null)}
  onConfirm={() => void remove(pending.id)}
/>
```

For a fleet-state change that is not irreversible, use `impact={{ kind: 'fleet-change', description: '…' }}`. Do not invent warning copy inside a route; pass the object, blast radius, and consequence into the shared component.

## Page archetypes

Build a new page from these. Dashboard and Fleet adopt them in their own slices.

- `PageHeader`: eyebrow, the page's one `h1`, a one-line `description`, an optional `about` popover for longer explanation, and `actions`.
- `ListPage`: `PageHeader`, then a toolbar (`filters`, `toolbarActions`, the `create` button), then the collection as `children`. Create is always a `CreateDialog`, never a form above the table. Put the query boundary around the `Table` inside `children`, so the toolbar stays usable while the collection is loading, empty or failed.
- `DetailPage`: `PageHeader`, then `facts`, `tabs` and the body.
- `FactList`: aligned label and value rows. A `null` or `undefined` value reads "Not reported"; `0` stays `0`.
- `CreateDialog`: focuses the first field, submits once, and cannot be dismissed while `busy`. A failed submit passes `error` and keeps the fields. Closing unmounts the fields, so a page that must keep a draft holds the values itself.

```tsx
const visibility = useColumnVisibility(columns, { storageKey: 'device-groups' })

<ListPage
  eyebrow="Devices"
  title="Device groups"
  description="Groups used for targeting."
  filters={<FilterBar label="Group filters">{controls}</FilterBar>}
  toolbarActions={
    <ColumnVisibilityMenu
      options={visibility.options}
      onChange={visibility.setVisible}
    />
  }
  create={{
    label: 'New group',
    dialog: ({ open, close }) => (
      <CreateDialog
        open={open}
        title="New group"
        submitLabel="Create group"
        busy={saving}
        error={saveError}
        onClose={close}
        onSubmit={save}
      >
        {fields}
      </CreateDialog>
    ),
  }}
>
  <Table
    caption="Device groups"
    columns={visibility.columns}
    rows={groups}
    rowKey={(group) => group.id}
    rowHref={(group) => `/groups/${group.id}`}
    stickyHeader
    layout="cards"
  />
</ListPage>
```

## Table options

All are off by default.

- `stickyHeader`: the table body scrolls inside a bounded height (`--console-table-max-height`) under a fixed header.
- `density`: `comfortable` or `dense`.
- `layout="cards"`: under 640 px each row is a labelled card and sortable headers become a strip of sort controls. A column whose `header` is not a string needs `label`.
- `rowHref`: the row links through its `primary` column, whose `render` must not contain a link. Controls in other cells keep working. A table with `rowHref` and no `primary` column throws.
- Column `visibleFrom`: `tablet` (640 px and up) or `desktop` (1024 px and up). Card rows still show the column; in `scroll` layout the fact must also be on the row's record page.
- `useColumnVisibility` and `ColumnVisibilityMenu`: show and hide columns, kept per browser under `storageKey`. A `primary` or `hideable: false` column stays, and the last visible column cannot be hidden.

## Selecting entities

`EntityPicker` is the shared searchable multi-select for devices, groups, and packages. Its option union makes the disambiguating fields explicit: devices carry name, serial number, and ID; groups carry name, member count, and ID; packages carry kind, identity, and an API-valued identifier. Optional `context` adds placement or other useful distinction.

Choose devices with `DevicePicker`, never with a list that the route loads itself: a fleet can be any size. The server does the search and the picker reads one page at a time, says when more devices match than it shows, and keeps chosen devices listed whatever the search finds. Its `source` says which devices it may offer and must be the same object between renders. `agentDeviceSource` covers devices with the agent. A source that drops matches reports how many and why in `leftOut`. `selectAll` offers to select every device of the source, whatever the search shows: that reads every page, and a route holds its submission while `onSelectingAll` is true.

```tsx
const source = useMemo(
  () => agentDeviceSource(owner, { status: 'active', platform: 'macos' }),
  [owner],
)

<DevicePicker
  label="Target devices"
  source={source}
  selectedIdentifiers={deviceIds}
  onChange={setDeviceIds}
  validateIdentifier={validateUUIDIdentifier}
/>
```

`EntityPicker` is controlled. The route owns `selectedIdentifiers` and loads `options`; search is local over the supplied options unless `serverSearch` is set. Pass a validator matching the API value. Device and group UUIDs may use `validateUUIDIdentifier`. Package consumers provide their own validator when the identifier is not a UUID.

```tsx
<EntityPicker
  label="Target group"
  entityKind="group"
  options={groups.map((group) => ({
    kind: 'group',
    identifier: group.id,
    name: group.name,
    memberCount: group.endpointCount,
  }))}
  selectedIdentifiers={groupIds}
  onChange={setGroupIds}
  validateIdentifier={validateUUIDIdentifier}
/>
```

Paste mode accepts comma- or whitespace-separated identifiers, deduplicates them, validates every value, and adds none if any value fails. Routes submit only the controlled `selectedIdentifiers`; they do not read the textarea or bypass the validator.
