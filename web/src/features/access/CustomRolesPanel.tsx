import { useState, type FormEvent } from 'react'
import {
  Button,
  Checkbox,
  Input,
  NativeSelect,
  NativeSelectOption,
} from '@m7kni/ui'
import {
  DataEmptyState,
  DataLoadingState,
  ErrorState,
  FactList,
  FilterBar,
  IdentifierCopy,
  Table,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { ConsoleAPIError } from '../../lib/console-api-error'
import type {
  AccessApiClient,
  CustomRole,
  CustomRoleCatalogue,
} from './access-api'
import {
  AccessField,
  AccessMessage,
  AccessSection,
  accessActionsClassName,
  accessCopyClassName,
} from './access-presentation'

type Editor =
  | { readonly action: 'create' }
  | {
      readonly action: 'inspect' | 'revise' | 'retire'
      readonly role: CustomRole
    }

type RoleSort = 'name' | 'capabilities'

type RoleAuthoring = {
  readonly api: Pick<AccessApiClient, 'saveCustomRole' | 'retireCustomRole'>
  readonly grantable: readonly string[]
  readonly prerequisites: CustomRoleCatalogue['prerequisites']
}

function permissionGroup(key: string): string {
  switch (key.split('.')[0]) {
    case 'fleet':
    case 'device-groups':
    case 'custom-attributes':
    case 'endpoint':
      return 'Fleet and inventory'
    case 'device':
    case 'device-secrets':
    case 'mdm':
    case 'diagnostics':
    case 'operations':
      return 'Device operations'
    case 'commands':
    case 'vetted-commands':
    case 'scripts':
      return 'Commands and scripts'
    case 'software':
    case 'catalogue':
    case 'brew-configuration':
      return 'Software and Homebrew'
    case 'access':
    case 'governance':
    case 'audit':
    case 'reports':
    case 'policy':
    case 'conformance':
    case 'vulnerabilities':
      return 'Access, policy and reporting'
    default:
      return 'Other permissions'
  }
}

const inUseMessage =
  'This role is in use. You can rename it. Remove all assignments and directory group mappings before changing permissions or retiring it.'

function failureMessage(error: unknown): string {
  if (error instanceof ConsoleAPIError && error.cause.kind === 'http-status') {
    switch (error.cause.code) {
      case 'custom-role-invalid-name':
        return 'Choose a name unlike a built-in role. Use letters from one script, digits, single spaces, hyphens or full stops.'
      case 'custom-role-invalid-permissions':
        return 'The server refused these permissions. Reload roles and check the required permissions.'
      case 'custom-role-name-in-use':
        return 'Another role has this name. Choose a different name.'
      case 'custom-role-limit':
        return 'The custom role limit has been reached. Retire an unused role before creating another.'
      case 'custom-role-in-use':
        return inUseMessage
      case 'custom-role-stale':
        return 'This role has changed. Reload roles before editing it again.'
      case 'custom-role-retired':
        return 'This role has already been retired. Reload roles to see the current list.'
      case 'custom-role-not-found':
        return 'This role could not be found. Reload roles to see the current list.'
      case 'step-up-required':
        return error.message
    }
    if (error.cause.status === 400)
      return 'The server could not read this request. Reload roles and try again.'
    if (error.cause.status === 401)
      return 'Your session could not be verified. Refresh the page and try again.'
    if (error.cause.status === 403)
      return 'Only an Owner or Admin with recent sign-in confirmation can change custom roles.'
  }
  return 'The console could not confirm this change. Reload to see the current roles.'
}

export function CustomRolesPanel({
  roles,
  authoring,
  onReload,
  capabilityLabel,
}: {
  readonly roles: readonly CustomRole[] | null | undefined
  readonly authoring: RoleAuthoring | undefined
  readonly onReload: () => void
  readonly capabilityLabel: (key: string) => string
}) {
  const [draft, setDraft] = useState<{
    readonly roles: readonly CustomRole[]
    readonly editor: Editor
  } | null>(null)
  // A draft is only usable with the role definitions it was opened against.
  const editor = draft !== null && draft.roles === roles ? draft.editor : null
  const [name, setName] = useState('')
  const [selected, setSelected] = useState<readonly string[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [permissionSearch, setPermissionSearch] = useState('')
  const [permission, setPermission] = useState('')
  const [sort, setSort] = useState<TableSort<RoleSort>>({
    key: 'name',
    direction: 'ascending',
  })
  const permissions = [...new Set(roles?.flatMap((role) => role.capabilities))]
  // A reload may remove the last role with a selected permission. Keep the
  // filter visible until the operator clears it rather than switching queries.
  if (permission !== '' && !permissions.includes(permission))
    permissions.push(permission)
  permissions.sort((first, second) =>
    capabilityLabel(first).localeCompare(capabilityLabel(second)),
  )
  const needle = search.trim().toLowerCase()
  const visibleRoles = (roles ?? [])
    .filter(
      (role) =>
        role.name.toLowerCase().includes(needle) &&
        (permission === '' || role.capabilities.includes(permission)),
    )
    .sort((first, second) => {
      const nameOrder = first.name.localeCompare(second.name)
      const order =
        sort.key === 'capabilities'
          ? first.capabilities.length - second.capabilities.length || nameOrder
          : nameOrder
      return sort.direction === 'ascending' ? order : -order
    })
  const clearFilters = () => {
    setSearch('')
    setPermission('')
  }
  const close = () => {
    if (!busy) setDraft(null)
  }
  const lockedRole =
    editor?.action === 'revise' && editor.role.inUse ? editor.role : null
  const locked = lockedRole !== null
  const groups = new Map<string, string[]>()
  for (const key of authoring?.grantable ?? []) {
    const group = permissionGroup(key)
    groups.set(group, [...(groups.get(group) ?? []), key])
  }
  const requiredBy = (key: string) =>
    authoring && Object.hasOwn(authoring.prerequisites, key)
      ? (authoring.prerequisites[key] ?? [])
      : []
  const permissionNeedle = permissionSearch.trim().toLowerCase()
  const visibleGroups = [...groups].flatMap(([group, keys]) => {
    const matching = keys.filter((key) =>
      `${group} ${key} ${capabilityLabel(key)}`
        .toLowerCase()
        .includes(permissionNeedle),
    )
    return matching.length === 0 ? [] : [{ group, matching, keys }]
  })
  const before = editor?.action === 'revise' ? editor.role.capabilities : []
  const removed = before.filter((key) => !selected.includes(key))
  const added = selected.filter((key) => !before.includes(key))
  const missing = [...new Set(selected.flatMap(requiredBy))].filter(
    (key) => !selected.includes(key),
  )
  const cannotSubmit =
    editor?.action === 'retire'
      ? editor.role.inUse !== false
      : name.trim() === '' || selected.length === 0 || missing.length > 0
  const unsaved =
    editor?.action === 'create'
      ? name !== '' || selected.length > 0
      : editor?.action === 'revise' &&
        (name !== editor.role.name ||
          selected.length !== editor.role.capabilities.length ||
          selected.some((key) => !editor.role.capabilities.includes(key)))

  function open(next: Editor) {
    if (roles == null || (next.action !== 'inspect' && authoring === undefined))
      return
    setPermissionSearch('')
    setName(next.action === 'create' ? '' : next.role.name)
    setSelected(next.action === 'create' ? [] : next.role.capabilities)
    setError(null)
    setDraft({ roles, editor: next })
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (
      editor === null ||
      editor.action === 'inspect' ||
      busy ||
      roles == null ||
      authoring === undefined
    )
      return
    if (cannotSubmit) return
    setBusy(true)
    setError(null)
    try {
      if (editor.action === 'retire') {
        await authoring.api.retireCustomRole(editor.role)
      } else {
        await authoring.api.saveCustomRole(
          {
            name: name.trim(),
            capabilities: lockedRole?.capabilities ?? selected,
          },
          editor.action === 'revise' ? editor.role : undefined,
        )
      }
      setDraft(null)
      onReload()
    } catch (failure) {
      setError(failureMessage(failure))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AccessSection
      title="Custom roles"
      actions={
        <FilterBar label="Custom role list controls">
          <Input
            type="search"
            aria-label="Search roles"
            placeholder="Search roles"
            className="w-44 max-w-full"
            value={search}
            onChange={(event) => setSearch(event.currentTarget.value)}
          />
          <NativeSelect
            aria-label="Filter by permission"
            value={permission}
            onChange={(event) => setPermission(event.currentTarget.value)}
          >
            <NativeSelectOption value="">All permissions</NativeSelectOption>
            {permissions.map((key) => (
              <NativeSelectOption key={key} value={key}>
                {capabilityLabel(key)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <Button
            type="button"
            variant="outline"
            disabled={busy || roles === undefined}
            onClick={() => {
              setDraft(null)
              setError(null)
              onReload()
            }}
          >
            Reload roles
          </Button>
          {authoring === undefined ? null : (
            <Button
              type="button"
              aria-haspopup="dialog"
              disabled={busy || roles == null}
              onClick={() => open({ action: 'create' })}
            >
              New role
            </Button>
          )}
        </FilterBar>
      }
    >
      {roles === undefined ? (
        <DataLoadingState label="Loading custom roles" />
      ) : roles === null ? (
        <ErrorState
          message="Custom roles could not be loaded."
          action={
            <Button type="button" variant="outline" onClick={onReload}>
              Try again
            </Button>
          }
        />
      ) : (
        <>
          {roles.length === 0 ? (
            <DataEmptyState
              kind="no-data"
              subject="custom roles"
              description={
                authoring === undefined
                  ? 'No custom role definitions are available to inspect.'
                  : 'Create a role to give people a specific set of permissions.'
              }
            />
          ) : (
            <Table
              caption="Custom roles"
              columns={[
                {
                  key: 'name',
                  header: 'Role',
                  primary: true,
                  sortKey: 'name',
                  render: (role: CustomRole) => (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      aria-haspopup="dialog"
                      onClick={() => open({ action: 'inspect', role })}
                    >
                      {role.name}
                    </Button>
                  ),
                },
                {
                  key: 'capabilities',
                  header: 'Permissions',
                  sortKey: 'capabilities',
                  render: (role: CustomRole) => role.capabilities.length,
                },
                ...(authoring === undefined
                  ? []
                  : [
                      {
                        key: 'inUse' as const,
                        header: 'Usage',
                        render: (role: CustomRole) =>
                          role.inUse ? 'In use' : 'Not in use',
                      },
                      {
                        key: 'id' as const,
                        header: 'Actions',
                        render: (role: CustomRole) => (
                          <div className={accessActionsClassName}>
                            <Button
                              type="button"
                              variant="outline"
                              disabled={busy}
                              onClick={() => open({ action: 'revise', role })}
                            >
                              Edit
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              disabled={busy || role.inUse !== false}
                              onClick={() => open({ action: 'retire', role })}
                            >
                              Retire
                            </Button>
                          </div>
                        ),
                      },
                    ]),
              ]}
              rows={visibleRoles}
              rowKey={(role) => role.id}
              sort={sort}
              onSortChange={setSort}
              density="dense"
              stickyHeader
              empty={
                <DataEmptyState
                  kind="no-matches"
                  subject="custom roles"
                  description="Change the name or permission filter to see more roles."
                  clearFiltersAction={
                    <Button variant="outline" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  }
                />
              }
            />
          )}
        </>
      )}
      {editor?.action === 'inspect' ? (
        <CreateDrawer open title={editor.role.name} onClose={close}>
          <p>
            <IdentifierCopy label="role ID" value={editor.role.id} />
          </p>
          <h3>Permissions</h3>
          {editor.role.capabilities.length === 0 ? (
            <p>None</p>
          ) : (
            <ul>
              {editor.role.capabilities.map((key) => (
                <li key={key}>{capabilityLabel(key)}</li>
              ))}
            </ul>
          )}
        </CreateDrawer>
      ) : editor === null || authoring === undefined ? null : (
        <CreateDrawer
          open
          title={
            editor.action === 'create'
              ? 'New role'
              : editor.action === 'revise'
                ? 'Edit role'
                : 'Retire role'
          }
          onClose={close}
          busy={busy}
          dirty={unsaved}
        >
          <form
            className="flex flex-col gap-4"
            onSubmit={(event) => void submit(event)}
          >
            {editor.action === 'retire' ? (
              <p className={accessCopyClassName}>
                Retire {editor.role.name}? It will no longer be available for
                assignment.
              </p>
            ) : (
              <>
                <AccessField id="custom-role-name" label="Role name">
                  <Input
                    value={name}
                    required
                    disabled={busy}
                    onChange={(event) => setName(event.target.value)}
                  />
                </AccessField>
                {locked ? (
                  <p className={accessCopyClassName}>{inUseMessage}</p>
                ) : null}
                <AccessField
                  id="custom-role-permission-search"
                  label="Find a permission"
                >
                  <Input
                    type="search"
                    value={permissionSearch}
                    onChange={(event) =>
                      setPermissionSearch(event.currentTarget.value)
                    }
                  />
                </AccessField>
                <p role="status">
                  {selected.length} permission{selected.length === 1 ? '' : 's'}{' '}
                  selected
                </p>
                {visibleGroups.length === 0 ? (
                  <p>No permissions match this search.</p>
                ) : null}
                {visibleGroups.map(({ group, matching, keys }, index) => (
                  <details
                    key={group}
                    open={permissionNeedle !== '' || index === 0 || undefined}
                  >
                    <summary>
                      {group} ·{' '}
                      {keys.filter((key) => selected.includes(key)).length}{' '}
                      selected
                    </summary>
                    <fieldset
                      aria-label={group}
                      disabled={busy || locked}
                      className="mt-2 grid grid-cols-[repeat(auto-fit,minmax(min(100%,16rem),1fr))] gap-2"
                    >
                      {matching.map((key) => (
                        <div key={key} className="flex flex-col gap-1">
                          <label className="flex items-center gap-2">
                            <Checkbox
                              aria-label={capabilityLabel(key)}
                              checked={selected.includes(key)}
                              disabled={busy || locked}
                              onCheckedChange={(checked) => {
                                setSelected((current) =>
                                  checked
                                    ? [...current, key]
                                    : current.filter((entry) => entry !== key),
                                )
                              }}
                            />
                            {capabilityLabel(key)}
                          </label>
                          {requiredBy(key).length > 0 ? (
                            <p className="pl-6 text-xs text-ink-muted">
                              Requires:{' '}
                              {requiredBy(key).map(capabilityLabel).join(', ')}
                            </p>
                          ) : null}
                          {key === 'software.manage' ? (
                            <p className="pl-6 text-xs text-ink-muted">
                              Includes adding or changing Homebrew taps. Only
                              Owners and Admins can import profiles, manage
                              reusable data files or save declarations that
                              deliver code.
                            </p>
                          ) : null}
                        </div>
                      ))}
                    </fieldset>
                  </details>
                ))}
                <section aria-label="Role review" className="grid gap-2">
                  <h3>Role review</h3>
                  <FactList
                    items={[
                      {
                        label: 'Effective permissions',
                        value: selected.length === 0 ? 'None' : selected.length,
                      },
                      {
                        label: 'Device scope',
                        value: 'Set separately on each role assignment',
                      },
                      ...(editor.action === 'revise'
                        ? [
                            { label: 'Permissions added', value: added.length },
                            {
                              label: 'Permissions removed',
                              value: removed.length,
                            },
                          ]
                        : []),
                    ]}
                  />
                  {selected.length > 0 ? (
                    <details>
                      <summary>Review selected permissions</summary>
                      <ul className="list-disc pl-5">
                        {selected.map((key) => (
                          <li key={key}>{capabilityLabel(key)}</li>
                        ))}
                      </ul>
                    </details>
                  ) : null}
                </section>
                {missing.length > 0 ? (
                  <AccessMessage failed>
                    Also select: {missing.map(capabilityLabel).join(', ')}
                  </AccessMessage>
                ) : null}
              </>
            )}
            <div className={accessActionsClassName}>
              <Button type="submit" busy={busy} disabled={cannotSubmit}>
                {editor.action === 'retire'
                  ? 'Confirm retirement'
                  : 'Save role'}
              </Button>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={close}
              >
                Cancel
              </Button>
            </div>
            {error === null ? null : (
              <AccessMessage failed>{error}</AccessMessage>
            )}
          </form>
        </CreateDrawer>
      )}
    </AccessSection>
  )
}
