import { useEffect, useState, type FormEvent } from 'react'
import { Button, Input, NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { humanRoles, type AssignmentScope } from '../../auth-client'
import { editAssignments } from './access-api'
import {
  ScopeFields,
  fleetScope,
  deviceGroupScopeLabel,
} from './DeviceGroupScopeDialog'
import { CreateDrawer } from '../../components/create-drawer'
import { ConsoleAPIError } from '../../lib/console-api-error'
import type {
  AccessApiClient,
  AccessCustomRole,
  AccessUserPage,
  AssignableRole,
} from './access-api'
import {
  AccessField,
  AccessMessage,
  accessActionsClassName,
  accessCopyClassName,
} from './access-presentation'

type AssignState = 'idle' | 'submitting' | 'succeeded' | 'failed'
type AssignMode = 'email' | 'subject' | 'directory'

const customPrefix = 'custom:'

type DirectoryRead = {
  readonly revision: number
  readonly page: AccessUserPage | null
}

export function assignmentErrorMessage(
  error: unknown,
  canAssignPresets: boolean,
): string {
  if (error instanceof ConsoleAPIError && error.cause.kind === 'http-status') {
    if (error.cause.status === 409)
      return 'This person cannot be assigned. They may already hold a different assignment, be disabled, removed or reserved, or be managed by the directory. Nothing was changed.'
    if (error.cause.status === 403) {
      if (error.cause.code === 'step-up-required')
        return 'Choose Assign person again and confirm with your identity provider when asked. Nothing was changed.'
      return canAssignPresets
        ? 'This assignment was refused. Check your access and the selected role. Nothing was changed.'
        : 'This assignment was refused. An Admin can assign only Operator, Auditor, or a custom role whose capabilities they all hold. Nothing was changed.'
    }
    if (error.cause.status === 400)
      return 'The address, subject or role is not valid. Nothing was changed.'
  }
  return 'The console could not assign this person. No access changes were confirmed.'
}

/** Why the picker offers only presets to an Admin once custom roles have loaded. */
export function noAssignableRoleNote(
  canAssignPresets: boolean,
  rolesLoaded: boolean,
  assignableCount: number,
): string | null {
  if (canAssignPresets || !rolesLoaded || assignableCount > 0) return null
  return 'No custom role is available to you to assign. You can still choose Operator or Auditor.'
}

/**
 * Preset roles an Admin may assign: Operator and Auditor are within an Admin's
 * grants; Admin and Owner stay with the structural Owner.
 */
export function AssignUserPanel({
  canAssign,
  canAssignPresets,
  api,
  onAssigned,
}: {
  /** An Owner or Admin: may preassign a person. */
  readonly canAssign: boolean
  /** Owner may assign Admin, Operator and Auditor; Admin may assign Operator, Auditor and held custom roles. */
  readonly canAssignPresets: boolean
  readonly api: Pick<
    AccessApiClient,
    'assignUser' | 'listUsers' | 'setAssignments' | 'listCustomRoles'
  >
  readonly onAssigned: () => Promise<boolean>
}) {
  const [open, setOpen] = useState(false)
  const [mode, setMode] = useState<AssignMode>('email')
  const [identifier, setIdentifier] = useState('')
  const defaultChoice = canAssignPresets ? 'auditor' : ''
  const [choice, setChoice] = useState(defaultChoice)
  const [draftScope, setDraftScope] = useState<AssignmentScope>(fleetScope)
  const [customRoles, setCustomRoles] = useState<readonly AccessCustomRole[]>(
    [],
  )
  const [rolesLoaded, setRolesLoaded] = useState(false)
  const [state, setState] = useState<AssignState>('idle')
  const [message, setMessage] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [cursor, setCursor] = useState<string>()
  const [directoryRead, setDirectoryRead] = useState<DirectoryRead>()
  const [directoryRevision, setDirectoryRevision] = useState(0)
  const [selectedID, setSelectedID] = useState('')

  useEffect(() => {
    if (!canAssign) return
    let current = true
    void api.listCustomRoles().then(
      (roles) => {
        if (!current) return
        setCustomRoles(roles.filter((item) => item.assignableByMe))
        setRolesLoaded(true)
      },
      () => {
        if (current) setCustomRoles([])
      },
    )
    return () => {
      current = false
    }
  }, [api, canAssign])

  useEffect(() => {
    if (!canAssign || !open || mode !== 'directory') return
    let current = true
    const timer = setTimeout(() => {
      void api
        .listUsers({
          directory: 'active',
          state: 'active',
          search: query.trim(),
          cursor,
        })
        .then(
          (page) => {
            if (current) setDirectoryRead({ revision: directoryRevision, page })
          },
          () => {
            if (current)
              setDirectoryRead({ revision: directoryRevision, page: null })
          },
        )
    }, 250)
    return () => {
      current = false
      clearTimeout(timer)
    }
  }, [api, canAssign, cursor, directoryRevision, mode, open, query])

  const directory =
    directoryRead?.revision === directoryRevision ? directoryRead : undefined
  const people = directory?.page?.items ?? []
  const selected = people.find((person) => person.id === selectedID)
  const customChoice = choice.startsWith(customPrefix)
  const role = (customChoice ? '' : choice) as AssignableRole
  const customRoleId = customChoice ? choice.slice(customPrefix.length) : ''
  const scope = role === humanRoles.Admin ? fleetScope : draftScope
  const validTarget =
    mode === 'directory'
      ? !customChoice &&
        !selected?.assignments.some(
          (a) =>
            a.source === 'scim' || a.source === 'emergency' || a.role === role,
        ) &&
        selected?.lifecycle.changeRoleOptions.includes(role) === true
      : identifier.trim() !== '' && choice !== ''
  const busy = state === 'submitting'
  const roleNote = noAssignableRoleNote(
    canAssignPresets,
    rolesLoaded,
    customRoles.length,
  )

  function showDirectoryPage(nextCursor?: string) {
    setSelectedID('')
    setDraftScope(fleetScope)
    setCursor(nextCursor)
    setDirectoryRevision((previous) => previous + 1)
  }

  function closeDrawer() {
    if (busy) return
    setOpen(false)
    setMode('email')
    setIdentifier('')
    setChoice(defaultChoice)
    setQuery('')
    showDirectoryPage()
    setState('idle')
    setMessage(null)
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!canAssign || !open || busy || !validTarget) return
    setState('submitting')
    setMessage(null)
    try {
      if (mode === 'directory' && selected !== undefined) {
        await api.setAssignments(
          selected.id,
          selected.version,
          editAssignments(selected, undefined, { role, scope }),
        )
        showDirectoryPage(cursor)
        setMessage(
          'Role changed on the existing directory account. Directory group mappings can replace this role on the next sync.',
        )
      } else if (mode !== 'directory') {
        const value = identifier.trim()
        const target = mode === 'email' ? { email: value } : { subject: value }
        const result = await api.assignUser(
          customChoice
            ? { ...target, customRoleId, scope }
            : { ...target, role, scope },
        )
        setIdentifier('')
        setMessage(
          !result.created
            ? 'This person already holds this assignment. Nothing was changed.'
            : mode === 'email'
              ? 'Assignment pending. It takes effect only when the identity provider verifies this email at sign-in. No email was sent.'
              : 'Person assigned. They receive the role when they sign in through the identity provider.',
        )
      }
      setState('succeeded')
      await onAssigned().catch(() => false)
    } catch (error) {
      setState('failed')
      setMessage(assignmentErrorMessage(error, canAssignPresets))
    }
  }

  if (!canAssign) {
    return (
      <p className={accessCopyClassName}>
        Only an Owner or Admin can assign a person before they first sign in.
      </p>
    )
  }

  return (
    <>
      <Button size="sm" aria-haspopup="dialog" onClick={() => setOpen(true)}>
        Assign person
      </Button>
      <CreateDrawer
        open={open}
        title="Assign a person"
        onClose={closeDrawer}
        busy={busy}
        dirty={
          open &&
          (mode !== 'email' ||
            identifier.trim() !== '' ||
            selectedID !== '' ||
            draftScope.kind === 'groups' ||
            choice !== defaultChoice)
        }
      >
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => void submit(event)}
        >
          <AccessField id="access-assign-method" label="Find person by">
            <NativeSelect
              disabled={busy}
              value={mode}
              onChange={(event) => {
                const next = event.target.value as AssignMode
                setMode(next)
                if (next === 'directory' && customChoice)
                  setChoice(defaultChoice)
                setMessage(null)
                setIdentifier('')
                setQuery('')
                showDirectoryPage()
              }}
            >
              <NativeSelectOption value="email">
                Email address
              </NativeSelectOption>
              <NativeSelectOption value="directory">
                Directory person
              </NativeSelectOption>
              <NativeSelectOption value="subject">
                Identity-provider subject
              </NativeSelectOption>
            </NativeSelect>
          </AccessField>
          {mode === 'directory' ? (
            <>
              <AccessField
                id="access-assign-directory-search"
                label="Search directory"
                hint="Search active directory accounts by name or username."
              >
                <Input
                  type="search"
                  disabled={busy}
                  value={query}
                  onChange={(event) => {
                    setQuery(event.target.value)
                    showDirectoryPage()
                  }}
                />
              </AccessField>
              {directory === undefined ? (
                <p className={accessCopyClassName}>Loading directory people…</p>
              ) : directory.page === null ? (
                <div className={accessActionsClassName}>
                  <AccessMessage failed>
                    Could not read directory people.
                  </AccessMessage>
                  <Button
                    type="button"
                    onClick={() => showDirectoryPage(cursor)}
                  >
                    Retry
                  </Button>
                </div>
              ) : people.length === 0 ? (
                <p className={accessCopyClassName}>
                  No directory people match. Use email or subject if this person
                  is not yet provisioned.
                </p>
              ) : (
                <AccessField
                  id="access-assign-directory-person"
                  label="Directory person"
                  hint="Only accounts that allow a local role change can be assigned here."
                >
                  <NativeSelect
                    required
                    disabled={busy}
                    value={selectedID}
                    onChange={(event) => {
                      const id = event.target.value
                      setSelectedID(id)
                      setDraftScope(
                        people.find((person) => person.id === id)?.assignments
                          .length
                          ? { kind: 'groups', deviceGroupIds: [] }
                          : fleetScope,
                      )
                    }}
                  >
                    <NativeSelectOption value="">
                      Choose a person
                    </NativeSelectOption>
                    {people.map((person) => (
                      <NativeSelectOption value={person.id} key={person.id}>
                        {[person.displayName, person.directoryUsername]
                          .filter(Boolean)
                          .join(' · ') || person.id}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                </AccessField>
              )}
              <div className={accessActionsClassName}>
                {cursor === undefined ? null : (
                  <Button
                    type="button"
                    disabled={busy}
                    onClick={() => showDirectoryPage()}
                  >
                    First page
                  </Button>
                )}
                {directory?.page?.nextCursor ? (
                  <Button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      showDirectoryPage(directory.page?.nextCursor ?? undefined)
                    }
                  >
                    Next page
                  </Button>
                ) : null}
              </div>
            </>
          ) : (
            <AccessField
              id="access-assign-identifier"
              label={
                mode === 'email' ? 'Email address' : 'Identity-provider subject'
              }
              hint={
                mode === 'email'
                  ? 'The address the identity provider verifies at sign-in. Nothing is sent.'
                  : 'The exact subject the provider issues, even if it releases no email address.'
              }
            >
              <Input
                required
                type={mode === 'email' ? 'email' : 'text'}
                autoComplete="off"
                disabled={busy}
                maxLength={mode === 'subject' ? 255 : undefined}
                onChange={(event) => setIdentifier(event.target.value)}
                value={identifier}
              />
            </AccessField>
          )}
          <AccessField id="access-assign-role" label="Assigned role">
            <NativeSelect
              disabled={busy}
              onChange={(event) => setChoice(event.target.value)}
              value={choice}
            >
              {canAssignPresets ? null : (
                <NativeSelectOption value="">Choose a role</NativeSelectOption>
              )}
              {canAssignPresets ? (
                <NativeSelectOption value="admin">Admin</NativeSelectOption>
              ) : null}
              <NativeSelectOption value="operator">Operator</NativeSelectOption>
              <NativeSelectOption value="auditor">Auditor</NativeSelectOption>
              {mode === 'directory'
                ? null
                : customRoles.map((item) => (
                    <NativeSelectOption
                      value={customPrefix + item.id}
                      key={item.id}
                    >
                      {item.name}
                    </NativeSelectOption>
                  ))}
            </NativeSelect>
          </AccessField>
          {roleNote === null ? null : (
            <p className={accessCopyClassName}>{roleNote}</p>
          )}
          {role === humanRoles.Admin ? (
            <p className={accessCopyClassName}>Admin applies to all devices.</p>
          ) : (
            <ScopeFields
              scope={scope}
              onChange={setDraftScope}
              disabled={busy}
            />
          )}
          {selected?.lifecycle.disable.reasons.includes('directory-managed') ? (
            <p className={accessCopyClassName}>
              Manage this person’s role through directory group mappings.
            </p>
          ) : selected?.assignments.some((a) => a.role === role) ? (
            <p className={accessCopyClassName}>
              This person already holds that role.
            </p>
          ) : selected && validTarget ? (
            <p className={accessCopyClassName}>
              Add {role} ({deviceGroupScopeLabel(scope)}). Keep:{' '}
              {selected.assignments
                .map(
                  (a) =>
                    `${a.role ?? a.customRoleId} (${deviceGroupScopeLabel(a.scope, selected.deviceGroupScope)})`,
                )
                .join('; ') || 'No existing roles'}
              .
            </p>
          ) : null}
          <div className={accessActionsClassName}>
            <Button busy={busy} disabled={!validTarget} type="submit">
              {busy ? 'Assigning…' : 'Assign person'}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={closeDrawer}
            >
              Cancel
            </Button>
          </div>
          {message === null ? null : (
            <AccessMessage failed={state === 'failed'}>{message}</AccessMessage>
          )}
        </form>
      </CreateDrawer>
    </>
  )
}
