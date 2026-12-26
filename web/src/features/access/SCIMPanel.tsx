import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router'
import { humanRoles, type AssignmentScope } from '../../auth-client'
import {
  ScopeFields,
  deviceGroupScopeLabel,
  fleetScope,
  deviceGroupScopeChanged,
} from './DeviceGroupScopeDialog'
import { Button, Input, NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { Table, Timestamp, type TableColumn } from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  consoleHTTPStatusMessage,
} from '../../lib/console-api-error'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import {
  AccessDetails,
  AccessField,
  AccessMessage,
  AccessSection,
  accessActionsClassName,
  accessCopyClassName,
} from './access-presentation'
import {
  createSCIMClient,
  defaultSCIMRole,
  isSCIMRole,
  scimRoles,
  validSCIMGroupId,
  type SCIMGroup,
  type SCIMMapping,
  type SCIMPreview,
  type SCIMChoice,
  type MappingAssignment,
  type SCIMStatus,
} from './scim-api'

import type { CustomRole } from './access-api'

const api = createSCIMClient()
const rfc3339 = (value: string) => ({ kind: 'rfc3339' as const, value })

function roleLabel(role: string | null): string {
  if (role === null) return 'No console role'
  return isSCIMRole(role)
    ? role[0].toUpperCase() + role.slice(1)
    : 'Custom role'
}

function selectedRole(choice: SCIMChoice): string {
  return choice.role ? choice.role : choice.customRoleId
}

function mappingChoice(value: string, scope: AssignmentScope): SCIMChoice {
  return isSCIMRole(value)
    ? { role: value, scope: value === humanRoles.Admin ? fleetScope : scope }
    : { customRoleId: value, scope }
}

function RoleSelector({
  customRoles,
  label,
  value,
  disabled,
  onChange,
}: {
  readonly label: string
  readonly customRoles: readonly CustomRole[]
  readonly value: string
  readonly disabled: boolean
  readonly onChange: (role: string) => void
}) {
  return (
    <NativeSelect
      aria-label={label}
      value={value}
      disabled={disabled}
      onChange={(event) => {
        if (
          isSCIMRole(event.target.value) ||
          customRoles.some((role) => role.id === event.target.value)
        )
          onChange(event.target.value)
      }}
    >
      {!isSCIMRole(value) && !customRoles.some((role) => role.id === value) && (
        <NativeSelectOption disabled value={value}>
          {value}
        </NativeSelectOption>
      )}
      {customRoles.map(({ id, name }) => (
        <NativeSelectOption key={id} value={id}>
          {name} (custom)
        </NativeSelectOption>
      ))}
      {scimRoles.map((role) => (
        <NativeSelectOption key={role} value={role}>
          {roleLabel(role)}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  )
}

type StatusRead = {
  readonly status: SCIMStatus | null
  readonly failed: boolean
}

type MappingReview = {
  readonly mapping: SCIMMapping
  readonly name: string
  readonly preview: SCIMPreview
}

function accessLabel(
  { role, source, scope, customRoleId }: MappingAssignment,
  customRoles: readonly CustomRole[],
) {
  const origin =
    source === 'local'
      ? 'manual'
      : source === 'scim'
        ? 'directory'
        : (source ?? 'source unknown')
  return `${customRoles.find((r) => r.id === customRoleId)?.name ?? customRoleId ?? roleLabel(role ?? null)} (${origin}): ${deviceGroupScopeLabel(scope)}`
}

const changeColumns = (
  roles: readonly CustomRole[],
): readonly TableColumn<SCIMPreview['changes'][number]>[] => [
  {
    key: 'userName',
    header: 'Person',
    primary: true,
    render: (person) =>
      person.displayName
        ? `${person.displayName} (${person.userName})`
        : person.userName,
  },
  {
    key: 'active',
    header: 'State',
    render: (person) => (person.active ? 'Active' : 'Disabled'),
  },
  {
    key: 'currentAssignments',
    header: 'Current access',
    render: (person) =>
      person.currentAssignments.map((a) => accessLabel(a, roles)).join('; ') ||
      'No console role',
  },
  {
    key: 'nextAssignments',
    header: 'Access after saving',
    render: (person) =>
      person.nextAssignments.map((a) => accessLabel(a, roles)).join('; ') ||
      'No console role',
  },
]

const requestColumns: readonly TableColumn<SCIMStatus['requests'][number]>[] = [
  {
    key: 'resource',
    header: 'Resource',
    primary: true,
    render: ({ resource }) => resource,
  },
  { key: 'method', header: 'Method', render: ({ method }) => method },
  {
    key: 'status',
    header: 'Result',
    render: ({ status }) =>
      `${status < 400 ? 'Accepted' : status < 500 ? 'Refused' : 'Failed'} (${status})`,
  },
  {
    key: 'at',
    header: 'Completed',
    render: ({ at }) => <Timestamp value={rfc3339(at)} />,
  },
]

/** Owner-only setup and mapping review in Settings > Authentication. */
export function SCIMPanel({
  customRoles,
}: {
  readonly customRoles: readonly CustomRole[]
}) {
  const [read, setRead] = useState<StatusRead>({ status: null, failed: false })
  const [pending, setPending] = useState(false)
  const [rotation, setRotation] = useState(false)
  const [token, setToken] = useState<string | null>(null)
  const [draft, setDraft] = useState<SCIMMapping | null>(null)
  const [newId, setNewId] = useState('')
  const [newScope, setNewScope] = useState<AssignmentScope>(fleetScope)
  const [newRole, setNewRole] = useState<string>(defaultSCIMRole)
  const [review, setReview] = useState<MappingReview | null>(null)
  const [feedback, setFeedback] = useState<{
    readonly text: string
    readonly failed: boolean
  } | null>(null)
  const load = useCallback(
    (signal?: AbortSignal) =>
      api.status(signal).then(
        (status) => {
          if (!signal?.aborted) setRead({ status, failed: false })
        },
        (error: unknown) => {
          if (signal?.aborted) return
          const cause = error instanceof ConsoleAPIError ? error.cause : null
          if (
            cause?.kind === 'http-status' &&
            (cause.status === 401 || cause.status === 403)
          ) {
            setToken(null)
            setReview(null)
            setDraft(null)
            setRotation(false)
            setRead({ status: null, failed: true })
          } else {
            setRead((previous) => ({ ...previous, failed: true }))
          }
        },
      ),
    [],
  )
  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [load])

  async function run(intent: () => Promise<void>, failure: string) {
    setPending(true)
    setFeedback(null)
    try {
      await intent()
    } catch (error) {
      const cause = error instanceof ConsoleAPIError ? error.cause : null
      const detail =
        cause?.kind !== 'http-status'
          ? 'Refresh before trying again.'
          : cause.code === 'step-up-required' &&
              error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error, 'write')
            : consoleHTTPStatusMessage(cause.status, 'write')
      setFeedback({ text: `${failure} ${detail}`, failed: true })
    } finally {
      setPending(false)
    }
  }

  const status = read.status
  const editable =
    status?.connectionConfigured === true && !read.failed && !pending
  const refresh = () =>
    void run(async () => {
      setRotation(false)
      setReview(null)
      setDraft(null)
      await load()
    }, 'SCIM status could not be refreshed.')
  const reviewMapping = (mapping: SCIMMapping, name: string) => {
    setReview(null)
    void run(async () => {
      const preview = await api.preview(mapping)
      setReview({ mapping, name, preview })
    }, 'The mapping could not be reviewed.')
  }
  const groupColumns: readonly TableColumn<SCIMGroup>[] = [
    {
      key: 'displayName',
      header: 'Directory group',
      primary: true,
      render: (group) => (
        <>
          <span>{group.displayName ?? 'Awaiting directory push'}</span>
          <span className="block text-sm text-ink-muted">
            {group.externalGroupId}
          </span>
        </>
      ),
    },
    {
      key: 'memberCount',
      header: 'Members',
      render: (group) =>
        group.displayName === null ? 'Not reported' : group.memberCount,
    },
    {
      key: 'lastPushedAt',
      header: 'Last pushed',
      render: (group) =>
        group.lastPushedAt === null ? (
          'Not yet pushed'
        ) : (
          <Timestamp value={rfc3339(group.lastPushedAt)} />
        ),
    },
    {
      key: 'role',
      header: 'Console role',
      render: (group) => {
        const id = group.externalGroupId
        const editing = draft?.externalGroupId === id
        const current = selectedRole(group)
        const proposed = editing ? selectedRole(draft) : current
        const scope =
          proposed === humanRoles.Admin
            ? fleetScope
            : editing
              ? draft.scope
              : group.scope
        const edit = (role: string, nextScope: AssignmentScope) => {
          // Keep the selected groups if the editor switches away from Admin.
          setDraft({
            externalGroupId: id,
            ...mappingChoice(role, nextScope),
            scope: nextScope,
          })
          setReview(null)
        }
        const name = group.displayName ?? id
        return (
          <div className={accessActionsClassName}>
            <RoleSelector
              customRoles={customRoles}
              label={`Console role for ${name}`}
              value={proposed}
              disabled={!editable || !validSCIMGroupId(id)}
              onChange={(role) =>
                edit(role, editing ? draft.scope : group.scope)
              }
            />
            {proposed === humanRoles.Admin ? (
              'All devices'
            ) : editing ? (
              <ScopeFields
                scope={scope}
                disabled={!editable}
                onChange={(value) => edit(proposed, value)}
              />
            ) : (
              <Button
                variant="outline"
                size="sm"
                disabled={!editable || !validSCIMGroupId(id)}
                onClick={() => edit(proposed, scope)}
              >
                Edit scope: {deviceGroupScopeLabel(scope)}
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              disabled={
                !editable ||
                (proposed === current &&
                  !deviceGroupScopeChanged(group.scope, scope))
              }
              onClick={() =>
                reviewMapping(
                  { externalGroupId: id, ...mappingChoice(proposed, scope) },
                  name,
                )
              }
            >
              Review mapping
            </Button>
          </div>
        )
      },
    },
  ]

  return (
    <AccessSection
      title="SCIM provisioning"
      label="SCIM provisioning"
      actions={
        <Button
          variant="outline"
          size="sm"
          disabled={pending}
          onClick={refresh}
        >
          Refresh SCIM
        </Button>
      }
    >
      <p className={accessCopyClassName}>
        <DocumentationLink href={connectorGuideHrefs.directoryProvisioning}>
          Directory provisioning guide
        </DocumentationLink>
        {' · '}
        <Link to="/settings/people?tab=release-gains" className="underline">
          Review projected access gains
        </Link>
      </p>
      {read.failed ? (
        <AccessMessage failed>
          {status === null
            ? 'SCIM status could not be read. Refresh to try again.'
            : 'The SCIM refresh failed. Showing the last read; changes are unavailable until a refresh succeeds.'}
        </AccessMessage>
      ) : null}
      {status === null ? (
        !read.failed ? (
          <p role="status" className={accessCopyClassName}>
            Reading SCIM status…
          </p>
        ) : null
      ) : (
        <>
          <AccessDetails
            rows={[
              ['SCIM base address', <code key="base">{status.baseUrl}</code>],
              [
                'Bearer',
                status.bearerCreatedAt === null ? 'Not issued' : 'Issued',
              ],
              [
                'Bearer created',
                status.bearerCreatedAt === null ? (
                  'Not yet issued'
                ) : (
                  <Timestamp
                    key="created"
                    value={rfc3339(status.bearerCreatedAt)}
                  />
                ),
              ],
              [
                'Last verified request',
                status.lastRequestAt === null ? (
                  'None recorded on this server'
                ) : (
                  <Timestamp key="last" value={rfc3339(status.lastRequestAt)} />
                ),
              ],
              [
                'Status read',
                <Timestamp key="read" value={rfc3339(status.observedAt)} />,
              ],
            ]}
          />
          {!status.connectionConfigured ? (
            <p className={accessCopyClassName}>
              The deployment must configure the identity-provider connection
              before you can set up SCIM.{' '}
              <DocumentationLink href={connectorGuideHrefs.identityProvider}>
                Identity-provider setup instructions
              </DocumentationLink>
            </p>
          ) : null}
          {token !== null ? (
            <section
              aria-label="New SCIM bearer"
              className="flex min-w-0 flex-col gap-2"
            >
              <p className={accessCopyClassName}>
                Copy this bearer to your directory provider now. BrewMDM shows
                it only once.
              </p>
              <code className="[overflow-wrap:anywhere]">{token}</code>
              <div>
                <Button variant="outline" onClick={() => setToken(null)}>
                  Hide bearer
                </Button>
              </div>
            </section>
          ) : rotation ? (
            <div className="flex flex-col gap-2">
              <p className={accessCopyClassName}>
                {status.bearerCreatedAt === null
                  ? 'Generate a bearer for the directory provider to present to BrewMDM.'
                  : 'The previous bearer stops working immediately. Update your directory provider as soon as you have the replacement.'}
              </p>
              <div className={accessActionsClassName}>
                <Button
                  disabled={!editable}
                  onClick={() =>
                    void run(async () => {
                      setToken(await api.rotate())
                      setRotation(false)
                      await load()
                    }, 'The bearer rotation was not confirmed.')
                  }
                >
                  Confirm bearer change
                </Button>
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() => setRotation(false)}
                >
                  Cancel bearer change
                </Button>
              </div>
            </div>
          ) : (
            <div>
              <Button
                variant="outline"
                disabled={!editable}
                onClick={() => setRotation(true)}
              >
                {status.bearerCreatedAt === null
                  ? 'Generate bearer'
                  : 'Rotate bearer'}
              </Button>
            </div>
          )}
          <h3 className="m-0 font-semibold text-ink">Group-to-role mappings</h3>
          <p className={accessCopyClassName}>
            Set a role for the exact external group ID before pushing the group
            from your directory. Each matching group on the active connection
            counts. Groups granting the same role combine their device scopes.
            All devices overrides limits for that role only. Directory roles
            replace manual roles. Losing the last mapping leaves no console
            access.
          </p>
          <form
            className={accessActionsClassName}
            onSubmit={(event) => {
              event.preventDefault()
              if (
                !editable ||
                !validSCIMGroupId(newId) ||
                status.groups.some((group) => group.externalGroupId === newId)
              )
                return
              reviewMapping(
                {
                  externalGroupId: newId,
                  ...mappingChoice(newRole, newScope),
                },
                newId,
              )
            }}
          >
            <AccessField id="scim-group-id" label="New external group ID">
              <Input
                required
                disabled={!editable}
                value={newId}
                onChange={(event) => {
                  setNewId(event.target.value)
                  setReview(null)
                }}
              />
            </AccessField>
            <RoleSelector
              customRoles={customRoles}
              label="Console role for new group"
              value={newRole}
              disabled={!editable}
              onChange={(role) => {
                setNewRole(role)
                setReview(null)
              }}
            />
            {newRole === humanRoles.Admin ? (
              <p>Admin applies to all devices.</p>
            ) : (
              <ScopeFields
                scope={newScope}
                disabled={!editable}
                onChange={(scope) => {
                  setReview(null)
                  setNewScope(scope)
                }}
              />
            )}
            <Button
              type="submit"
              variant="outline"
              disabled={
                !editable ||
                !validSCIMGroupId(newId) ||
                status.groups.some((group) => group.externalGroupId === newId)
              }
            >
              Review new mapping
            </Button>
          </form>
          <Table
            caption="Directory groups"
            columns={groupColumns}
            rows={status.groups}
            rowKey={(group) => group.externalGroupId}
            empty="No directory groups or mappings yet."
          />
          {review === null ? null : (
            <section
              aria-label="Mapping impact"
              className="flex flex-col gap-2 border border-border p-3"
            >
              <h3 className="m-0 font-semibold text-ink">
                Review {review.name} as{' '}
                {customRoles.find((r) => r.id === review.mapping.customRoleId)
                  ?.name ??
                  review.mapping.customRoleId ??
                  roleLabel(review.mapping.role ?? null)}
              </h3>
              <p className={accessCopyClassName}>
                Preview from current directory membership as of{' '}
                <Timestamp value={rfc3339(review.preview.observedAt)} />. Scope:{' '}
                {deviceGroupScopeLabel(review.mapping.scope)}. Directory
                mappings can replace manual assignments and remove permissions.
              </p>
              <Table
                caption="People whose access would change"
                columns={changeColumns(customRoles)}
                rows={review.preview.changes}
                rowKey={(person) => person.userId}
                empty="No member’s access would change."
              />
              <div className={accessActionsClassName}>
                <Button
                  disabled={!editable}
                  onClick={() =>
                    void run(async () => {
                      setReview(null)
                      await api.save(review.mapping, review.preview.version)
                      setDraft(null)
                      if (newId === review.mapping.externalGroupId) setNewId('')
                      setFeedback({
                        text: 'Group mapping saved.',
                        failed: false,
                      })
                      await load()
                    }, 'The mapping save was not confirmed.')
                  }
                >
                  Save mapping
                </Button>
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() => setReview(null)}
                >
                  Cancel review
                </Button>
              </div>
            </section>
          )}
          <h3 className="m-0 font-semibold text-ink">
            Recent directory requests
          </h3>
          <p className={accessCopyClassName}>
            Requests verified with a SCIM bearer on this server since it
            started, newest first. Requests without a valid bearer cannot be
            attributed to your directory.
          </p>
          {status.lastUnverifiedAt === null ? null : (
            <p className={accessCopyClassName}>
              Last request refused for missing or invalid bearer (401):{' '}
              <Timestamp value={rfc3339(status.lastUnverifiedAt)} />
            </p>
          )}
          <Table
            caption="Recent SCIM requests"
            columns={requestColumns}
            rows={status.requests}
            rowKey={(request) =>
              `${request.at}:${request.method}:${request.resource}:${request.status}`
            }
            empty="No verified directory requests recorded on this server."
          />
        </>
      )}
      {feedback === null ? null : (
        <AccessMessage failed={feedback.failed}>{feedback.text}</AccessMessage>
      )}
    </AccessSection>
  )
}
