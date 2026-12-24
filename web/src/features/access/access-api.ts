import { type HumanRole } from '../../auth-client'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type LifecycleReason =
  | 'self'
  | 'protected-role'
  | 'last-active-owner'
  | 'last-native-owner'
  | 'emergency-owner'
  | 'invalid-state'
  | 'no-retained-authority'
  | 'removed'
export type LifecycleDecision = {
  readonly allowed: boolean
  readonly reasons: readonly LifecycleReason[]
}
type SignInMethod = 'passkey' | 'development' | 'email' | 'sso'
/** A user's role: a built-in role, or a custom role held through an assignment. */
export type AccessUserRole = HumanRole | 'custom'
/** How the current role was set. null is a role that predates provenance. */
export type RoleSource = 'local' | 'scim' | 'jit' | 'emergency'

/** One device group assigned to a person's device-group scope (#2927). */
export type DeviceGroupScopeGroup = {
  readonly id: string
  readonly name: string
}

export type AccessUser = {
  readonly protectedOwner: boolean
  readonly ownerProtectionReasons: readonly LifecycleReason[]
  readonly deviceGroupScope?: readonly DeviceGroupScopeGroup[]
  readonly deviceGroupScopeEditable?: true
  readonly lifecycle: {
    readonly changeRoleOptions: readonly HumanRole[]
    readonly disable: LifecycleDecision
    readonly remove: LifecycleDecision
    readonly reinstate: LifecycleDecision
  }
  readonly lastSignInMethod: SignInMethod | null
  readonly id: string
  readonly displayName: string | null
  readonly ssoProfile: {
    readonly name: string | null
    readonly email: string | null
    readonly recordedAt: string
  } | null
  readonly email: string | null
  readonly pendingEmail?: string
  readonly directoryUsername?: string
  readonly signInMethods: readonly SignInMethod[]
  readonly lastSignInAt: string | null
  // null is a person with no console role, such as a directory user whose
  // groups map to none.
  readonly role: AccessUserRole | null
  readonly roleSource: RoleSource | null
  // The directory provisions this person, so it can reinstate a Disable.
  readonly directoryManaged: boolean
  readonly customRoleId: string | null
  readonly customRoleName: string | null
  readonly state: 'active' | 'disabled'
  readonly createdAt: string
  readonly disabledAt: string | null
  // The terminal tombstone an Access Remove leaves; never reinstated.
  readonly removedAt: string | null
}

/** A role an Owner may preassign: every preset except Owner. */
export type AssignableRole = Exclude<HumanRole, 'owner'>

export type AccessAssignment = (
  | { readonly subject: string; readonly email?: never }
  | { readonly email: string; readonly subject?: never }
) &
  (
    | { readonly role: AssignableRole; readonly customRoleId?: never }
    | { readonly customRoleId: string; readonly role?: never }
  )

/** One lifecycle change to an existing person. A custom role is named by ID. */
export type AccessUserMutation =
  | { readonly action: 'change-role'; readonly role: HumanRole }
  | { readonly action: 'change-role'; readonly customRoleId: string }
  | { readonly action: 'disable' | 'reinstate' | 'remove' }

export type CustomRoleVersion = {
  readonly id: string
  readonly revision: number
}

export type CustomRoleDefinition = {
  readonly name: string
  readonly capabilities: readonly string[]
}

export type CustomRole = CustomRoleVersion & CustomRoleDefinition

export type CustomRoleCatalogue = {
  readonly items: readonly CustomRole[]
  readonly grantable: readonly string[]
}

export type AccessAssignmentResult = {
  // false when an identical live local assignment already existed.
  readonly created: boolean
  readonly userId: string
  readonly role: AssignableRole | null
  readonly customRoleId: string | null
}

/** A live custom role; assignableByMe is the server's reading of the caller's own authority. */
export type AccessCustomRole = {
  readonly id: string
  readonly name: string
  readonly revision: number
  readonly capabilities: readonly string[]
  readonly assignableByMe: boolean
}

/** The just-in-time admission policy; revision is the update precondition. */
export type AdmissionPolicy = {
  readonly jitEnabled: boolean
  readonly revision: number
}

export type AdmissionUpdate = {
  readonly jitEnabled: boolean
  readonly expectedRevision: number
  // The administrator's confirmation that the identity provider restricts
  // who is assigned this application. Required to enable just-in-time access.
  readonly providerAssignmentRestricted: boolean
}

export type AccessPage<T> = {
  readonly items: readonly T[]
  readonly nextCursor: string | null
}

export type RoleCapabilitySet = {
  readonly role: HumanRole
  // Display-only server catalogue; never used to grant session permissions.
  readonly capabilities: readonly string[]
}

export type AccessUserPage = AccessPage<AccessUser> & {
  readonly roleCapabilities: readonly RoleCapabilitySet[]
}

export type AccessSortDirection = 'asc' | 'desc'
export type UserSort = 'createdAt'
export type UserListQuery = {
  readonly cursor?: string
  readonly role?: HumanRole
  readonly state?: AccessUser['state']
  readonly directory?: 'active'
  readonly search?: string
  readonly sort?: UserSort
  readonly direction?: AccessSortDirection
}

export function accessQueriesFromSearchParams(parameters: URLSearchParams): {
  readonly users: UserListQuery
} {
  const userRole = parameters.get('usersRole')
  const userSort = parameters.get('usersSort')
  const userDirection = parameters.get('usersDirection')
  const userState = parameters.get('usersState')
  return {
    users: {
      ...(parameters.get('usersSearch')
        ? { search: parameters.get('usersSearch') ?? undefined }
        : {}),
      ...(isHumanRole(userRole) ? { role: userRole } : {}),
      ...(userState === 'active' || userState === 'disabled'
        ? { state: userState }
        : {}),
      sort: userSort === 'createdAt' ? userSort : 'createdAt',
      direction:
        userDirection === 'asc' || userDirection === 'desc'
          ? userDirection
          : 'desc',
    },
  }
}

export function accessQueriesToSearchParams(queries: {
  readonly users: UserListQuery
}): URLSearchParams {
  const parameters = new URLSearchParams()
  const entries: readonly (readonly [string, string | undefined])[] = [
    ['usersSearch', queries.users.search],
    ['usersRole', queries.users.role],
    ['usersState', queries.users.state],
    ['usersSort', queries.users.sort],
    ['usersDirection', queries.users.direction],
  ]
  for (const [key, value] of entries)
    if (value !== undefined && value !== '') parameters.set(key, value)
  return parameters
}

export type AccessApiClient = {
  listUsers(query?: UserListQuery): Promise<AccessUserPage>
  listCustomRoles(): Promise<readonly AccessCustomRole[]>
  mutateUser(userId: string, input: AccessUserMutation): Promise<void>
  setDeviceGroupScope(
    userId: string,
    deviceGroupIds: readonly string[] | null,
  ): Promise<void>
  assignUser(input: AccessAssignment): Promise<AccessAssignmentResult>
  listCustomRoleCatalogue(): Promise<CustomRoleCatalogue>
  saveCustomRole(
    input: CustomRoleDefinition,
    version?: CustomRoleVersion,
  ): Promise<CustomRoleVersion>
  retireCustomRole(version: CustomRoleVersion): Promise<CustomRoleVersion>
  getAdmission(): Promise<AdmissionPolicy>
  setAdmission(input: AdmissionUpdate): Promise<AdmissionPolicy>
}

export type AccessApiOptions = {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
}

/**
 * The Access projections intentionally contain lifecycle metadata only.
 */
export function createAccessApiClient(
  options: AccessApiOptions = {},
): AccessApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)

  async function request(path: string): Promise<unknown> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)

    let response: Response
    try {
      response = await requestFetch(path, {
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': csrf },
        redirect: 'error',
      })
    } catch (error) {
      const apiError = ConsoleAPIError.fromTransportFailure(error)
      if (apiError === null) throw error
      throw apiError
    }
    if (response.status !== 200)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    if (!response.headers.get('Content-Type')?.startsWith('application/json'))
      throw ConsoleAPIError.invalidResponse()
    try {
      return await response.json()
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  async function putDeviceGroupScope(
    userId: string,
    deviceGroupIds: readonly string[] | null,
  ): Promise<void> {
    if (
      !isUUID(userId) ||
      (deviceGroupIds !== null &&
        (deviceGroupIds.length === 0 ||
          !deviceGroupIds.every(isUUID) ||
          new Set(deviceGroupIds).size !== deviceGroupIds.length))
    )
      throw ConsoleAPIError.invalidResponse()
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await requestFetch(
        `/api/v1/access/users/${userId}/device-group-scope`,
        {
          method: 'PUT',
          credentials: 'same-origin',
          redirect: 'error',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
          body: JSON.stringify({ deviceGroupIds }),
        },
      )
    } catch (error) {
      const apiError = ConsoleAPIError.fromTransportFailure(error)
      if (apiError === null) throw error
      throw apiError
    }
    if (response.status !== 204)
      throw await ConsoleAPIError.fromHTTPResponse(response)
  }

  async function patchUser(
    userId: string,
    input: AccessUserMutation,
  ): Promise<void> {
    if (
      !isUUID(userId) ||
      ('customRoleId' in input && !isUUID(input.customRoleId))
    )
      throw ConsoleAPIError.invalidResponse()
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await requestFetch(`/api/v1/access/users/${userId}`, {
        method: 'PATCH',
        credentials: 'same-origin',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify(input),
      })
    } catch (error) {
      const apiError = ConsoleAPIError.fromTransportFailure(error)
      if (apiError === null) throw error
      throw apiError
    }
    if (response.status !== 204)
      throw await ConsoleAPIError.fromHTTPResponse(response)
  }

  // A JSON mutation that answers with a JSON body (an assignment or a policy).
  async function sendJSON(
    path: string,
    method: 'POST' | 'PUT',
    input: unknown,
    accepted: readonly number[],
  ): Promise<{ readonly status: number; readonly body: unknown }> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        credentials: 'same-origin',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify(input),
      })
    } catch (error) {
      const apiError = ConsoleAPIError.fromTransportFailure(error)
      if (apiError === null) throw error
      throw apiError
    }
    if (!accepted.includes(response.status))
      throw await ConsoleAPIError.fromHTTPResponse(response)
    if (!response.headers.get('Content-Type')?.startsWith('application/json'))
      throw ConsoleAPIError.invalidResponse()
    try {
      return { status: response.status, body: await response.json() }
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  return {
    async listCustomRoleCatalogue() {
      return parseCustomRoleCatalogue(await request(customRolesPath))
    },
    async saveCustomRole(input, version) {
      const outcome =
        version === undefined
          ? await sendJSON(customRolesPath, 'POST', input, [201])
          : await sendJSON(
              customRolePath(version, 'revise'),
              'POST',
              { ...input, expectedRevision: version.revision },
              [200],
            )
      return parseCustomRoleVersion(
        exactRecord(outcome.body, ['id', 'revision']),
      )
    },
    async retireCustomRole(version) {
      const outcome = await sendJSON(
        customRolePath(version, 'retire'),
        'POST',
        { expectedRevision: version.revision },
        [200],
      )
      return parseCustomRoleVersion(
        exactRecord(outcome.body, ['id', 'revision']),
      )
    },
    async assignUser(input) {
      const outcome = await sendJSON(
        '/api/v1/access/users',
        'POST',
        input,
        [200, 201],
      )
      return parseAssignment(outcome.body, outcome.status === 201)
    },
    async getAdmission() {
      return parseAdmission(await request('/api/v1/oidc/admission'))
    },
    async setAdmission(input) {
      const outcome = await sendJSON(
        '/api/v1/oidc/admission',
        'PUT',
        input,
        [200],
      )
      return parseAdmission(outcome.body)
    },
    async listUsers(query = {}) {
      return parseUserPage(
        await request(
          withQuery('/api/v1/access/users', accessWireQuery(query)),
        ),
      )
    },
    async listCustomRoles() {
      return parseCustomRoles(await request('/api/v1/access/roles'))
    },
    mutateUser: patchUser,
    setDeviceGroupScope: putDeviceGroupScope,
  }
}

const customRolesPath = '/api/v1/access/custom-roles'

function customRolePath(
  version: CustomRoleVersion,
  action: 'revise' | 'retire',
): string {
  parseCustomRoleVersion(version)
  return `${customRolesPath}/${version.id}/${action}`
}

function parseCustomRoleVersion({
  id,
  revision,
}: Record<string, unknown>): CustomRoleVersion {
  if (
    typeof id !== 'string' ||
    !isUUID(id) ||
    typeof revision !== 'number' ||
    !Number.isSafeInteger(revision) ||
    revision < 1
  )
    throw ConsoleAPIError.invalidResponse()
  return { id, revision }
}

function customRoleCapabilities(value: unknown): readonly string[] {
  if (
    !Array.isArray(value) ||
    !value.every(isCatalogueCapability) ||
    new Set(value).size !== value.length
  )
    throw ConsoleAPIError.invalidResponse()
  return value
}

function parseCustomRoleCatalogue(value: unknown): CustomRoleCatalogue {
  const { items, grantable: rawGrantable } = exactRecord(value, [
    'items',
    'grantable',
  ])
  const grantable = customRoleCapabilities(rawGrantable)
  const bound = new Set(grantable)
  if (!Array.isArray(items)) throw ConsoleAPIError.invalidResponse()
  const definitions = items.map((item) => {
    const row = exactRecord(item, ['id', 'revision', 'name', 'capabilities'])
    const capabilities = customRoleCapabilities(row.capabilities)
    if (
      typeof row.name !== 'string' ||
      row.name.trim() === '' ||
      !capabilities.every((entry) => bound.has(entry))
    )
      throw ConsoleAPIError.invalidResponse()
    return { ...parseCustomRoleVersion(row), name: row.name, capabilities }
  })
  if (new Set(definitions.map(({ id }) => id)).size !== definitions.length)
    throw ConsoleAPIError.invalidResponse()
  return { items: definitions, grantable }
}

function parseUserPage(value: unknown): AccessUserPage {
  const record = exactRecord(value, ['items', 'nextCursor', 'roleCapabilities'])
  if (
    !Array.isArray(record.items) ||
    !(record.nextCursor === null || typeof record.nextCursor === 'string') ||
    !Array.isArray(record.roleCapabilities)
  )
    throw ConsoleAPIError.invalidResponse()
  const roleCapabilities = record.roleCapabilities.map((entry) => {
    const set = exactRecord(entry, ['role', 'capabilities'])
    if (
      !isHumanRole(set.role) ||
      !Array.isArray(set.capabilities) ||
      !set.capabilities.every(isCatalogueCapability) ||
      new Set(set.capabilities).size !== set.capabilities.length
    )
      throw ConsoleAPIError.invalidResponse()
    return set as RoleCapabilitySet
  })
  if (
    roleCapabilities.length !== 4 ||
    new Set(roleCapabilities.map((entry) => entry.role)).size !== 4
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    items: record.items.map(parseUser),
    nextCursor: record.nextCursor,
    roleCapabilities,
  }
}

function parseCustomRoles(value: unknown): AccessCustomRole[] {
  const record = exactRecord(value, ['items'])
  if (!Array.isArray(record.items)) throw ConsoleAPIError.invalidResponse()
  return record.items.map((entry) => {
    const role = exactRecord(entry, [
      'id',
      'name',
      'revision',
      'capabilities',
      'assignableByMe',
    ])
    if (
      !isUUID(role.id) ||
      typeof role.name !== 'string' ||
      role.name === '' ||
      typeof role.revision !== 'number' ||
      !Number.isSafeInteger(role.revision) ||
      role.revision < 1 ||
      !Array.isArray(role.capabilities) ||
      !role.capabilities.every((item) => typeof item === 'string') ||
      typeof role.assignableByMe !== 'boolean'
    )
      throw ConsoleAPIError.invalidResponse()
    return role as AccessCustomRole
  })
}

export function accessWireQuery<T extends { search?: string }>(query: T): T {
  const search = query.search?.trim()
  return { ...query, search: search || undefined }
}

function withQuery(path: string, query: object): string {
  const parameters = new URLSearchParams()
  for (const [key, value] of Object.entries(query))
    if (value !== undefined) parameters.set(key, value)
  return parameters.size === 0 ? path : `${path}?${parameters}`
}

const lifecycleReasons = [
  'self',
  'protected-role',
  'last-active-owner',
  'last-native-owner',
  'emergency-owner',
  'invalid-state',
  'no-retained-authority',
  'removed',
] as const
function validReasons(value: unknown): value is readonly LifecycleReason[] {
  return (
    Array.isArray(value) &&
    value.every((reason) => lifecycleReasons.includes(reason)) &&
    new Set(value).size === value.length &&
    value.every(
      (reason, index) =>
        index === 0 ||
        lifecycleReasons.indexOf(value[index - 1]) <
          lifecycleReasons.indexOf(reason),
    )
  )
}
function parseDecision(value: unknown): LifecycleDecision {
  const record = exactRecord(value, ['allowed', 'reasons'])
  if (
    typeof record.allowed !== 'boolean' ||
    !validReasons(record.reasons) ||
    record.allowed !== (record.reasons.length === 0)
  )
    throw ConsoleAPIError.invalidResponse()
  return record as LifecycleDecision
}
function isSignInMethod(value: unknown): value is SignInMethod {
  return (
    value === 'passkey' ||
    value === 'development' ||
    value === 'email' ||
    value === 'sso'
  )
}

function validateSSOProfile(value: unknown): void {
  if (value === null) return
  const profile = exactRecord(value, ['name', 'email', 'recordedAt'])
  if (
    !(profile.name === null || typeof profile.name === 'string') ||
    !(profile.email === null || typeof profile.email === 'string') ||
    !isTimestamp(profile.recordedAt)
  )
    throw ConsoleAPIError.invalidResponse()
}

function validateDeviceGroupScope(value: unknown): void {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  for (const entry of value) {
    const group = exactRecord(entry, ['id', 'name'])
    if (
      !isUUID(group.id) ||
      typeof group.name !== 'string' ||
      group.name.trim() === '' ||
      seen.has(group.id)
    )
      throw ConsoleAPIError.invalidResponse()
    seen.add(group.id)
  }
}

function parseUser(value: unknown): AccessUser {
  const record = exactRecord(
    value,
    [
      'id',
      'displayName',
      'email',
      'ssoProfile',
      'signInMethods',
      'lastSignInAt',
      'lastSignInMethod',
      'protectedOwner',
      'ownerProtectionReasons',
      'lifecycle',
      'role',
      'roleSource',
      'directoryManaged',
      'customRoleId',
      'customRoleName',
      'removedAt',
      'state',
      'createdAt',
      'disabledAt',
    ],
    [
      'pendingEmail',
      'directoryUsername',
      'deviceGroupScope',
      'deviceGroupScopeEditable',
    ],
  )
  if (
    !isUUID(record.id) ||
    ('pendingEmail' in record && typeof record.pendingEmail !== 'string') ||
    ('directoryUsername' in record &&
      typeof record.directoryUsername !== 'string') ||
    ('deviceGroupScopeEditable' in record &&
      record.deviceGroupScopeEditable !== true) ||
    !(record.displayName === null || typeof record.displayName === 'string') ||
    !(record.email === null || typeof record.email === 'string') ||
    !Array.isArray(record.signInMethods) ||
    !record.signInMethods.every(isSignInMethod) ||
    new Set(record.signInMethods).size !== record.signInMethods.length ||
    !(record.lastSignInAt === null || isTimestamp(record.lastSignInAt)) ||
    !(
      record.lastSignInMethod === null ||
      isSignInMethod(record.lastSignInMethod)
    ) ||
    typeof record.protectedOwner !== 'boolean' ||
    !validReasons(record.ownerProtectionReasons) ||
    record.ownerProtectionReasons.some(
      (reason) =>
        reason !== 'last-active-owner' &&
        reason !== 'last-native-owner' &&
        reason !== 'emergency-owner',
    ) ||
    record.protectedOwner !== record.ownerProtectionReasons.length > 0 ||
    !(
      record.role === null ||
      isHumanRole(record.role) ||
      record.role === 'custom'
    ) ||
    !(record.roleSource === null || isRoleSource(record.roleSource)) ||
    typeof record.directoryManaged !== 'boolean' ||
    !(record.customRoleId === null || isUUID(record.customRoleId)) ||
    !(
      record.customRoleName === null ||
      typeof record.customRoleName === 'string'
    ) ||
    !(record.removedAt === null || isTimestamp(record.removedAt)) ||
    (record.state !== 'active' && record.state !== 'disabled') ||
    !isTimestamp(record.createdAt) ||
    !(record.disabledAt === null || isTimestamp(record.disabledAt))
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  validateSSOProfile(record.ssoProfile)
  if ('deviceGroupScope' in record)
    validateDeviceGroupScope(record.deviceGroupScope)
  if ((record.state === 'disabled') !== (record.disabledAt !== null))
    throw ConsoleAPIError.invalidResponse()
  // A custom role is held with its ID and name; a tombstone is a disabled user.
  if (
    (record.role === 'custom') !== (record.customRoleId !== null) ||
    (record.customRoleId === null) !== (record.customRoleName === null) ||
    (record.removedAt !== null && record.state !== 'disabled')
  )
    throw ConsoleAPIError.invalidResponse()
  const lifecycle = exactRecord(record.lifecycle, [
    'changeRoleOptions',
    'disable',
    'remove',
    'reinstate',
  ])
  if (
    !Array.isArray(lifecycle.changeRoleOptions) ||
    !lifecycle.changeRoleOptions.every(
      (role) => isHumanRole(role) && role !== record.role,
    ) ||
    new Set(lifecycle.changeRoleOptions).size !==
      lifecycle.changeRoleOptions.length ||
    (record.protectedOwner &&
      (record.role !== 'owner' ||
        record.state !== 'active' ||
        lifecycle.changeRoleOptions.length !== 0))
  )
    throw ConsoleAPIError.invalidResponse()
  const disable = parseDecision(lifecycle.disable)
  const remove = parseDecision(lifecycle.remove)
  const reinstate = parseDecision(lifecycle.reinstate)
  for (const reason of record.ownerProtectionReasons as LifecycleReason[]) {
    if (!disable.reasons.includes(reason) || !remove.reasons.includes(reason))
      throw ConsoleAPIError.invalidResponse()
  }
  if (
    (record.lastSignInAt === null && record.lastSignInMethod !== null) ||
    ([disable, remove, reinstate].some((decision) =>
      decision.reasons.includes('self'),
    ) &&
      (lifecycle.changeRoleOptions.length !== 0 ||
        disable.allowed ||
        remove.allowed ||
        reinstate.allowed))
  )
    throw ConsoleAPIError.invalidResponse()
  return record as AccessUser
}

function isRoleSource(value: unknown): value is RoleSource {
  return (
    value === 'local' ||
    value === 'scim' ||
    value === 'jit' ||
    value === 'emergency'
  )
}

function parseAssignment(
  value: unknown,
  created: boolean,
): AccessAssignmentResult {
  const record = exactRecord(value, [
    'userId',
    'role',
    'customRoleId',
    'roleSource',
  ])
  const presetRole = isHumanRole(record.role) && record.role !== 'owner'
  if (
    !isUUID(record.userId) ||
    record.roleSource !== 'local' ||
    // Exactly one of a preset role or a custom role.
    presetRole === (record.customRoleId !== null) ||
    !(record.customRoleId === null || isUUID(record.customRoleId)) ||
    (!presetRole && record.role !== null)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    created,
    userId: record.userId,
    role: presetRole ? (record.role as AccessAssignmentResult['role']) : null,
    customRoleId: record.customRoleId as string | null,
  }
}

function parseAdmission(value: unknown): AdmissionPolicy {
  const record = exactRecord(value, ['jitEnabled', 'revision'])
  if (
    typeof record.jitEnabled !== 'boolean' ||
    typeof record.revision !== 'number' ||
    !Number.isSafeInteger(record.revision) ||
    record.revision < 1
  )
    throw ConsoleAPIError.invalidResponse()
  return { jitEnabled: record.jitEnabled, revision: record.revision }
}

function exactRecord(
  value: unknown,
  fields: readonly string[],
  optionalFields: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).some(
      (field) => !fields.includes(field) && !optionalFields.includes(field),
    ) ||
    fields.some((field) => !Object.hasOwn(record, field))
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}

function isHumanRole(value: unknown): value is HumanRole {
  return (
    value === 'owner' ||
    value === 'admin' ||
    value === 'operator' ||
    value === 'auditor'
  )
}

function isCatalogueCapability(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0
}

function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      value,
    )
  )
}

function isTimestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}
