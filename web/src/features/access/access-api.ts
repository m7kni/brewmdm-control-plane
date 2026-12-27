import {
  isRoleChoice,
  isRoleAssignment,
  type HumanRole,
  type SessionRole,
  type RoleAssignment,
  type RoleChoice,
  type AssignmentScope,
} from '../../auth-client'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type LifecycleReason =
  | 'self'
  | 'protected-role'
  | 'directory-managed'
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
export type AccessUser = {
  readonly protectedOwner: boolean
  readonly ownerProtectionReasons: readonly LifecycleReason[]
  readonly assignments: readonly RoleAssignment[]
  readonly version: string
  readonly role: SessionRole | null
  readonly roleSource: RoleAssignment['source']
  readonly customRoleId: string | null
  readonly customRoleName: string | null
  readonly deviceGroupScope?: readonly {
    readonly id: string
    readonly name: string
  }[]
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
  // The directory provisions this person, so it can reinstate a Disable.
  readonly directoryManaged: boolean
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
  ) & { readonly scope: AssignmentScope }

export type LifecycleMutation = {
  readonly action: 'disable' | 'reinstate' | 'remove'
}

export type ReleaseGains = {
  readonly releases: readonly {
    readonly release: '09' | '10'
    readonly recordedAt: string
    readonly gains: readonly {
      readonly userId: string
      readonly assignments: readonly RoleAssignment[]
      readonly addedCapabilities?: readonly string[]
      readonly agentCredentialCount?: number
    }[]
  }[]
}

export type CustomRoleVersion = {
  readonly id: string
  readonly revision: number
}

export type CustomRoleDefinition = {
  readonly name: string
  readonly capabilities: readonly string[]
}

export type CustomRole = CustomRoleVersion &
  CustomRoleDefinition & {
    // Only the administrative catalogue discloses usage.
    readonly inUse?: boolean
  }

export type CustomRoleCatalogue = {
  readonly items: readonly CustomRole[]
  readonly grantable: readonly string[]
  readonly prerequisites: Readonly<Record<string, readonly string[]>>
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
  changeLifecycle(userId: string, input: LifecycleMutation): Promise<void>
  setAssignments(
    userId: string,
    expectedVersion: string,
    assignments: readonly RoleChoice[],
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
  getReleaseGains(): Promise<ReleaseGains>
}

export type AccessApiOptions = {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
}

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
    if (response.status === 204) return { status: response.status, body: null }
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
      const { subject, email, ...choice } = input
      if (
        (subject === undefined) === (email === undefined) ||
        !isRoleChoice(choice) ||
        (choice.role !== undefined && !isAssignableRole(choice.role))
      )
        throw ConsoleAPIError.invalidResponse()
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
    async getReleaseGains() {
      const view = exactRecord(await request('/api/v1/access/release-gains'), [
        'releases',
      ])
      if (!Array.isArray(view.releases) || view.releases.length !== 2)
        throw ConsoleAPIError.invalidResponse()
      for (const [index, entry] of view.releases.entries()) {
        const projection = exactRecord(entry, [
          'release',
          'recordedAt',
          'gains',
        ])
        if (
          projection.release !== (index === 0 ? '09' : '10') ||
          !isTimestamp(projection.recordedAt) ||
          !Array.isArray(projection.gains)
        )
          throw ConsoleAPIError.invalidResponse()
        const seen = new Set<string>()
        for (const item of projection.gains) {
          const gain = exactRecord(
            item,
            index === 0
              ? ['userId', 'assignments']
              : [
                  'userId',
                  'assignments',
                  'addedCapabilities',
                  'agentCredentialCount',
                ],
          )
          if (
            !isUUID(gain.userId) ||
            seen.has(gain.userId) ||
            !validAssignments(gain.assignments) ||
            gain.assignments.length === 0 ||
            (index === 1 &&
              (!gain.assignments.some((a) => a.role === 'admin') ||
                !Array.isArray(gain.addedCapabilities) ||
                !gain.addedCapabilities.every(isCatalogueCapability) ||
                typeof gain.agentCredentialCount !== 'number' ||
                !Number.isSafeInteger(gain.agentCredentialCount) ||
                gain.agentCredentialCount < 0))
          )
            throw ConsoleAPIError.invalidResponse()
          seen.add(gain.userId)
        }
      }
      return view as ReleaseGains
    },
    async changeLifecycle(userId, input) {
      if (
        !isUUID(userId) ||
        !['disable', 'reinstate', 'remove'].includes(input.action)
      )
        throw ConsoleAPIError.invalidResponse()
      await sendJSON(
        `/api/v1/access/users/${userId}/lifecycle`,
        'POST',
        { action: input.action },
        [204],
      )
    },
    async setAssignments(userId, expectedVersion, assignments) {
      if (
        !isUUID(userId) ||
        !isSHA256Hex(expectedVersion) ||
        !Array.isArray(assignments) ||
        assignments.length === 0 ||
        !assignments.every(isRoleChoice) ||
        !distinctRoles(assignments)
      )
        throw ConsoleAPIError.invalidResponse()
      const { body } = await sendJSON(
        `/api/v1/access/users/${userId}/assignments`,
        'PUT',
        { assignments, expectedVersion },
        [200],
      )
      const projection = exactRecord(body, ['assignments', 'version'])
      if (
        !isSHA256Hex(projection.version) ||
        !validAssignments(projection.assignments) ||
        projection.assignments.length !== assignments.length ||
        projection.assignments.some(
          (a) =>
            a.source === 'scim' ||
            a.source === 'emergency' ||
            !assignments.some((choice) => sameChoice(a, choice)),
        )
      )
        throw ConsoleAPIError.invalidResponse()
    },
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
  const {
    items,
    grantable: rawGrantable,
    prerequisites: required,
  } = exactRecord(value, ['items', 'grantable', 'prerequisites'])
  const grantable = customRoleCapabilities(rawGrantable)
  const bound = new Set(grantable)
  const prerequisites = Object.fromEntries(
    Object.entries(exactRecord(required, [], grantable)).map(([key, value]) => {
      const entries = customRoleCapabilities(value)
      if (
        !entries.length ||
        entries.some((entry) => entry === key || !bound.has(entry))
      )
        throw ConsoleAPIError.invalidResponse()
      return [key, entries] as const
    }),
  )
  if (!Array.isArray(items)) throw ConsoleAPIError.invalidResponse()
  const definitions = items.map((item) => {
    const row = exactRecord(item, [
      'id',
      'revision',
      'name',
      'capabilities',
      'inUse',
    ])
    const capabilities = customRoleCapabilities(row.capabilities)
    if (
      typeof row.name !== 'string' ||
      row.name.trim() === '' ||
      typeof row.inUse !== 'boolean' ||
      !capabilities.every((entry) => bound.has(entry))
    )
      throw ConsoleAPIError.invalidResponse()
    return {
      ...parseCustomRoleVersion(row),
      name: row.name,
      capabilities,
      inUse: row.inUse,
    }
  })
  if (new Set(definitions.map(({ id }) => id)).size !== definitions.length)
    throw ConsoleAPIError.invalidResponse()
  return { items: definitions, grantable, prerequisites }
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
  'directory-managed',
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

function sameChoice(a: RoleChoice, b: RoleChoice): boolean {
  if (a.role !== b.role || a.customRoleId !== b.customRoleId) return false
  if (a.scope.kind === 'fleet' || b.scope.kind === 'fleet')
    return a.scope.kind === b.scope.kind
  const expected = new Set(b.scope.deviceGroupIds)
  return (
    expected.size === a.scope.deviceGroupIds.length &&
    a.scope.deviceGroupIds.every((id) => expected.has(id))
  )
}

export function distinctRoles(choices: readonly RoleChoice[]): boolean {
  return (
    new Set(choices.map((choice) => choice.role ?? choice.customRoleId))
      .size === choices.length
  )
}

export function validAssignments(value: unknown): value is RoleAssignment[] {
  return (
    Array.isArray(value) &&
    value.every(isRoleAssignment) &&
    distinctRoles(value) &&
    new Set(value.map(({ id }) => id)).size === value.length &&
    (!value.some((a) => a.source === 'scim') ||
      value.every((a) => a.source === 'scim')) &&
    (value.length <= 1 || !value.some((a) => a.source === 'emergency'))
  )
}

/** Replace or drop one assignment by ID. With no ID, add a new role. */
export function editAssignments(
  user: AccessUser,
  id: string | undefined,
  choice?: RoleChoice,
): RoleChoice[] {
  const choices = user.assignments.flatMap((a): RoleChoice[] => {
    if (a.id === id) return choice ? [choice] : []
    return [
      a.role
        ? { role: a.role, scope: a.scope }
        : { customRoleId: a.customRoleId, scope: a.scope },
    ]
  })
  if (!id && choice) choices.push(choice)
  return choices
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
      'assignments',
      'version',
      'role',
      'roleSource',
      'customRoleId',
      'customRoleName',
      'directoryManaged',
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
    !isSHA256Hex(record.version) ||
    !validAssignments(record.assignments) ||
    typeof record.directoryManaged !== 'boolean' ||
    !(record.removedAt === null || isTimestamp(record.removedAt)) ||
    (record.state !== 'active' && record.state !== 'disabled') ||
    !isTimestamp(record.createdAt) ||
    !(record.disabledAt === null || isTimestamp(record.disabledAt))
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  validateSSOProfile(record.ssoProfile)
  const assignments = record.assignments
  const assignment = assignments.length === 1 ? assignments.at(0) : undefined
  const role = assignment ? (assignment.role ?? 'custom') : null
  if (assignment?.scope.kind === 'groups') {
    const ids = new Set(assignment.scope.deviceGroupIds)
    if (!Array.isArray(record.deviceGroupScope))
      throw ConsoleAPIError.invalidResponse()
    for (const entry of record.deviceGroupScope) {
      const group = exactRecord(entry, ['id', 'name'])
      if (
        !isUUID(group.id) ||
        !ids.delete(group.id) ||
        typeof group.name !== 'string' ||
        !group.name.trim()
      )
        throw ConsoleAPIError.invalidResponse()
    }
    if (ids.size) throw ConsoleAPIError.invalidResponse()
  } else if ('deviceGroupScope' in record)
    throw ConsoleAPIError.invalidResponse()
  if (
    record.role !== role ||
    record.roleSource !== (assignment?.source ?? null) ||
    record.customRoleId !== (assignment?.customRoleId ?? null) ||
    (role === 'custom'
      ? typeof record.customRoleName !== 'string' ||
        !record.customRoleName.trim()
      : record.customRoleName !== null) ||
    (record.state === 'disabled') !== (record.disabledAt !== null) ||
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
      (option) => isHumanRole(option) && option !== role,
    ) ||
    new Set(lifecycle.changeRoleOptions).size !==
      lifecycle.changeRoleOptions.length ||
    (record.protectedOwner &&
      (!assignments.some((a) => a.role === 'owner') ||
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
  const presetRole = isAssignableRole(record.role)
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

export function isAssignableRole(value: unknown): value is AssignableRole {
  return isHumanRole(value) && value !== 'owner'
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

function isSHA256Hex(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
}
