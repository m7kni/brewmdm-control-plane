import { ConsoleAPIError } from '../../lib/console-api-error'
import type { PackageTaxonomyTag } from './PackageTaxonomyFilter'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { record } from '../../lib/wire-json'

export interface TaxonomyPackageView {
  readonly kind: 'formula' | 'cask'
  readonly identity: string
  readonly tags: readonly string[]
  readonly installedDevices: number
}

export interface PackageTaxonomyRecord {
  readonly kind: 'formula' | 'cask'
  readonly identity: string
  readonly automaticTags: readonly string[]
  readonly tags: readonly string[]
  readonly overridden: boolean
}

export function packageTaxonomyPath(
  kind: 'formula' | 'cask',
  identity: string,
): string {
  return `/api/v1/package-taxonomy/packages/${kind}/${encodeURIComponent(identity)}`
}

export function createPackageTaxonomyApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
) {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const send = async (
    path: string,
    method: 'GET' | 'PUT' | 'DELETE',
    body?: unknown,
  ): Promise<unknown> => {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await request(path, {
        method,
        headers:
          body === undefined
            ? { 'X-CSRF-Token': csrf }
            : { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        credentials: 'same-origin',
        redirect: 'error',
      })
    } catch (error) {
      throw (
        ConsoleAPIError.fromTransportFailure(error) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (response.status !== 200)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return (await response.json()) as unknown
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  const get = (path: string) => send(path, 'GET')
  return {
    async record(
      kind: 'formula' | 'cask',
      identity: string,
    ): Promise<PackageTaxonomyRecord | null> {
      try {
        return parseRecord(await get(packageTaxonomyPath(kind, identity)))
      } catch (error) {
        // The package taxonomy route sends this error when its catalogue
        // has no row for an otherwise valid package identity.
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 404 &&
          error.cause.code === 'not-found'
        )
          return null
        throw error
      }
    },
    async setOverride(
      kind: 'formula' | 'cask',
      identity: string,
      tags: readonly string[],
    ): Promise<void> {
      await send(`${packageTaxonomyPath(kind, identity)}/override`, 'PUT', {
        tags,
      })
    },
    async clearOverride(
      kind: 'formula' | 'cask',
      identity: string,
    ): Promise<void> {
      await send(`${packageTaxonomyPath(kind, identity)}/override`, 'DELETE')
    },
    async tags(): Promise<readonly PackageTaxonomyTag[]> {
      return parseTags(await get('/api/v1/package-taxonomy/tags'))
    },
    async packages(
      kind: 'formula' | 'cask',
      tag: string,
    ): Promise<readonly TaxonomyPackageView[]> {
      return parsePackages(
        await get(
          `/api/v1/package-taxonomy/packages?kind=${kind}&tag=${encodeURIComponent(tag)}`,
        ),
      )
    },
  }
}

export function parseTags(value: unknown): readonly PackageTaxonomyTag[] {
  if (!record(value) || !Array.isArray(value.items))
    throw ConsoleAPIError.invalidResponse()
  return value.items.map((item) => {
    if (
      !record(item) ||
      typeof item.tag !== 'string' ||
      !count(item.installedDevices)
    )
      throw ConsoleAPIError.invalidResponse()
    return item as unknown as PackageTaxonomyTag
  })
}

export function parsePackages(value: unknown): readonly TaxonomyPackageView[] {
  if (!record(value) || !Array.isArray(value.items))
    throw ConsoleAPIError.invalidResponse()
  return value.items.map((item) => {
    if (
      !record(item) ||
      (item.kind !== 'formula' && item.kind !== 'cask') ||
      typeof item.identity !== 'string' ||
      !Array.isArray(item.tags) ||
      !item.tags.every((tag) => typeof tag === 'string') ||
      !count(item.installedDevices)
    )
      throw ConsoleAPIError.invalidResponse()
    return item as unknown as TaxonomyPackageView
  })
}

export function parseRecord(value: unknown): PackageTaxonomyRecord {
  if (
    !record(value) ||
    (value.kind !== 'formula' && value.kind !== 'cask') ||
    typeof value.identity !== 'string' ||
    !stringList(value.automaticTags) ||
    !stringList(value.tags) ||
    typeof value.overridden !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return value as unknown as PackageTaxonomyRecord
}

function stringList(value: unknown): boolean {
  return Array.isArray(value) && value.every((tag) => typeof tag === 'string')
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}
