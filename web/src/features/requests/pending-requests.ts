import { ConsoleAPIError } from '../../lib/console-api-error'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import type {
  SelfServiceAPI,
  SelfServiceRequest,
} from '../mdm-package-catalogue/self-service-api'
import type {
  CatalogueRequest,
  CatalogueRequestsApiClient,
} from './requests-api'

// Home and Requests follow the same server-filtered cursors. A request can
// cross a page boundary while someone decides it, so count each identity once.
async function pendingPages<
  T,
  Page extends {
    readonly items: readonly T[]
    readonly nextCursor: string | null
  },
>(
  read: (cursor?: string) => Promise<Page>,
  id: (row: T) => string,
  pending: (row: T) => boolean,
) {
  const first = await read()
  let page = first
  const cursors = new Set<string>()
  const items = new Map<string, T>()
  for (;;) {
    for (const row of page.items) if (pending(row)) items.set(id(row), row)
    if (page.nextCursor === null) break
    if (!page.nextCursor || cursors.has(page.nextCursor))
      throw ConsoleAPIError.invalidResponse()
    cursors.add(page.nextCursor)
    page = await read(page.nextCursor)
  }
  return { ...first, items: [...items.values()], nextCursor: page.nextCursor }
}

export function pendingHomebrew(
  api: CatalogueRequestsApiClient,
  options?: ConsoleReadOptions,
) {
  return pendingPages(
    (cursor) => api.listRequests({ state: 'pending', cursor }, options),
    (row: CatalogueRequest) => row.requestId,
    (row) => row.state === 'pending',
  )
}

export function pendingManagedApps(
  api: SelfServiceAPI,
  options?: ConsoleReadOptions,
) {
  return pendingPages(
    (cursor) =>
      api.readRequests(cursor, undefined, options, {
        state: 'awaiting-approval',
      }),
    (row: SelfServiceRequest) => row.id,
    (row) => row.state === 'awaiting-approval',
  )
}
