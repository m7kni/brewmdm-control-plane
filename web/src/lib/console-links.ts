import { consoleRoutes, consoleRouteVisible } from '../app/route-manifest'
import type { CapabilityContextValue } from '../auth/CapabilityContext'

type ConsoleRoute = (typeof consoleRoutes)[number]

/** Every route id in the manifest, so an unknown id is a type error. */
export type ConsoleRouteId = ConsoleRoute['id']

type RoutePath<Id extends ConsoleRouteId> = Extract<
  ConsoleRoute,
  { readonly id: Id }
>['path']

type PathParameterNames<Path extends string> =
  Path extends `${string}:${infer Name}/${infer Rest}`
    ? Name | PathParameterNames<`/${Rest}`>
    : Path extends `${string}:${infer Name}`
      ? Name
      : never

/** The path parameters one route takes, keyed by the names in its manifest path. */
export type ConsoleRouteParams<Id extends ConsoleRouteId> = Record<
  PathParameterNames<RoutePath<Id>>,
  string
>

/** A query string for a console link; undefined values are left out. */
export type ConsoleLinkQuery =
  URLSearchParams | Readonly<Record<string, string | undefined>>

type HrefArguments<Id extends ConsoleRouteId> = [
  PathParameterNames<RoutePath<Id>>,
] extends [never]
  ? [params?: undefined, query?: ConsoleLinkQuery]
  : [params: ConsoleRouteParams<Id>, query?: ConsoleLinkQuery]

const routesById = new Map<string, ConsoleRoute>(
  consoleRoutes.map((route) => [route.id, route]),
)

/** Check a drill-through destination against the same rules as navigation. */
export function consoleLinkVisible(
  id: ConsoleRouteId,
  session: Pick<CapabilityContextValue, 'hasCapability' | 'deviceGroupScoped'>,
): boolean {
  const route = routesById.get(id)
  return (
    route !== undefined &&
    consoleRouteVisible(route, session.hasCapability, session.deviceGroupScoped)
  )
}

/**
 * The canonical console path for a manifest route. Parameter values are
 * percent-encoded; a missing parameter or an unknown route id throws. Console
 * links are built here or written as the canonical literal, never as a
 * legacyPath, which console-links.test.mjs enforces.
 */
export function consoleHref<Id extends ConsoleRouteId>(
  routeId: Id,
  ...[params, query]: HrefArguments<Id>
): string {
  const pattern = routesById.get(routeId)?.path
  if (pattern === undefined)
    throw new Error(`Unknown console route "${routeId}".`)
  const values: Readonly<Record<string, string | undefined>> = params ?? {}
  const path = pattern
    .split('/')
    .map((segment) => {
      if (!segment.startsWith(':')) return segment
      const name = segment.slice(1)
      const value = values[name]
      if (value === undefined)
        throw new Error(
          `Console route "${routeId}" needs the "${name}" parameter.`,
        )
      return encodeURIComponent(value)
    })
    .join('/')
  const search = new URLSearchParams(
    query instanceof URLSearchParams
      ? query
      : Object.entries(query ?? {}).filter(
          (entry): entry is [string, string] => entry[1] !== undefined,
        ),
  ).toString()
  return search === '' ? path : `${path}?${search}`
}
