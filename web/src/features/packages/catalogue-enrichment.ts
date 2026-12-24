import { useEffect, useMemo, useState } from 'react'
import { useCapability } from '../../auth/CapabilityContext'
import {
  createCatalogueRequestsApiClient,
  type CatalogueEntry,
  type GlobalPopularity,
} from '../requests/requests-api'

export function catalogueEnrichmentKey(
  kind: 'formula' | 'cask',
  identity: string,
): string {
  return `${kind}\u0000${identity}`
}

export function catalogueEnrichmentMap(
  entries: readonly CatalogueEntry[],
): ReadonlyMap<string, CatalogueEntry> {
  return new Map(
    entries.map((entry) => [
      catalogueEnrichmentKey(entry.kind, entry.identity),
      entry,
    ]),
  )
}

export function globalPopularityLabel(popularity: GlobalPopularity): string {
  const installs = popularity.installs30Days.toLocaleString('en-GB')
  return popularity.metric === 'formula-install-on-request'
    ? `${installs} global requested installs in the past ${popularity.windowDays} days`
    : `${installs} global installs in the past ${popularity.windowDays} days`
}

// Enrichment is optional presentation data. A failed catalogue read must not
// hide the inventory facts that remain available from the package read model.
export function useCatalogueEnrichment(): ReadonlyMap<string, CatalogueEntry> {
  const mayRead = useCapability('catalogue.requests.read')
  const api = useMemo(() => createCatalogueRequestsApiClient(), [])
  const [entries, setEntries] = useState<readonly CatalogueEntry[]>([])
  useEffect(() => {
    if (!mayRead) return
    let active = true
    void api
      .listCatalogue({ sort: 'identity', direction: 'asc' })
      .then((page) => {
        if (active) setEntries(page.items)
      })
      .catch(() => undefined)
    return () => {
      active = false
    }
  }, [api, mayRead])
  return useMemo(
    () => catalogueEnrichmentMap(mayRead ? entries : []),
    [entries, mayRead],
  )
}
