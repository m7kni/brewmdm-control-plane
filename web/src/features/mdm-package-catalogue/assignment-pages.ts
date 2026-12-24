import type {
  CatalogueAssignmentStatus,
  CatalogueReconcileResult,
  PackageCatalogueAPI,
} from './package-catalogue-api'

// Status and reconciliation come one page of assigned Macs at a time, by
// enrolment ID (issue 1132). These fold the pages the console has read so the
// next request continues from nextAfter instead of restarting at the first.

export function appendStatusPage(
  previous: CatalogueAssignmentStatus | null,
  page: CatalogueAssignmentStatus,
): CatalogueAssignmentStatus {
  if (previous === null || previous.itemId !== page.itemId) return page
  const seen = new Set(page.targets.map((target) => target.enrolmentId))
  return {
    ...page,
    targets: [
      ...previous.targets.filter((target) => !seen.has(target.enrolmentId)),
      ...page.targets,
    ],
  }
}

/** Retry an assignment across status pages, sending only the attempts read. */
export async function retryCatalogueAssignment(
  api: Pick<PackageCatalogueAPI, 'readStatus' | 'retryDeliveries'>,
  itemId: string,
  assignmentId: string,
): Promise<number> {
  let reset = 0
  let after: string | null = null
  do {
    const page = await api.readStatus(itemId, after ?? undefined)
    const ids = page.targets.flatMap((row) =>
      row.retryable &&
      row.latestAttempt !== null &&
      row.assignmentIds.includes(assignmentId)
        ? [row.latestAttempt.delivery.id]
        : [],
    )
    if (ids.length > 0)
      reset += await api.retryDeliveries(itemId, ids, assignmentId)
    if (after !== null && page.nextAfter !== null && page.nextAfter <= after)
      throw new Error('The assignment status cursor did not advance')
    after = page.nextAfter
  } while (after !== null)
  return reset
}

export interface ReconcileProgress {
  readonly reconciled: number
  readonly queued: number
  readonly inventoryRequested: number
  readonly failed: number
  readonly nextAfter: string | null
}

export function appendReconcilePage(
  previous: ReconcileProgress | null,
  page: CatalogueReconcileResult,
): ReconcileProgress {
  return {
    reconciled: (previous?.reconciled ?? 0) + page.targets.length,
    queued: (previous?.queued ?? 0) + page.queued,
    inventoryRequested:
      (previous?.inventoryRequested ?? 0) + page.inventoryRequested,
    failed: (previous?.failed ?? 0) + page.failures.length,
    nextAfter: page.nextAfter,
  }
}
