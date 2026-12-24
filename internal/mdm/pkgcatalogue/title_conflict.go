package pkgcatalogue

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

// titleDeliveredElsewhereSQL finds another route that delivers the bundle $1 to
// the enrolment $2: a managed app declaration or its confirmed ownership, an
// Apps and Books install the server still wants, or a standing assignment of a
// catalogue item. A title assigned to the patcher has the patcher route, so any
// such item is a different one that names the same app.
const titleDeliveredElsewhereSQL = managedAppOwnedBundleSQL + ` OR EXISTS (
 SELECT 1 FROM mdm_apps_books_installs i JOIN mdm_apps_books_asset_bundles b USING (adam_id)
 WHERE i.enrolment_id=$2 AND i.retired_at IS NULL AND lower(b.bundle_identifier)=lower($1)
) OR EXISTS (
 SELECT 1 FROM mdm_package_catalogue_assignments a JOIN mdm_package_catalogue_items i ON i.id=a.item_id
 WHERE lower(i.target_bundle_identifier)=lower($1) AND ` + effectiveAssignmentSQL + ` AND ` + observation.StandingCatalogueEnrolmentCoverage + `
)`

// patcherTitleContested reports whether another route already delivers a title
// that the assignment reviewed for the patcher. Two writers must never update
// one app, and only a person can say which of them should.
func patcherTitleContested(ctx context.Context, tx pgx.Tx, assignment, enrolment uuid.UUID) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT title->>'targetBundleIdentifier' FROM third_party_patcher_rollout_assignments a
 CROSS JOIN LATERAL jsonb_array_elements(a.reviewed_titles) title WHERE a.id=$1 ORDER BY 1`, assignment)
	if err != nil {
		return false, err
	}
	bundles, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	for _, bundle := range bundles {
		var elsewhere bool
		if err := tx.QueryRow(ctx, titleDeliveredElsewhereSQL, bundle, enrolment).Scan(&elsewhere); err != nil || elsewhere {
			return elsewhere, err
		}
	}
	return false, nil
}
