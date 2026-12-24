package observation

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// OptionalPackagePrefix starts the identifier of each declaration that publishes a
// self-service offer to a Mac.
const OptionalPackagePrefix = "app.brewmdm.optional-package."

// OptionalPackageOwnerSQL finds an existing native publication that owns a title
// on an enrolment. This is used only by self-service; standing assignment delivery
// is unchanged.
const OptionalPackageOwnerSQL = `FROM mdm_self_service_offers native_offer
 JOIN mdm_declarations native_declaration ON native_declaration.identifier='` + OptionalPackagePrefix + `' || native_offer.id::text
 JOIN mdm_declaration_assignments native_assignment ON native_assignment.declaration_id=native_declaration.id
 WHERE native_offer.withdrawn_at IS NULL
 AND EXISTS (SELECT 1 FROM mdm_package_catalogue_items i JOIN mdm_package_catalogue_revisions r ON r.item_id=i.id
 WHERE i.id=native_offer.item_id AND r.id=native_offer.revision_id AND i.retired_at IS NULL AND r.retired_at IS NULL)`

// CompanionOfferCoverageSQL is shared by selection and revalidation. The
// reserved configuration marks a native offer even without an assignment. A
// separate companion offer cannot take over the title on the assigned Mac.
// Both callers use o for the offer, grp for its group, $1 for the device and
// $2 for the enrolment.
const CompanionOfferCoverageSQL = `(EXISTS (SELECT 1 FROM device_group_memberships member WHERE member.group_id = grp.id AND member.revision = grp.current_revision AND member.endpoint_id = $1)
   OR EXISTS (SELECT 1 FROM device_group_enrolment_memberships member WHERE member.group_id = grp.id AND member.revision = grp.current_revision AND member.enrolment_id = $2))
  AND NOT EXISTS (SELECT 1 FROM mdm_declarations publication WHERE publication.identifier='` + OptionalPackagePrefix + `' || o.id::text)
  AND NOT EXISTS (SELECT 1 ` + OptionalPackageOwnerSQL + ` AND native_offer.item_id=o.item_id AND native_assignment.enrolment_id=$2)`

// OfferCovers reports whether this exact companion offer still covers the Mac.
func OfferCovers(ctx context.Context, tx pgx.Tx, offer, deviceID, enrolment uuid.UUID) (bool, error) {
	var covered bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_self_service_offers o JOIN device_groups grp ON grp.id = o.group_id
 WHERE o.id = $3 AND o.withdrawn_at IS NULL AND `+CompanionOfferCoverageSQL+`)`, deviceID, enrolment, offer).Scan(&covered)
	return covered, err
}
