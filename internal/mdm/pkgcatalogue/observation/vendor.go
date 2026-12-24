package observation

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// StandingVendorCommandAllows checks a native vendor install inside the
// existing target and queue transaction, without taking any new locks.
func StandingVendorCommandAllows(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, commandUUID string, now time.Time) (bool, error) {
	standing, allowed, err := standingVendorAllows(ctx, tx, `d.enrolment_id=$3 AND d.command_uuid=$4`, now, enrolment, commandUUID)
	if err != nil || !standing || !allowed {
		return allowed, err
	}
	return currentPolicyCommandAllows(ctx, tx, enrolment, commandUUID, now)
}

// StandingVendorManifestAllows identifies a standing vendor delivery and checks
// its authority in the same read snapshot. This controls only our manifest.
func StandingVendorManifestAllows(ctx context.Context, tx pgx.Tx, delivery uuid.UUID, now time.Time) (standing, allowed bool, err error) {
	return standingVendorAllows(ctx, tx, `d.id=$3`, now, delivery)
}

// Only static column references replace the scheduler's target parameters.
var attemptCoverage = strings.NewReplacer("$1", "attempt.item_id", "$2", "d.enrolment_id").Replace(StandingCatalogueCoverage)

func standingVendorAllows(ctx context.Context, tx pgx.Tx, selector string, now time.Time, keys ...any) (standing, allowed bool, err error) {
	limits, err := LimitsV1()
	if err != nil {
		return false, false, err
	}
	var enrolment, generation uuid.UUID
	var channel string
	// Prove coverage, the issued revision and the immutable citation at one
	// read point. As with hosted delivery, a promotion does not invalidate
	// previously promoted bytes while a live assignment still covers them.
	args := append([]any{now.Add(-limits.InventoryFreshness), now}, keys...)
	err = tx.QueryRow(ctx, `SELECT d.enrolment_id, attempt.authentication_generation, e.device_channel_id,
 `+standingInventoryCitation+` AND EXISTS (
  SELECT 1 FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id
  JOIN mdm_package_catalogue_revisions r ON r.item_id=attempt.item_id AND r.id=attempt.revision_id
  JOIN mdm_package_catalogue_items i ON i.id=r.item_id
  WHERE c.command_uuid=d.command_uuid AND c.request_type='InstallEnterpriseApplication'
   AND q.enrolment_id=d.enrolment_id AND q.state IN ('queued','in_flight','acknowledged')
   AND r.approved_at IS NOT NULL AND r.source_url=d.package_url
   AND r.package_sha256=d.package_sha256 AND r.package_size=d.package_size
   AND r.target_version=d.expected_version AND i.target_bundle_identifier=d.bundle_identifier
 ) AND EXISTS (
  SELECT 1 FROM mdm_package_catalogue_assignments a
  WHERE `+attemptCoverage+` AND a.withdrawn_at IS NULL
   AND (a.revision_id=attempt.revision_id OR (a.version_policy='follow-approved' AND EXISTS (
    SELECT 1 FROM mdm_package_catalogue_promotions p WHERE p.item_id=a.item_id AND p.revision_id=attempt.revision_id
   )))
 )
 FROM mdm_enterprise_application_deliveries d
 JOIN mdm_package_catalogue_delivery_attempts attempt ON attempt.delivery_id=d.id AND attempt.inventory_queue_id IS NOT NULL
 JOIN mdm_enrolments e ON e.id=d.enrolment_id
 WHERE `+selector+` AND NOT EXISTS (SELECT 1 FROM mdm_hosted_package_deliveries h WHERE h.delivery_id=d.id)`, args...).Scan(&enrolment, &generation, &channel, &allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, true, nil // Ordinary and hosted deliveries keep their own paths.
	}
	if err != nil {
		return false, false, err
	}
	if !allowed {
		return true, false, nil
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return true, false, nil
	} else if err != nil {
		return true, false, err
	}
	reason, current, err := CatalogueEligibility(ctx, tx, enrolment)
	return true, err == nil && reason == "" && current == generation, err
}
