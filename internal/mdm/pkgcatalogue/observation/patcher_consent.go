package observation

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// patcherConsentSQL mirrors the effective-consent insert guard, and also needs
// the publication's definitions package to be deliverable still: preferences
// are never given for files that cannot follow. An issued
// command keeps its own assignment: no substitute that happens to cover the
// same Mac can vouch for it. A managed profile has no assignment of its own, so
// any uncontested assignment for the same publication will do.
const patcherConsentSQL = `WITH covered AS (
 SELECT a.* FROM third_party_patcher_rollout_assignments a
 WHERE a.withdrawn_at IS NULL AND ` + StandingCatalogueEnrolmentCoverage + `
)
SELECT EXISTS (
 SELECT 1 FROM covered a
 JOIN third_party_patcher_profile_publications p ON p.publication=$3
 JOIN mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.retired_at IS NULL AND i.publisher_team_id=r.signer_team_id
 JOIN mdm_package_catalogue_revisions f ON f.id=p.definition_revision_id AND f.definition_files IS NOT NULL
  AND f.approved_at IS NOT NULL AND f.retired_at IS NULL AND f.source_url IS NULL
 JOIN mdm_package_catalogue_items fi ON fi.id=f.item_id AND fi.delivery_route='definitions' AND fi.retired_at IS NULL AND fi.publisher_team_id=f.signer_team_id
 WHERE ($1::uuid IS NULL OR a.id=$1) AND a.effect='include' AND a.reviewed_content_sha256=p.reviewed_content_sha256
  AND a.definition_revision_id=p.definition_revision_id AND a.ignore_all_sha256=p.ignore_all_sha256
  AND a.reviewed_title_preferences_sha256 IS NOT DISTINCT FROM sha256(p.title_preferences_profile)
  AND a.reviewed_release=p.catalogue_release AND a.reviewed_installer_sha256=r.package_sha256
  AND a.reviewed_preferences_sha256=sha256(p.preferences_profile) AND a.reviewed_labels_sha256=p.labels_sha256
  AND a.reviewed_service_management_sha256 IS NOT DISTINCT FROM sha256(p.service_management_profile)
  AND a.reviewed_notifications_sha256 IS NOT DISTINCT FROM sha256(p.notifications_profile)
  AND a.reviewed_access_sha256 IS NOT DISTINCT FROM sha256(p.access_profile)
  AND NOT EXISTS (SELECT 1 FROM covered b WHERE b.effect='exclude' OR
   (b.definition_revision_id,b.ignore_all_sha256,b.reviewed_title_preferences_sha256,b.reviewed_content_sha256,b.reviewed_release,b.reviewed_installer_sha256,b.reviewed_preferences_sha256,
    b.reviewed_labels_sha256,b.reviewed_service_management_sha256,b.reviewed_notifications_sha256,b.reviewed_access_sha256,b.reviewed_titles,b.ignore_external_drives)
   IS DISTINCT FROM
   (a.definition_revision_id,a.ignore_all_sha256,a.reviewed_title_preferences_sha256,a.reviewed_content_sha256,a.reviewed_release,a.reviewed_installer_sha256,a.reviewed_preferences_sha256,
    a.reviewed_labels_sha256,a.reviewed_service_management_sha256,a.reviewed_notifications_sha256,a.reviewed_access_sha256,a.reviewed_titles,a.ignore_external_drives))
  AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(a.reviewed_titles) title WHERE NOT EXISTS (
   SELECT 1 FROM mdm_package_catalogue_items item WHERE item.id=(title->>'itemId')::uuid
    AND item.retired_at IS NULL AND item.delivery_route='patcher' AND item.patcher_label=title->>'patcherLabel'
    AND item.target_bundle_identifier=title->>'targetBundleIdentifier' AND item.publisher_team_id=title->>'publisherTeamId'
    AND title->>'install'='update'))
) AND EXISTS (SELECT 1 FROM runtime_settings WHERE key='mdm.appAutoPatch.rolloutOptIn' AND value='true'::jsonb)`

// PatcherConsentTx reports whether a definition-bound publication still has
// current, uncontested consent on an enrolment and rollout is turned on. Every
// step of the rollout asks again: queueing, sending, fetching and reporting.
// uuid.Nil accepts any assignment for the publication.
func PatcherConsentTx(ctx context.Context, tx pgx.Tx, assignment, enrolment uuid.UUID, publication int64) (bool, error) {
	var allowed bool
	err := tx.QueryRow(ctx, patcherConsentSQL, uuid.NullUUID{UUID: assignment, Valid: assignment != uuid.Nil}, enrolment, publication).Scan(&allowed)
	return allowed, err
}

// PatcherHeldTx reports whether queued patcher work must not be sent to an
// enrolment: a 3.x script install is reported, the rollout has not decided that
// this enrolment generation is eligible, or its latest app inventory does not
// show, recently enough, that the patcher is either absent or this server's.
// The rollout records such a report on its next visit, and a send can come
// first. Removing what the Mac holds does not ask.
func PatcherHeldTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	if script, err := ScriptPatcherReportedTx(ctx, tx, enrolment); err != nil || script {
		return script, err
	}
	var eligible bool
	var claim string
	err := tx.QueryRow(ctx, `SELECT s.decision_state='eligible' AND s.observed_installation<>'independent',s.patcher_claim
 FROM third_party_patcher_enrolment_states s
 JOIN mdm_enrolments e ON e.id=s.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=s.authentication_generation
 WHERE s.enrolment_id=$1`, enrolment).Scan(&eligible, &claim)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil || !eligible {
		return !eligible, err
	}
	limits, err := LimitsV1()
	if err != nil {
		return false, err
	}
	var inventory []byte
	var current bool
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(proof.raw_payload)<=$2 THEN proof.raw_payload END,
 proof.received_at>=clock_timestamp()-make_interval(secs => $3)`+CurrentStandingInventory+`
 WHERE proof.enrolment_id=$1 ORDER BY proof.received_at DESC,proof.queue_id DESC LIMIT 1`,
		enrolment, limits.SweepInventoryBytes, limits.InventoryFreshness.Seconds()).Scan(&inventory, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil || !current {
		return true, err
	}
	state, _, _ := ObserveAssignmentApplication(inventory, aaprelease.Pinned().BundleIdentifier, flatpkg.BundleVersionField, limits.ObservedVersionBytes)
	// An app that is still installing may be the one this server just sent.
	return state != "absent" && claim != PatcherOurs && (state != "unknown" || claim != PatcherAwaited), nil
}
