package pkgcatalogue

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// A reviewed title is started last and stopped first. Its claim is reserved
// once the Mac runs the reviewed patcher and has confirmed the definition files,
// and only then do the title preferences replace the ignore-all ones. The claim
// is active while the Mac holds them. Whatever ends it, the Mac goes back to
// ignore-all before anything else about the patcher changes.
const (
	// RolloutTitlePending: the title preferences are on their way to the Mac.
	RolloutTitlePending = "title-pending"
	// RolloutTitleStopping: the Mac may still update the title, because it has
	// not shown that it holds the ignore-all preferences again.
	RolloutTitleStopping = "title-stopping"
	// RolloutTitleReviewRequired: the consent does not cover updating a title
	// with the patcher that is on the Mac.
	RolloutTitleReviewRequired = "title-review-required"
	// RolloutTitleVersionRequired: the title has no approved, active version.
	RolloutTitleVersionRequired = "title-version-required"
)

// titleClaims are the claims one publication holds on one Mac. They are taken
// together and end together. The zero value is a Mac without any.
type titleClaims struct {
	publication int64
	state       string // the least advanced: stopping, then reserved, then active
	outdated    bool   // another version than the claimed one is active in the catalogue
}

func (c titleClaims) held() bool { return c.state != "" }

func loadTitleClaims(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID) (titleClaims, error) {
	var out titleClaims
	err := tx.QueryRow(ctx, `SELECT publication,CASE WHEN bool_or(state='stopping') THEN 'stopping' WHEN bool_or(state='reserved') THEN 'reserved' ELSE 'active' END,
  bool_or(EXISTS (SELECT 1 FROM mdm_package_catalogue_items i JOIN mdm_package_catalogue_revisions r ON r.id=i.active_revision_id
   WHERE i.id=c.item_id AND r.target_version<>c.expected_target_version))
 FROM third_party_patcher_enrolment_title_claims c
 WHERE enrolment_id=$1 AND authentication_generation=$2 AND installer_delivery_id IS NOT NULL AND state IN ('reserved','active','stopping')
 GROUP BY publication ORDER BY publication LIMIT 1`, enrolment, generation).Scan(&out.publication, &out.state, &out.outdated)
	if errors.Is(err, pgx.ErrNoRows) {
		return titleClaims{}, nil
	}
	return out, err
}

// mustEnd reports whether the claims cannot go on as they are. A Mac whose app
// inventory has only grown old keeps its title: nothing shows a change. A claim
// is for one version of the title, so another approved version needs another
// claim. The title stops for that only when it can start again.
func (c titleClaims) mustEnd(state rolloutState, consent rolloutConsent, refusal string, limits Limits) bool {
	switch {
	case !c.held():
		return false
	case c.state == "stopping", c.publication != consent.publication,
		refusal == RolloutTitleManagedElsewhere, refusal == RolloutIndependentInstallation, refusal == RolloutScriptInstallation, state.observed == "absent",
		c.outdated && refusal == "" && !consent.needsReview:
		return true
	}
	return state.version != nil && observation.CompareVersions(*state.version, consent.target, limits) != 0
}

// releaseResetTitles ends the claims of an enrolment that is over. Checking out
// or enrolling again removed the managed profiles, and the patcher found
// afterwards is taken for the user's.
func releaseResetTitles(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `UPDATE third_party_patcher_enrolment_title_claims c
 SET state='released',released_at=GREATEST(clock_timestamp(),c.claimed_at,c.stop_requested_at),release_reason='enrolment-reset'
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 WHERE e.id=c.enrolment_id AND c.installer_delivery_id IS NOT NULL AND c.state IN ('reserved','active','stopping')
  AND (e.checked_out OR d.authentication_generation<>c.authentication_generation)`)
	return err
}

// stopTitles ends the Mac's claims and returns what that still waits for, or ""
// when none is left. A claim whose preferences never left for the Mac ends at
// once. Any other ends only when the Mac holds the ignore-all ones again.
func (w *DefinitionRollout) stopTitles(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment, generation uuid.UUID, now time.Time) (string, error) {
	if _, err := tx.Exec(ctx, `UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=GREATEST($3,claimed_at)
 WHERE enrolment_id=$1 AND authentication_generation=$2 AND installer_delivery_id IS NOT NULL AND state IN ('reserved','active')`, enrolment, generation, now); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE third_party_patcher_enrolment_title_claims c SET state='released',released_at=GREATEST(clock_timestamp(),c.stop_requested_at),
  release_reason=CASE WHEN public.patcher_titles_sent(c.enrolment_id,c.publication,c.claimed_at) THEN 'restrictions-restored' ELSE 'profile-superseded' END
 WHERE c.enrolment_id=$1 AND c.authentication_generation=$2 AND c.installer_delivery_id IS NOT NULL AND c.state='stopping'
  AND (NOT public.patcher_titles_sent(c.enrolment_id,c.publication,c.claimed_at)
   OR public.patcher_preferences_applied(c.enrolment_id,c.authentication_generation,c.publication,false,c.stop_requested_at))`, enrolment, generation); err != nil {
		return "", err
	}
	left, err := loadTitleClaims(ctx, tx, enrolment, generation)
	if err != nil || !left.held() {
		return "", err
	}
	refusal, err := w.profiles.RestorePatcherProfileTx(ctx, tx, scope, profiles.PatcherProfile{Enrolment: enrolment, Publication: left.publication,
		RetryAfter: w.sweep.limits.SweepInventoryRetry})
	if err != nil || refusal != "" {
		return refusal, err
	}
	return RolloutTitleStopping, nil
}

// startTitles reserves the reviewed titles for a Mac that runs the reviewed
// patcher and has just confirmed the definition files, and queues their
// preferences. The reservation keeps every other route away from the app first.
func (w *DefinitionRollout) startTitles(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state rolloutState, consent rolloutConsent, now time.Time) error {
	hold := func(reason string) error {
		state.refusal = &reason
		return state.save(ctx, tx, now)
	}
	var covered, versioned bool
	// A newer patcher, or one from another package, was not part of the review.
	if err := tx.QueryRow(ctx, `SELECT p.title_preferences_profile IS NOT NULL
  AND EXISTS (SELECT 1 FROM mdm_enterprise_application_deliveries d WHERE d.id=$3 AND d.package_sha256=$4 AND d.expected_version=$5),
 COALESCE((SELECT bool_and(r.target_version IS NOT NULL) FROM jsonb_array_elements(a.reviewed_titles) title
  LEFT JOIN mdm_package_catalogue_items i ON i.id=(title->>'itemId')::uuid
  LEFT JOIN mdm_package_catalogue_revisions r ON r.id=i.active_revision_id),false)
 FROM third_party_patcher_profile_publications p JOIN third_party_patcher_rollout_assignments a ON a.id=$2 WHERE p.publication=$1`,
		consent.publication, consent.assignment, state.installerDelivery, consent.installer, state.version).Scan(&covered, &versioned); err != nil {
		return err
	}
	if !covered {
		return hold(RolloutTitleReviewRequired)
	}
	if !versioned {
		return hold(RolloutTitleVersionRequired)
	}
	// The patcher brought the last reviewed file with it, so a reading that was
	// enough for the patcher may not be enough for the title.
	if evidence, _, err := w.sweep.catalogue.titleFiles(ctx, tx, state, consent); err != nil {
		return err
	} else if evidence.State != DefinitionFilesInstalled {
		return hold(RolloutFilesUnconfirmed)
	}
	// The claim guards read the saved custody and decision.
	if err := hold(RolloutTitlePending); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,
 patcher_label,install_mode,expected_target_version,state,claimed_at,installer_delivery_id)
 SELECT gen_random_uuid(),$1,i.id,$2,gen_random_uuid(),$3,$4,i.patcher_label,'update',r.target_version,'reserved',$5,$6
 FROM third_party_patcher_rollout_assignments a CROSS JOIN LATERAL jsonb_array_elements(a.reviewed_titles) title
 JOIN mdm_package_catalogue_items i ON i.id=(title->>'itemId')::uuid
 JOIN mdm_package_catalogue_revisions r ON r.id=i.active_revision_id WHERE a.id=$7`,
		state.enrolment, state.generation, consent.publication, consent.release, now, state.installerDelivery, consent.assignment); err != nil {
		return err
	}
	return w.applyTitles(ctx, tx, scope, state, consent, now)
}

// titleFiles is what the Mac last read of the definition files sent to it, and
// whether the consent's own send is the one that the Mac still reads.
func (s *Service) titleFiles(ctx context.Context, tx pgx.Tx, state rolloutState, consent rolloutConsent) (DefinitionFileEvidence, bool, error) {
	_, _, files, err := loadDefinitionAttempts(ctx, tx, state, consent)
	if err != nil || files.queue != "acknowledged" {
		return DefinitionFileEvidence{}, false, err
	}
	evidence, err := s.ReadDefinitionFileEvidence(ctx, tx, state.enrolment, files.id)
	return evidence, true, err
}

// PatcherSendAllowedTx reports whether a publication's queued preferences may
// still be sent. A Mac can collect its commands before the rollout visits it and
// finds that another route delivers the title or, for the title preferences,
// that the Mac reads other definition files.
func PatcherSendAllowedTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, publication int64, titles bool) (bool, error) {
	_, generation, err := eligibility(ctx, tx, enrolment)
	if err != nil || generation == uuid.Nil {
		return false, err
	}
	consent, proposed, err := proposedConsent(ctx, tx, enrolment, generation)
	if err != nil || !proposed || consent.publication != publication {
		return false, err
	}
	if contested, err := patcherTitleContested(ctx, tx, consent.assignment, enrolment); err != nil || contested || !titles {
		return err == nil && !contested, err
	}
	evidence, read, err := new(Service).titleFiles(ctx, tx, rolloutState{enrolment: enrolment, generation: generation}, consent)
	return err == nil && read && !evidence.contradicts(), err
}

// applyTitles sends the title preferences unless the assignment needs a review.
func (w *DefinitionRollout) applyTitles(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state rolloutState, consent rolloutConsent, now time.Time) error {
	if consent.needsReview {
		required := RolloutReviewRequired
		state.refusal = &required
		return state.save(ctx, tx, now)
	}
	refusal, err := w.profiles.ApplyPatcherProfileTx(ctx, tx, scope, profiles.PatcherProfile{Enrolment: state.enrolment, Assignment: consent.assignment,
		Publication: consent.publication, Titles: true, Attempts: w.sweep.limits.AssignmentAttempts, RetryAfter: w.sweep.limits.SweepInventoryRetry})
	if err != nil {
		return err
	}
	if refusal != "" {
		state.refusal = &refusal
	}
	return state.save(ctx, tx, now)
}

// keepTitles carries claims that may go on: it sends their preferences until the
// Mac holds them, and stops them when the Mac reads other definition files than
// the reviewed ones, because the patcher runs those files. It also stops them
// when the assignment that sent the files no longer covers the Mac: the agent is
// not asked about those files again, so no reading could stop the title. An
// equivalent assignment then sends the files itself and starts the title anew.
func (w *DefinitionRollout) keepTitles(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, state rolloutState, consent rolloutConsent, claims titleClaims, now time.Time) error {
	evidence, read, err := w.sweep.catalogue.titleFiles(ctx, tx, state, consent)
	if err != nil {
		return err
	}
	if !read || evidence.contradicts() {
		waiting, err := w.stopTitles(ctx, tx, scope, state.enrolment, state.generation, now)
		if err != nil {
			return err
		}
		if waiting == "" {
			waiting = RolloutFilesUnconfirmed
		}
		state.refusal = &waiting
		return state.save(ctx, tx, now)
	}
	if claims.state == "active" {
		return w.applyTitles(ctx, tx, scope, state, consent, now)
	}
	var applied bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(bool_and(public.patcher_preferences_applied(enrolment_id,authentication_generation,publication,true,claimed_at)),false)
 FROM third_party_patcher_enrolment_title_claims WHERE enrolment_id=$1 AND authentication_generation=$2 AND publication=$3 AND state='reserved'`,
		state.enrolment, state.generation, claims.publication).Scan(&applied); err != nil {
		return err
	}
	if !applied {
		pending := RolloutTitlePending
		state.refusal = &pending
		return w.applyTitles(ctx, tx, scope, state, consent, now)
	}
	// The claim follows what the Mac holds, so it becomes active even while a
	// review is needed.
	if consent.needsReview {
		required := RolloutReviewRequired
		state.refusal = &required
	}
	// The claim guard reads the saved custody and decision.
	if err := state.save(ctx, tx, now); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE third_party_patcher_enrolment_title_claims SET state='active'
 WHERE enrolment_id=$1 AND authentication_generation=$2 AND publication=$3 AND state='reserved'`, state.enrolment, state.generation, claims.publication)
	return err
}

// PatcherTitleGrants is the rollout's PatcherReportingAuthority. A Mac's agent
// may report on a title only while its claim is active, the rollout holds the
// Mac under the same publication, and consent to that still stands.
func PatcherTitleGrants(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID) ([]PatcherReportingGrant, error) {
	var publication int64
	rows, err := tx.Query(ctx, `SELECT c.publication,c.item_id,c.epoch,i.target_bundle_identifier,c.catalogue_release,`+definitionLabelSQL+`,c.expected_target_version
 FROM third_party_patcher_enrolment_title_claims c
 JOIN mdm_package_catalogue_items i ON i.id=c.item_id
 JOIN third_party_patcher_enrolment_states s ON s.enrolment_id=c.enrolment_id AND s.authentication_generation=c.authentication_generation
  AND s.desired_publication=c.publication AND s.custody='managed' AND s.decision_state='eligible' AND s.observed_installation='managed'
 WHERE c.enrolment_id=$1 AND c.authentication_generation=$2 AND c.state='active' AND c.installer_delivery_id IS NOT NULL ORDER BY c.item_id`, enrolment, generation)
	if err != nil {
		return nil, err
	}
	grants, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (PatcherReportingGrant, error) {
		var g PatcherReportingGrant
		err := row.Scan(&publication, &g.ItemID, &g.Epoch, &g.BundleIdentifier, &g.Release, &g.Label, &g.TargetVersion)
		return g, err
	})
	if err != nil || len(grants) == 0 {
		return nil, err
	}
	// Every live claim on a Mac belongs to one publication.
	if allowed, err := observation.PatcherConsentTx(ctx, tx, uuid.Nil, enrolment, publication); err != nil || !allowed {
		return nil, err
	}
	return grants, nil
}
