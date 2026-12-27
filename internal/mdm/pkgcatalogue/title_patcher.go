package pkgcatalogue

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
)

// TitlePatcherEvidence separates ownership intent from an optional scoped
// endpoint observation. Neither is evidence of installation.
type TitlePatcherEvidence struct {
	ClaimState, InstallMode, Release string
	TargetVersion                    *string
	// AppliedAt is when the Mac acknowledged the preferences that let the title
	// be updated. Without it no inventory can confirm an update.
	AppliedAt  *time.Time
	Progress   string
	ObservedAt *time.Time
	// PublisherChange is set when another team signed the installed app.
	PublisherChange *thirdpartypatcher.PublisherChange
	// FailureReason is the rollout reason when the Mac's last answered install of
	// what this title waits on failed. Failure is its error, nil when the Mac
	// refused nothing.
	FailureReason string
	Failure       *thirdpartypatcher.RolloutFailure
	epoch         uuid.UUID
	label         string
}

type titlePatchCohortTarget struct {
	id            uuid.UUID
	assignments   []uuid.UUID
	fixed, follow bool
	patcher       *TitlePatcherEvidence
}

// definitionLabelSQL is the label that claim c's title preferences name, and so
// the one the patcher reports under: the reviewed definition's own. The claim
// itself keeps the label that was reviewed, which can be an alias. A publication
// from before definitions were bound has only that one.
const definitionLabelSQL = `COALESCE((SELECT COALESCE(v.settings->'definitions'->'CanonicalLabels'->>c.patcher_label,
 v.settings->'definitions'->>'CanonicalLabel') FROM third_party_patcher_profile_publications p
 JOIN third_party_patcher_profile_revisions v ON v.revision=p.revision WHERE p.publication=c.publication AND p.definition_revision_id IS NOT NULL),c.patcher_label)`

// A Mac whose rollout failed under a live assignment that reviews the title is
// in the cohort before it has any claim, as "not-started".
//
// A claim is policy evidence only. Select the live claim before history and
// ignore old generations. A native handover wins over released history, but
// does not hide a conflicting live claim or produce a second target row.
func readTitlePatchCohort(ctx context.Context, tx pgx.Tx, item uuid.UUID, now time.Time, scope *titlePatchAccessScope) ([]titlePatchCohortTarget, error) {
	scopeCTE := ""
	scopeFilter := ""
	args := []any{item, now, thirdpartypatcher.InstallFailureReasons(), item.String()}
	if scope != nil {
		scopeCTE = `, access_scope AS MATERIALIZED (
 SELECT fleet, group_id FROM public.access_rows($5::uuid, $6::uuid[], false, NULL::uuid[])
)`
		scopeFilter = ` WHERE (
 EXISTS (SELECT 1 FROM access_scope WHERE fleet)
 OR EXISTS (
  SELECT 1 FROM access_scope AS sc
  JOIN device_groups AS dg ON dg.id = sc.group_id
  JOIN device_group_enrolment_memberships AS dm
   ON dm.group_id = dg.id AND dm.revision = dg.current_revision
  WHERE dm.enrolment_id = COALESCE(n.enrolment_id, c.enrolment_id)
 )
 OR EXISTS (
  SELECT 1 FROM mdm_enrolments AS corr_e
  JOIN mdm_agent_device_correlations AS corr ON corr.device_channel_id = corr_e.device_channel_id
  JOIN access_scope AS sc ON NOT sc.fleet
  JOIN device_groups AS dg ON dg.id = sc.group_id
  JOIN device_group_memberships AS dm
   ON dm.group_id = dg.id AND dm.revision = dg.current_revision
  WHERE corr_e.id = COALESCE(n.enrolment_id, c.enrolment_id) AND corr.status = 'verified' AND dm.endpoint_id = corr.agent_device_id
 )
)`
		args = append(args, scope.userID, scope.qualified)
	}
	rows, err := tx.Query(ctx, coveredSQL+`, native_targets AS (
 SELECT covered.enrolment_id, array_agg(covered.assignment_id ORDER BY covered.assignment_id) AS assignments,
 bool_or(a.version_policy='fixed') AS fixed, bool_or(a.version_policy='follow-approved') AS follow
 FROM covered JOIN mdm_package_catalogue_assignments a ON a.id=covered.assignment_id GROUP BY covered.enrolment_id
), failed AS (
 SELECT s.enrolment_id,s.refusal_code,a.reviewed_release
 FROM third_party_patcher_enrolment_states s
 JOIN mdm_enrolments e ON e.id=s.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=s.authentication_generation
 JOIN LATERAL (SELECT x.patcher_assignment_id FROM mdm_enterprise_application_deliveries x
  WHERE x.enrolment_id=s.enrolment_id AND x.patcher_generation=s.authentication_generation AND x.patcher_publication IS NOT NULL
  ORDER BY x.requested_at DESC,x.id DESC LIMIT 1) latest ON true
 JOIN third_party_patcher_rollout_assignments a ON a.id=latest.patcher_assignment_id AND a.withdrawn_at IS NULL
 WHERE s.refusal_code=ANY($3::text[]) AND d.platform='macos' AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND EXISTS (SELECT 1 FROM jsonb_array_elements(a.reviewed_titles) title WHERE title->>'itemId'=$4)
), claims AS (
 SELECT DISTINCT ON (c.enrolment_id) c.enrolment_id,c.state,c.install_mode,c.catalogue_release,c.expected_target_version,c.claimed_at,c.epoch,`+definitionLabelSQL+` AS label
 FROM third_party_patcher_enrolment_title_claims c
 JOIN mdm_enrolments e ON e.id=c.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=c.authentication_generation
 WHERE c.item_id=$1 AND c.claimed_at<=$2 AND d.platform='macos'
 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND (c.state<>'released' OR (c.released_at<=$2 AND NOT EXISTS (SELECT 1 FROM native_targets n WHERE n.enrolment_id=c.enrolment_id)
 AND NOT EXISTS (SELECT 1 FROM failed f WHERE f.enrolment_id=c.enrolment_id)))
 ORDER BY c.enrolment_id,(c.state<>'released') DESC,c.claimed_at DESC,c.id DESC
), patcher AS (
 SELECT * FROM claims
 UNION ALL SELECT f.enrolment_id,'not-started','update',f.reviewed_release,NULL,NULL,NULL,''
 FROM failed f WHERE NOT EXISTS (SELECT 1 FROM claims c WHERE c.enrolment_id=f.enrolment_id)
 AND NOT EXISTS (SELECT 1 FROM native_targets n WHERE n.enrolment_id=f.enrolment_id)
)`+scopeCTE+`
 SELECT COALESCE(n.enrolment_id,c.enrolment_id),n.assignments,COALESCE(n.fixed,false),COALESCE(n.follow,false),
 c.state,c.install_mode,c.catalogue_release,c.expected_target_version,c.claimed_at,c.epoch,c.label,f.refusal_code
 FROM native_targets n FULL JOIN patcher c USING (enrolment_id)
 LEFT JOIN failed f ON f.enrolment_id=c.enrolment_id`+scopeFilter+`
 ORDER BY 1`, args...)
	if err != nil {
		return nil, err
	}
	cohort, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (titlePatchCohortTarget, error) {
		var t titlePatchCohortTarget
		var state, mode, release, version, label, failure *string
		var claimedAt *time.Time
		var epoch *uuid.UUID
		if err := r.Scan(&t.id, &t.assignments, &t.fixed, &t.follow, &state, &mode, &release, &version, &claimedAt, &epoch, &label, &failure); err != nil {
			return t, err
		}
		if state != nil {
			claimState := *state
			switch claimState {
			case "stopping":
				claimState = "withdrawal-pending"
			case "released":
				claimState = "withdrawn"
			}
			t.patcher = &TitlePatcherEvidence{ClaimState: claimState, InstallMode: *mode, Release: *release, TargetVersion: version, label: *label}
			if epoch != nil {
				t.patcher.epoch = *epoch
			}
			if failure != nil {
				t.patcher.FailureReason = *failure
			}
			// A release without a build number has no reservation: its claim began
			// when the preferences were applied.
			if !strings.Contains(*release, "-") {
				t.patcher.AppliedAt = claimedAt
			}
		}
		return t, nil
	})
	if err != nil {
		return nil, err
	}
	reasons := map[string]string{}
	for _, t := range cohort {
		if t.patcher != nil && t.patcher.FailureReason != "" {
			reasons[t.id.String()] = t.patcher.FailureReason
		}
	}
	failures, err := thirdpartypatcher.ReadRolloutFailures(ctx, tx, reasons)
	if err != nil {
		return nil, err
	}
	for _, t := range cohort {
		if t.patcher != nil {
			t.patcher.Failure = failures[t.id.String()]
		}
	}
	return cohort, nil
}

// Compare an already accepted receipt with the live claim and current device
// binding. This read never issues a scope or authorises collection.
func readTitlePatcherProgress(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment uuid.UUID, p *TitlePatcherEvidence, now time.Time) error {
	var stored []byte
	var observed time.Time
	var fact string
	err := tx.QueryRow(ctx, `SELECT binding,observed_at,fact FROM mdm_app_reporting
 WHERE enrolment_id=$1 AND item_id=$2 AND NOT ambiguous AND fact IS NOT NULL
 AND sampled_at<=$3 AND observed_at>=$4`, enrolment, item.id, now, now.Add(-patcherReportAge)).Scan(&stored, &observed, &fact)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	current, err := observation.ReportsPatcherTitle(ctx, tx, enrolment, PatcherReportingGrant{
		ItemID: item.id, Epoch: p.epoch, BundleIdentifier: item.bundle, Label: p.label, Release: p.Release, TargetVersion: *p.TargetVersion,
	}, stored)
	if err != nil || !current {
		return err
	}
	switch appobservation.PatcherProgressStageV1(fact) {
	case appobservation.PatcherProgressStageV1Detected, appobservation.PatcherProgressStageV1Staged,
		appobservation.PatcherProgressStageV1Deferred, appobservation.PatcherProgressStageV1Attempted, appobservation.PatcherProgressStageV1Failed:
		p.Progress, p.ObservedAt = fact, &observed
	}
	return nil
}
