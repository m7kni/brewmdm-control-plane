package thirdpartypatcher

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// publishLockedReview runs under the shared authoring lock. Only the assignment
// writer can publish, never a GET or a later catalogue approval. No approved
// match leaves the assignment as consent only. The first profile ignores all
// labels, and the second lets the reviewed one be updated. The manifest digest
// identifies the reviewed files, not an installed profile or evidence that the
// files have been delivered. It reports whether a publication holds the review.
// The assignment's own approved definitions revision
// is part of the publication: only that pair can be sent.
func (s *Service) publishLockedReview(ctx context.Context, tx pgx.Tx, assignment string, p AppAutoPatchPreview) (bool, error) {
	pin := aaprelease.Pinned()
	var installer uuid.UUID
	err := tx.QueryRow(ctx, `SELECT r.id FROM mdm_package_catalogue_revisions r
 JOIN mdm_package_catalogue_items i ON i.id=r.item_id
 WHERE i.retired_at IS NULL AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 AND i.installer_identifier=$1 AND i.target_bundle_identifier=$2 AND i.target_version_field='CFBundleVersion'
 AND i.publisher_team_id=$3 AND r.signer_team_id=$3 AND r.package_sha256=decode($4,'hex') AND r.package_size=$5
 AND r.installer_version=$6 AND r.target_version=$7 FOR SHARE OF i,r`, pin.InstallerIdentifier, pin.BundleIdentifier,
		pin.PublisherTeam, pin.SHA256, pin.Size, pin.Version+"."+pin.Build, pin.Build).Scan(&installer)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	profile, err := renderAppAutoPatchProfile(p.IgnoreExternalDrives, p.Settings, true, s.limits)
	if err != nil {
		return false, err
	}
	starts, err := renderAppAutoPatchTitleProfile(p.IgnoreExternalDrives, p.Settings, p.definitions.CanonicalLabel, s.limits)
	if err != nil {
		return false, err
	}
	if profile.SHA256 != p.Preferences.SHA256 || starts.SHA256 != p.TitlePreferencesSHA256 {
		return false, ErrPreviewChanged
	}
	// Identical scopes share one immutable publication. Use separate statements
	// so the publication trigger can see its revision. Never take actor or
	// manifest data from a different consent with the same content digest.
	var revision int64
	err = tx.QueryRow(ctx, `INSERT INTO third_party_patcher_profile_revisions
 (revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,agent_use_id,saved_at)
 SELECT (SELECT coalesce(max(revision),0)+1 FROM third_party_patcher_profile_revisions),a.reviewed_release,
 jsonb_build_object('ignoreExternalDrives',a.ignore_external_drives,'titles',a.reviewed_titles,'definitions',$3::jsonb,'preferences',$6::jsonb),
 a.created_by_user_id,a.created_by_session_id,a.created_by_agent_use_id,a.created_at
 FROM third_party_patcher_rollout_assignments a WHERE a.id=$1 AND NOT EXISTS (
 SELECT 1 FROM third_party_patcher_profile_publications p WHERE p.installer_revision_id=$2
 AND p.reviewed_content_sha256=a.reviewed_content_sha256 AND p.labels_sha256=a.reviewed_labels_sha256
 AND p.definition_revision_id IS NOT DISTINCT FROM a.definition_revision_id AND p.ignore_all_sha256 IS NOT DISTINCT FROM a.ignore_all_sha256
 AND p.title_preferences_profile IS NOT DISTINCT FROM CASE WHEN a.definition_revision_id IS NOT NULL THEN $5::bytea END
 AND p.preferences_profile=$4 AND p.service_management_profile IS NULL AND p.notifications_profile IS NULL AND p.access_profile IS NULL)
 RETURNING revision`, assignment, installer, p.definitions.binding(), profile.Raw, starts.Raw, p.Settings).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO third_party_patcher_profile_publications
 (publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_by_agent_use_id,published_at,
 reviewed_content_sha256,installer_revision_id,labels_sha256,definition_revision_id,ignore_all_sha256,title_preferences_profile)
 SELECT (SELECT coalesce(max(publication),0)+1 FROM third_party_patcher_profile_publications),$2,a.reviewed_release,$3,
 a.created_by_user_id,a.created_by_session_id,a.created_by_agent_use_id,a.created_at,a.reviewed_content_sha256,$4,a.reviewed_labels_sha256,a.definition_revision_id,a.ignore_all_sha256,
 CASE WHEN a.definition_revision_id IS NOT NULL THEN $5::bytea END
 FROM third_party_patcher_rollout_assignments a WHERE a.id=$1`, assignment, revision, profile.Raw, installer, starts.Raw)
	return err == nil, err
}

// installerMismatch says why no approved catalogue entry is the reviewed
// installer. Call it only when publishLockedReview found none.
func installerMismatch(ctx context.Context, tx pgx.Tx) (string, error) {
	pin := aaprelease.Pinned()
	release := pin.Version + " (" + pin.Build + ")"
	var bundle, field, team string
	var approved bool
	err := tx.QueryRow(ctx, `SELECT i.target_bundle_identifier,i.target_version_field,i.publisher_team_id,
 EXISTS (SELECT 1 FROM mdm_package_catalogue_revisions r WHERE r.item_id=i.id AND r.approved_at IS NOT NULL AND r.retired_at IS NULL)
 FROM mdm_package_catalogue_items i WHERE i.installer_identifier=$1 AND i.retired_at IS NULL AND i.delivery_route<>'definitions'`,
		pin.InstallerIdentifier).Scan(&bundle, &field, &team, &approved)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "The package catalogue has no App Auto-Patch installer. Upload and approve App Auto-Patch " + release + ".", nil
	case err != nil:
		return "", err
	case bundle != pin.BundleIdentifier || team != pin.PublisherTeam:
		return "The App Auto-Patch entry in the package catalogue names another app or publisher. Retire it and upload App Auto-Patch " + release + ".", nil
	case field != "CFBundleVersion":
		return "The App Auto-Patch entry in the package catalogue compares the short version, not the build. Retire it and upload the package again.", nil
	case !approved:
		return "Approve App Auto-Patch " + release + " in the package catalogue.", nil
	}
	return "The approved App Auto-Patch installer is not the reviewed " + release + " package, SHA-256 " + pin.SHA256 + ".", nil
}

// approvedDefinitions finds the newest live approved files-only revision that
// holds exactly the reviewed files. Nothing is delivered on a near match.
func approvedDefinitions(ctx context.Context, tx pgx.Tx, reviewed DefinitionPayload) (*uuid.UUID, error) {
	var revision uuid.UUID
	err := tx.QueryRow(ctx, `SELECT r.id FROM mdm_package_catalogue_revisions r
 JOIN mdm_package_catalogue_items i ON i.id=r.item_id
 WHERE i.delivery_route='definitions' AND i.retired_at IS NULL AND i.publisher_team_id=r.signer_team_id
 AND r.approved_at IS NOT NULL AND r.retired_at IS NULL AND r.source_url IS NULL
 AND r.definition_files @> $1::jsonb AND jsonb_array_length(r.definition_files)=$2
 ORDER BY r.approved_at DESC,r.id DESC LIMIT 1 FOR SHARE OF i,r`, reviewed.FileMatch(), len(reviewed.Files)).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &revision, nil
}

// An admitted delivery cannot inherit a replacement assignment, even when
// another scope still matches. Keep the hold through the stop and drain;
// neither withdrawal nor a queued command is a device observation.
func requestRolloutStop(ctx context.Context, tx pgx.Tx, assignment string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE third_party_patcher_enrolment_title_claims c SET state='stopping',stop_requested_at=$2
 FROM mdm_enterprise_application_deliveries d WHERE d.patcher_assignment_id=$1 AND d.id=c.installer_delivery_id
 AND c.state IN ('reserved','active')`, assignment, now)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE third_party_patcher_enrolment_states s SET custody='stopping',decision_state='withdrawal-pending',
 stop_requested_at=$2,refusal_code=NULL,evaluated_at=$2,updated_at=$2
 FROM mdm_enterprise_application_deliveries d WHERE d.patcher_assignment_id=$1 AND d.id=s.installer_delivery_id
 AND d.patcher_generation=s.authentication_generation AND d.enrolment_id=s.enrolment_id AND s.custody='managed'`, assignment, now)
	return err
}
