package pkgcatalogue

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
)

// TitlePatchEvidence is a catalogue title and its current assignment cohort.
// Admission is local evidence; the upstream fields come from the stored
// release check, never from a lookup made while reading.
// No package locations, identifiers from the device channel, or raw payloads
// leave this reader.
type TitlePatchEvidence struct {
	ID, Name, Bundle      string
	LatestAdmittedVersion *string
	FirstAdmittedAt       *time.Time
	// Upstream* is the last reviewed vendor version the release check saw for
	// the shipped title this item matches, when it was first seen and when the
	// last check finished. All nil for a title with no reviewed release source
	// or no completed check. It is not a vendor publication date.
	UpstreamVersion         *string
	UpstreamFirstObservedAt *time.Time
	UpstreamCheckedAt       *time.Time
	Targets                 []TitlePatchTarget
}

// TitlePatchTarget carries separate assignment, inventory and delivery facts.
type TitlePatchTarget struct {
	EnrolmentID, AssignmentPolicy, AssignmentState, IneligibleReason string
	Desired                                                          *DesiredRevision
	InventoryState                                                   string
	InstalledVersion                                                 *string
	ObservedAt                                                       *time.Time
	Attempt                                                          *Attempt
	Patcher                                                          *TitlePatcherEvidence
}

// ReadTitlePatchEvidence reads catalogue assignments and rollout claims in the caller's
// report transaction. It shares assignment coverage, desired revision, Mac
// eligibility, authenticated inventory and delivery readers with reconciliation.
// The caller must authorise the report and validate the optional title UUID
// before calling this read-only function. An empty title ID reads all titles.
func ReadTitlePatchEvidence(ctx context.Context, tx pgx.Tx, titleID string, now time.Time) ([]TitlePatchEvidence, error) {
	return readTitlePatchEvidence(ctx, tx, titleID, now, nil)
}

type titlePatchAccessScope struct {
	userID    uuid.UUID
	qualified []uuid.UUID
}

// ReadTitlePatchEvidenceForScope reads catalogue assignments and rollout claims
// only for enrolments visible under the caller's qualifying assignments.
func ReadTitlePatchEvidenceForScope(ctx context.Context, tx pgx.Tx, titleID string, now time.Time, userID uuid.UUID, qualified []uuid.UUID) ([]TitlePatchEvidence, error) {
	if userID == uuid.Nil || len(qualified) == 0 {
		return []TitlePatchEvidence{}, nil
	}
	return readTitlePatchEvidence(ctx, tx, titleID, now, &titlePatchAccessScope{userID: userID, qualified: qualified})
}

func readTitlePatchEvidence(ctx context.Context, tx pgx.Tx, titleID string, now time.Time, scope *titlePatchAccessScope) ([]TitlePatchEvidence, error) {
	limits, err := LimitsV1()
	if err != nil {
		return nil, err
	}
	type title struct {
		item     catalogueItem
		evidence TitlePatchEvidence
		target   itemTarget
	}
	shipped, err := titles.Shipped()
	if err != nil {
		return nil, err
	}
	result, err := tx.Query(ctx, `SELECT i.id, i.display_name, i.target_bundle_identifier, i.target_version_field,
 i.installer_identifier, i.publisher_team_id,
 latest.target_version, (SELECT min(r.admitted_at) FROM mdm_package_catalogue_revisions r
   WHERE r.item_id=i.id AND r.target_version=latest.target_version)
 FROM mdm_package_catalogue_items i
 LEFT JOIN LATERAL (SELECT r.target_version FROM mdm_package_catalogue_revisions r WHERE r.item_id=i.id
   ORDER BY r.revision_number DESC LIMIT 1) latest ON true
 WHERE i.delivery_route <> 'definitions' AND (NULLIF($1, '') IS NULL OR i.id=NULLIF($1, '')::uuid)
 ORDER BY i.display_name COLLATE "C", i.id`, titleID)
	if err != nil {
		return nil, err
	}
	titles, err := pgx.CollectRows(result, func(r pgx.CollectableRow) (title, error) {
		var t title
		err := r.Scan(&t.item.id, &t.evidence.Name, &t.item.bundle, &t.item.versionField,
			&t.target.installer, &t.target.team, &t.evidence.LatestAdmittedVersion, &t.evidence.FirstAdmittedAt)
		t.evidence.ID, t.evidence.Bundle = t.item.id.String(), t.item.bundle
		t.target.target = flatpkg.Target{BundleIdentifier: t.item.bundle, VersionField: t.item.versionField}
		return t, err
	})
	if err != nil {
		return nil, err
	}
	reader := titlePatchReader{now: now, limits: limits}
	for index := range titles {
		t := &titles[index]
		if err := readUpstreamRelease(ctx, tx, shipped, t.target, &t.evidence); err != nil {
			return nil, err
		}
		targets, err := readTitlePatchCohort(ctx, tx, t.item.id, now, scope)
		if err != nil {
			return nil, err
		}
		reader.titles = append(reader.titles, titlePatchCohort{item: t.item, targets: targets})
	}
	if err := reader.readMacs(ctx, tx); err != nil {
		return nil, err
	}
	evidence := make([]TitlePatchEvidence, 0, len(titles))
	for index, t := range titles {
		if t.evidence.Targets, err = reader.readTargets(ctx, tx, reader.titles[index]); err != nil {
			return nil, err
		}
		evidence = append(evidence, t.evidence)
	}
	return evidence, nil
}

// readUpstreamRelease fills the upstream fields from the stored release check
// of the shipped title this item matches. An item no shipped title matches,
// or a title never checked, leaves them nil.
func readUpstreamRelease(ctx context.Context, tx pgx.Tx, shipped []titles.Title, target itemTarget, evidence *TitlePatchEvidence) error {
	i := slices.IndexFunc(shipped, func(title titles.Title) bool {
		return title.ReleaseSource != nil && target.matchesTitle(title)
	})
	if i < 0 {
		return nil
	}
	err := tx.QueryRow(ctx, `SELECT latest_version, latest_first_observed_at, checked_at
 FROM mdm_package_catalogue_title_releases WHERE title_id = $1`, shipped[i].ID).
		Scan(&evidence.UpstreamVersion, &evidence.UpstreamFirstObservedAt, &evidence.UpstreamCheckedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}
